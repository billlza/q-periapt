// SPDX-License-Identifier: Apache-2.0 OR MIT
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Owned ContextBound SDK. Product randomness comes from the platform CSPRNG;
//! policies are verified at construction, never accepted as serialized decisions.
//! The host must pin its trust root and atomically persist `trusted_state()`
//! before using a runtime. This in-process API cannot protect against a malicious
//! host, rollbacks of host storage, or previously exported protocol secrets.
//!
//! Calls are synchronous. Borrowing keeps key storage alive through each call;
//! cancellation of an outer task must not detach a native call from its owner.
//! Runtime close revokes new operations. Already admitted operations may finish.
//! Key close requires exclusive access, erases its storage, and returns its quota.
//!
//! ## Guides and evidence
//!
//! - [Owned SDK guide](https://github.com/billlza/q-periapt/blob/main/crates/q-periapt-sdk/README.md)
//! - [Proofs, performance and release evidence](https://github.com/billlza/q-periapt/blob/main/docs/EVIDENCE_INDEX.md)
//! - [Changelog](https://github.com/billlza/q-periapt/blob/main/CHANGELOG.md)

mod purpose;
pub use purpose::{DerivedKey, KeyPurpose, MAX_PROTOCOL_LABEL_BYTES};
/// Explicit professional key transfer; never the product key-generation default.
pub mod expert;
mod policy_update;
pub use policy_update::{OwnedPolicyUpdate, PolicyOwner, PolicyUpdate, PreparedPolicyRoot};
use policy_update::{PinnedRoot, RootSource};

#[cfg(feature = "aws-lc-x25519")]
use q_periapt_backends::AwsLcX25519 as X25519;
#[cfg(not(feature = "aws-lc-x25519"))]
use q_periapt_backends::X25519;
#[cfg(feature = "aws-lc-policy")]
use q_periapt_backends::{
    AwsLcPolicyVerifier as PolicyVerifier, PreparedAwsLcPolicyVerifier as ParsedVerifier,
};
#[cfg(not(feature = "aws-lc-policy"))]
use q_periapt_backends::{MlDsa65 as PolicyVerifier, PreparedMlDsa65Verifier as ParsedVerifier};
use q_periapt_backends::{
    MlKem768, PreparedMlKem768Key, DEFAULT_SUITE_ID, ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN,
    ML_KEM_768_CT_LEN, ML_KEM_768_KEYGEN_SEED_LEN, ML_KEM_768_PK_LEN,
};
use q_periapt_core::{Profile, Secret, ZeroizingBytes, MAX_APPLICATION_CONTEXT_BYTES};
use q_periapt_kem::{HybridKem, PqCiphertext, TradCiphertext, TradPublicKey, TradSecretKey};
use q_periapt_policy::{
    AuthenticatedResolvedSuite, HybridSuite, Policy, PolicyResolutionError, TrustedPolicyState,
    MAX_SIGNED_POLICY_BYTES,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

// The one-shot bridge already links the incremental permutation. Share the
// adapter without requiring recipient tables or changing the default build.
#[cfg(any(
    feature = "prepared-peer",
    all(
        feature = "portable-one-shot",
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu",
        target_vendor = "unknown",
        target_pointer_width = "64",
        any(not(feature = "linux-x86_64-avx2"), feature = "linux-x86_64-split"),
        not(feature = "linux-x86_64-avx512")
    )
))]
mod transcript {
    use q_periapt_backends::prepared_peer::PeerSha3;
    use q_periapt_core::Xof256;

    #[derive(Default)]
    pub(super) struct Digest256(PeerSha3);
    impl Xof256 for Digest256 {
        fn new() -> Self {
            Self::default()
        }
        fn absorb(&mut self, data: &[u8]) {
            self.0.update(data);
        }
        fn squeeze32(self) -> [u8; 32] {
            self.0.finalize()
        }
    }
}

#[cfg(all(
    feature = "portable-one-shot",
    target_arch = "x86_64",
    target_os = "linux",
    target_env = "gnu",
    target_vendor = "unknown",
    target_pointer_width = "64",
    any(not(feature = "linux-x86_64-avx2"), feature = "linux-x86_64-split"),
    not(feature = "linux-x86_64-avx512")
))]
type OneShotHash = transcript::Digest256;
#[cfg(not(all(
    feature = "portable-one-shot",
    target_arch = "x86_64",
    target_os = "linux",
    target_env = "gnu",
    target_vendor = "unknown",
    target_pointer_width = "64",
    any(not(feature = "linux-x86_64-avx2"), feature = "linux-x86_64-split"),
    not(feature = "linux-x86_64-avx512")
)))]
type OneShotHash = q_periapt_backends::StreamingSha3_256Xof;

#[cfg(all(feature = "prepared-peer", target_arch = "x86_64", target_os = "linux"))]
type DirectHash = prepared::Digest256;
#[cfg(not(all(feature = "prepared-peer", target_arch = "x86_64", target_os = "linux")))]
type DirectHash = OneShotHash;

/// Canonical public-key encoding: ML-KEM-768 public key followed by X25519.
pub const PUBLIC_KEY_LEN: usize = ML_KEM_768_PK_LEN + 32;
/// Canonical ciphertext encoding: ML-KEM-768 ciphertext followed by X25519.
pub const CIPHERTEXT_LEN: usize = ML_KEM_768_CT_LEN + 32;

/// Public failure classification. Invalid PQ ciphertexts still use implicit rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Object has been explicitly closed or its runtime dropped/closed.
    Closed,
    /// Invalid public buffer length or context exceeding 64 KiB.
    InvalidLength,
    /// Signature, policy, suite, rollback or equivocation check failed.
    PolicyDenied,
    /// Policy updates belong to the separately retained persistence owner.
    UpdateOwnerRequired,
    /// Public key share was invalid or non-contributory.
    InvalidKeyShare,
    /// Platform cryptographic randomness is unavailable.
    Entropy,
    /// A live-key, in-flight operation or Compact table allocation limit was reached.
    ResourceLimit,
    /// Invalid runtime limits.
    InvalidLimits,
    /// Unknown purpose code or non-printable-ASCII protocol label.
    InvalidPurpose,
    /// Unsupported private-key representation or failed key-consistency checks.
    InvalidPrivateKey,
    /// Opaque local key/provider failure.
    Backend,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "object is closed",
            Self::InvalidLength => "invalid input length",
            Self::PolicyDenied => "policy denied",
            Self::UpdateOwnerRequired => "policy update requires its persistence owner",
            Self::InvalidKeyShare => "invalid public key share",
            Self::Entropy => "platform entropy unavailable",
            Self::ResourceLimit => "runtime resource limit reached",
            Self::InvalidLimits => "invalid runtime limits",
            Self::InvalidPurpose => "invalid key purpose or protocol label",
            Self::InvalidPrivateKey => "invalid private-key encoding or consistency",
            Self::Backend => "local cryptographic provider failure",
        })
    }
}
impl std::error::Error for Error {}

impl From<q_periapt_core::Error> for Error {
    fn from(error: q_periapt_core::Error) -> Self {
        match error {
            q_periapt_core::Error::InvalidLength => Self::InvalidLength,
            q_periapt_core::Error::InvalidKeyShare => Self::InvalidKeyShare,
            q_periapt_core::Error::PolicyDenied => Self::PolicyDenied,
            _ => Self::Backend,
        }
    }
}

/// Per-runtime admission bounds. They do not reserve memory or prevent process OOM.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Concurrently retained key owners (1..=1024).
    pub max_live_keys: usize,
    /// Concurrent synchronous KEM operations (1..=64).
    pub max_in_flight: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_live_keys: 32,
            max_in_flight: 4,
        }
    }
}

enum Configuration {
    Enabled(AuthenticatedResolvedSuite),
    Disabled(TrustedPolicyState),
}
impl Configuration {
    fn trusted_state(&self) -> TrustedPolicyState {
        match self {
            Self::Enabled(decision) => decision.trusted_state(),
            Self::Disabled(state) => *state,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UpdateMode {
    CallerManaged,
    OwnerManaged,
}

struct State {
    configuration: Configuration,
    digest: [u8; 32],
    trust_root: PinnedRoot,
    closed: AtomicBool,
    keys: AtomicUsize,
    operations: AtomicUsize,
    limits: Limits,
    update_mode: UpdateMode,
}

struct Operation<'a>(&'a AtomicUsize);
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
fn reserve(counter: &AtomicUsize, limit: usize) -> Result<(), Error> {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return Err(Error::ResourceLimit);
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Ok(()),
            Err(observed) => current = observed,
        }
    }
}
impl State {
    fn ensure_open(&self) -> Result<(), Error> {
        if self.closed.load(Ordering::Acquire) {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn begin_control(&self) -> Result<Operation<'_>, Error> {
        self.ensure_open()?;
        reserve(&self.operations, self.limits.max_in_flight)?;
        let lease = Operation(&self.operations);
        // The successful open check is the operation admission point. Closing
        // after it allows this operation to finish; subsequent checks fail.
        self.ensure_open()?;
        Ok(lease)
    }
    fn begin(&self) -> Result<Operation<'_>, Error> {
        let lease = self.begin_control()?;
        if matches!(self.configuration, Configuration::Disabled(_)) {
            return Err(Error::PolicyDenied);
        }
        Ok(lease)
    }
    fn kem(&self) -> Result<HybridKem<'_, MlKem768, X25519, OneShotHash>, Error> {
        let Configuration::Enabled(decision) = self.configuration else {
            return Err(Error::PolicyDenied);
        };
        HybridKem::new_policy_bound(
            &MlKem768,
            &X25519,
            DEFAULT_SUITE_ID,
            decision.resolved().policy_version(),
            &self.digest,
        )
        .map_err(Into::into)
    }
}

#[cfg(not(feature = "aws-lc-x25519"))]
fn x25519_public(scalar: &[u8; 32]) -> Result<[u8; 32], q_periapt_core::Error> {
    Ok(X25519::public_key(scalar))
}

#[cfg(feature = "aws-lc-x25519")]
fn x25519_public(scalar: &[u8; 32]) -> Result<[u8; 32], q_periapt_core::Error> {
    X25519::public_key(scalar)
}

/// Immutable verified configuration and resource/lifecycle owner.
/// No constructor accepts an unsigned policy or a 40-byte decision.
pub struct Runtime {
    state: Arc<State>,
    #[cfg(feature = "repeated-peer")]
    repeated_peer: std::sync::Mutex<Option<Arc<prepared::Cached>>>,
}

impl Runtime {
    /// Verify an ML-DSA-65 policy and resolve the fixed ContextBound suite.
    /// `last_trusted` is supplied by trusted host storage, not by a peer.
    /// A valid policy that excludes this suite/profile creates a disabled runtime:
    /// check `is_enabled()`. Key operations fail with `PolicyDenied`, but its state
    /// can be persisted and a future signed update can re-enable operations. This
    /// allows revocation to survive process restart without restoring old rights.
    pub fn from_signed_policy(
        toml: &[u8],
        signature: &[u8],
        trust_root: &[u8],
        last_trusted: Option<&TrustedPolicyState>,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::from_signed_policy_with_mode(
            toml,
            signature,
            RootSource::Bytes(trust_root),
            last_trusted,
            limits,
            UpdateMode::CallerManaged,
        )
    }

    fn from_signed_policy_with_mode(
        toml: &[u8],
        signature: &[u8],
        root: RootSource<'_>,
        last_trusted: Option<&TrustedPolicyState>,
        limits: Limits,
        update_mode: UpdateMode,
    ) -> Result<Self, Error> {
        if !(1..=MAX_SIGNED_POLICY_BYTES).contains(&toml.len())
            || signature.len() != ML_DSA_65_SIG_LEN
            || root.bytes().len() != ML_DSA_65_VK_LEN
        {
            return Err(Error::InvalidLength);
        }
        if !(1..=1024).contains(&limits.max_live_keys) || !(1..=64).contains(&limits.max_in_flight)
        {
            return Err(Error::InvalidLimits);
        }
        let policy = root.authenticate(toml, signature, last_trusted)?;
        let configuration = match policy.resolve_suite(&[HybridSuite::MlKem768X25519]) {
            Ok(decision) if decision.resolved().profile() == Profile::ContextBound => {
                Configuration::Enabled(decision)
            }
            Ok(_) | Err(PolicyResolutionError::NoSupportedSuite) => {
                Configuration::Disabled(policy.trusted_state())
            }
            // Only the explicit, authenticated absence of a supported suite is
            // an installable disabled state. Future resolution failures are errors.
            Err(_) => return Err(Error::PolicyDenied),
        };
        Ok(Self {
            #[cfg(feature = "repeated-peer")]
            repeated_peer: std::sync::Mutex::new(None),
            state: Arc::new(State {
                configuration,
                digest: policy.trusted_state().digest(),
                trust_root: root.pin()?,
                closed: AtomicBool::new(false),
                keys: AtomicUsize::new(0),
                operations: AtomicUsize::new(0),
                limits,
                update_mode,
            }),
        })
    }

    /// Exact state to atomically persist before accepting this runtime for use.
    pub fn trusted_state(&self) -> TrustedPolicyState {
        self.state.configuration.trusted_state()
    }

    /// Public application-policy identity: SHA-256(pinned root) followed by the
    /// 36-byte trusted state. This is descriptive metadata, never an authority
    /// token. A transport must separately authenticate and bind any peer claim.
    /// Closed runtimes reject access; disabled policies retain their identity.
    pub fn policy_binding(&self) -> Result<[u8; 68], Error> {
        self.state.ensure_open()?;
        let mut binding = [0; 68];
        let (root, state) = binding.split_at_mut(32);
        root.copy_from_slice(&self.state.trust_root.digest);
        state.copy_from_slice(&self.trusted_state().encode());
        Ok(binding)
    }

    /// Whether the authenticated policy permits this SDK's fixed suite/profile.
    /// This is configuration information, not a lease across concurrent close.
    pub fn is_enabled(&self) -> Result<bool, Error> {
        self.state.ensure_open()?;
        Ok(matches!(
            self.state.configuration,
            Configuration::Enabled(_)
        ))
    }

    /// Revoke future operations, including through keys created by this runtime.
    /// Existing key storage is wiped when its key owner is closed or dropped;
    /// closing the runtime does not wait for previously admitted operations.
    pub fn close(&self) {
        self.state.closed.store(true, Ordering::Release);
    }

    /// Generate an owned hybrid key with platform randomness. No secret-key export.
    pub fn generate_key(&self) -> Result<HybridKey, Error> {
        self.generate_from_entropy(|out| getrandom::fill(out).map_err(|_| Error::Entropy))
    }

    #[cfg(any(test, feature = "sealed-operations"))]
    fn generate_with(
        &self,
        mut rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<HybridKey, Error> {
        self.generate_from_entropy(|out| {
            let (seed, scalar) = out.split_at_mut(ML_KEM_768_KEYGEN_SEED_LEN);
            rng(seed)?;
            rng(scalar)
        })
    }

    fn generate_from_entropy(
        &self,
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<HybridKey, Error> {
        let _operation = self.state.begin()?;
        reserve(&self.state.keys, self.state.limits.max_live_keys)?;
        let key_lease = KeyLease(Arc::clone(&self.state));
        let mut traditional = Box::new(ZeroizingBytes::<32>::zeroed());
        let pq = {
            // A single platform draw supplies disjoint ML-KEM seed and X25519
            // scalar bytes. Drop the temporary copy before publishing the key.
            let mut entropy = ZeroizingBytes::<{ ML_KEM_768_KEYGEN_SEED_LEN + 32 }>::zeroed();
            fill(entropy.as_mut_bytes())?;
            let (seed, scalar) = entropy
                .as_bytes()
                .split_first_chunk::<ML_KEM_768_KEYGEN_SEED_LEN>()
                .ok_or(Error::Backend)?;
            traditional.as_mut_bytes().copy_from_slice(scalar);
            MlKem768::prepare(seed)?
        };
        let public = PublicKey {
            pq: *pq.encapsulation_key(),
            traditional: x25519_public(traditional.as_bytes())?,
        };
        Ok(HybridKey {
            material: Some(KeyMaterial {
                pq,
                traditional,
                public,
                lease: key_lease,
            }),
        })
    }

    /// Encapsulate with platform randomness and the authenticated policy context.
    pub fn encapsulate(
        &self,
        peer: &PublicKey,
        application_context: &[u8],
    ) -> Result<Encapsulation, Error> {
        self.encapsulate_from_entropy(peer, application_context, |out| {
            getrandom::fill(out).map_err(|_| Error::Entropy)
        })
    }

    fn encapsulate_from_entropy(
        &self,
        peer: &PublicKey,
        context: &[u8],
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Encapsulation, Error> {
        self.encapsulate_using_fill::<_, _, DirectHash>(peer, context, fill, &MlKem768, &X25519)
    }

    #[cfg(any(test, feature = "sealed-operations"))]
    fn encapsulate_with(
        &self,
        peer: &PublicKey,
        context: &[u8],
        rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Encapsulation, Error> {
        self.encapsulate_using::<_, _, DirectHash>(peer, context, rng, &MlKem768, &X25519)
    }

    #[cfg(any(test, feature = "sealed-operations"))]
    fn encapsulate_using<
        P: q_periapt_core::Kem,
        T: q_periapt_core::Kem,
        H: q_periapt_core::Xof256,
    >(
        &self,
        peer: &PublicKey,
        context: &[u8],
        mut rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
        pq: &P,
        traditional: &T,
    ) -> Result<Encapsulation, Error> {
        self.encapsulate_using_fill::<_, _, H>(
            peer,
            context,
            |out| {
                // Replay and fault injection retain two independent requests.
                let (coins, scalar) = out.split_at_mut(32);
                rng(coins)?;
                rng(scalar)
            },
            pq,
            traditional,
        )
    }

    fn encapsulate_using_fill<
        P: q_periapt_core::Kem,
        T: q_periapt_core::Kem,
        H: q_periapt_core::Xof256,
    >(
        &self,
        peer: &PublicKey,
        context: &[u8],
        fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
        pq: &P,
        traditional: &T,
    ) -> Result<Encapsulation, Error> {
        let _operation = self.state.begin()?;
        check_context(context)?;
        let Configuration::Enabled(decision) = self.state.configuration else {
            return Err(Error::PolicyDenied);
        };
        let mut entropy = ZeroizingBytes::<64>::zeroed();
        fill(entropy.as_mut_bytes())?;
        let (coins, rest) = entropy
            .as_bytes()
            .split_first_chunk::<32>()
            .ok_or(Error::Backend)?;
        let scalar = rest.first_chunk::<32>().ok_or(Error::Backend)?;
        let mut ciphertext = Ciphertext {
            pq: [0; ML_KEM_768_CT_LEN],
            traditional: [0; 32],
        };
        let secret = HybridKem::<P, T, H>::new_policy_bound(
            pq,
            traditional,
            DEFAULT_SUITE_ID,
            decision.resolved().policy_version(),
            &self.state.digest,
        )?
        .encapsulate(
            &peer.pq,
            &peer.traditional,
            context,
            coins,
            scalar,
            &mut ciphertext.pq,
            &mut ciphertext.traditional,
        )?;
        Ok(Encapsulation {
            ciphertext,
            secret: SharedSecret {
                inner: Some(secret),
                state: Arc::clone(&self.state),
            },
        })
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        self.close();
    }
}

struct KeyLease(Arc<State>);
impl Drop for KeyLease {
    fn drop(&mut self) {
        self.0.keys.fetch_sub(1, Ordering::AcqRel);
    }
}
struct KeyMaterial {
    pq: PreparedMlKem768Key,
    traditional: Box<ZeroizingBytes<32>>,
    public: PublicKey,
    lease: KeyLease,
}

/// Non-cloneable hybrid key tied to its verified runtime and paired public key.
///
/// ```compile_fail
/// use q_periapt_sdk::HybridKey;
/// fn copy_private_key(key: &HybridKey) -> HybridKey { key.clone() }
/// ```
pub struct HybridKey {
    material: Option<KeyMaterial>,
}
impl HybridKey {
    /// Return only public bytes. Closed/revoked objects reject access.
    pub fn public_key(&self) -> Result<&PublicKey, Error> {
        let material = self.material.as_ref().ok_or(Error::Closed)?;
        material.lease.0.ensure_open()?;
        Ok(&material.public)
    }
    /// Decapsulate without accepting private keys or unrelated paired public keys.
    pub fn decapsulate(
        &self,
        ciphertext: &Ciphertext,
        application_context: &[u8],
    ) -> Result<SharedSecret, Error> {
        let material = self.material.as_ref().ok_or(Error::Closed)?;
        let _operation = material.lease.0.begin()?;
        check_context(application_context)?;
        let secret = material.lease.0.kem()?.decapsulate_prepared(
            &material.pq,
            PqCiphertext::new(&ciphertext.pq),
            TradSecretKey::new(material.traditional.as_bytes()),
            TradCiphertext::new(&ciphertext.traditional),
            TradPublicKey::new(&material.public.traditional),
            application_context,
        )?;
        Ok(SharedSecret {
            inner: Some(secret),
            state: Arc::clone(&material.lease.0),
        })
    }
    /// Erase key storage and release its slot. Repeated close is harmless.
    /// Exclusive borrowing prevents disposal during a synchronous native call.
    pub fn close(&mut self) {
        self.material = None;
    }
}

fn check_context(context: &[u8]) -> Result<(), Error> {
    if context.len() > MAX_APPLICATION_CONTEXT_BYTES {
        Err(Error::InvalidLength)
    } else {
        Ok(())
    }
}

/// Public hybrid encapsulation key. Parsing checks framing; KEM operations check validity.
#[derive(Clone)]
pub struct PublicKey {
    pq: [u8; ML_KEM_768_PK_LEN],
    traditional: [u8; 32],
}
impl PublicKey {
    /// Decode exactly 1216 public bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        let (pq, traditional) = bytes.split_at(ML_KEM_768_PK_LEN);
        Ok(Self {
            pq: pq.try_into().map_err(|_| Error::InvalidLength)?,
            traditional: traditional.try_into().map_err(|_| Error::InvalidLength)?,
        })
    }
    /// Encode public bytes; this never exports a private key.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut bytes = [0; PUBLIC_KEY_LEN];
        let (pq, traditional) = bytes.split_at_mut(ML_KEM_768_PK_LEN);
        pq.copy_from_slice(&self.pq);
        traditional.copy_from_slice(&self.traditional);
        bytes
    }

    /// Encode canonical public bytes directly into a newly owned vector.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.pq);
        out.extend_from_slice(&self.traditional);
        out
    }
}

/// Public hybrid ciphertext. Correct-length invalid PQ ciphertexts are not rejected here.
#[derive(Clone)]
pub struct Ciphertext {
    pq: [u8; ML_KEM_768_CT_LEN],
    traditional: [u8; 32],
}
impl Ciphertext {
    /// Decode exactly 1120 ciphertext bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != CIPHERTEXT_LEN {
            return Err(Error::InvalidLength);
        }
        let (pq, traditional) = bytes.split_at(ML_KEM_768_CT_LEN);
        Ok(Self {
            pq: pq.try_into().map_err(|_| Error::InvalidLength)?,
            traditional: traditional.try_into().map_err(|_| Error::InvalidLength)?,
        })
    }
    /// Encode public bytes.
    pub fn to_bytes(&self) -> [u8; CIPHERTEXT_LEN] {
        let mut bytes = [0; CIPHERTEXT_LEN];
        let (pq, traditional) = bytes.split_at_mut(ML_KEM_768_CT_LEN);
        pq.copy_from_slice(&self.pq);
        traditional.copy_from_slice(&self.traditional);
        bytes
    }

    /// Encode canonical public bytes directly into a newly owned vector.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CIPHERTEXT_LEN);
        out.extend_from_slice(&self.pq);
        out.extend_from_slice(&self.traditional);
        out
    }
}

/// Encapsulation result; shared secret ownership is explicit.
pub struct Encapsulation {
    /// Public ciphertext to send to the recipient.
    pub ciphertext: Ciphertext,
    /// Owned combined secret, without a raw-byte getter.
    pub secret: SharedSecret,
}

/// Non-cloneable combined-secret owner. This is not an authenticated session.
pub struct SharedSecret {
    inner: Option<Secret>,
    state: Arc<State>,
}
impl SharedSecret {
    /// Explicitly copy the combined secret for a reviewed external protocol/KDF.
    /// The recipient owns this copy and its erasure. No application KDF, peer
    /// authentication, key confirmation or session protocol is implied.
    pub fn export_for_protocol(&self) -> Result<ZeroizingBytes<32>, Error> {
        self.state.ensure_open()?;
        let secret = self.inner.as_ref().ok_or(Error::Closed)?;
        let mut output = ZeroizingBytes::zeroed();
        output.as_mut_bytes().copy_from_slice(secret.as_bytes());
        Ok(output)
    }
    /// Erase this owner. Previously exported copies remain the caller's responsibility.
    pub fn close(&mut self) {
        self.inner = None;
    }
}

#[cfg(test)]
mod tests;

#[cfg(feature = "prepared-peer")]
pub use prepared::{PreparedPeer, X25519Precomputation};

#[cfg(all(feature = "prepared-peer", feature = "linux-x86_64-split"))]
pub use prepared::BatchSender;

#[cfg(feature = "prepared-peer")]
mod prepared {
    pub(super) use super::transcript::Digest256;
    use super::*;
    use curve25519_dalek::{
        edwards::EdwardsBasepointTable, montgomery::MontgomeryPoint, traits::BasepointTable,
    };
    use q_periapt_backends::prepared_peer::{NativeError, PreparedPublicKey768};
    use q_periapt_core::{Error as CoreError, Kem};
    use zeroize::Zeroizing;

    fn native_error(status: NativeError) -> CoreError {
        match status {
            NativeError::InvalidPublicKey => CoreError::InvalidKeyShare,
            _ => CoreError::Backend,
        }
    }

    struct Pq<'a, E = Box<PreparedPublicKey768>> {
        encoded: &'a [u8; 1184],
        expanded: E,
    }

    impl<E: std::ops::Deref<Target = PreparedPublicKey768>> Kem for Pq<'_, E> {
        fn algorithm(&self) -> &'static str {
            MlKem768.algorithm()
        }
        fn encapsulate(
            &self,
            pk: &[u8],
            randomness: &[u8],
            ct: &mut [u8],
            ss: &mut [u8],
        ) -> Result<(), CoreError> {
            if pk.len() != 1184 {
                return Err(CoreError::InvalidLength);
            }
            if pk != self.encoded {
                return Err(CoreError::InvalidKeyShare);
            }
            let seed = randomness
                .try_into()
                .map_err(|_| CoreError::InvalidLength)?;
            let out = ct.try_into().map_err(|_| CoreError::InvalidLength)?;
            let key = ss.try_into().map_err(|_| CoreError::InvalidLength)?;
            self.expanded
                .encapsulate_derand(seed, out, key)
                .map_err(native_error)
        }
        fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), CoreError> {
            MlKem768.decapsulate(sk, ct, ss)
        }
    }

    use curve25519_dalek::edwards::EdwardsPoint;

    mod compact;
    #[cfg(all(test, qperiapt_performance_evidence))]
    pub(super) use compact::CompactRows;
    use compact::CompactTable;

    /// Public storage and setup trade-off for a repeatedly used recipient.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum X25519Precomputation {
        /// A smaller table of normalized Niels points for repeated recipients.
        Compact,
        /// Dalek's full fixed-base table for long-lived recipients.
        Full,
    }

    // Keep the full table's large return slot off the Compact and
    // already-prepared paths, including builds with cross-crate inlining.
    #[inline(never)]
    fn full_table(point: &EdwardsPoint) -> Box<EdwardsBasepointTable> {
        Box::new(EdwardsBasepointTable::create(point))
    }

    enum Table {
        Compact(CompactTable),
        Full(Box<EdwardsBasepointTable>),
    }

    struct Traditional<'a, T = Table> {
        encoded: &'a [u8; 32],
        table: Option<T>,
    }

    impl<T: std::borrow::Borrow<Table>> Kem for Traditional<'_, T> {
        fn algorithm(&self) -> &'static str {
            X25519.algorithm()
        }
        fn encapsulate(
            &self,
            pk: &[u8],
            randomness: &[u8],
            ct: &mut [u8],
            ss: &mut [u8],
        ) -> Result<(), CoreError> {
            if (pk.len(), randomness.len(), ct.len(), ss.len()) != (32, 32, 32, 32) {
                return Err(CoreError::InvalidLength);
            }
            if pk != self.encoded {
                return Err(CoreError::InvalidKeyShare);
            }
            let Some(table) = &self.table else {
                return X25519.encapsulate(pk, randomness, ct, ss);
            };
            let table: &Table = std::borrow::Borrow::borrow(table);
            let scalar: &[u8; 32] = randomness
                .try_into()
                .map_err(|_| CoreError::InvalidLength)?;
            let shared = Zeroizing::new(match table {
                Table::Full(t) => Zeroizing::new(t.mul_base_clamped(*scalar)).to_montgomery(),
                Table::Compact(t) => t.mul_base_clamped(*scalar),
            });
            if *shared == MontgomeryPoint::default() {
                return Err(CoreError::InvalidKeyShare);
            }
            ct.copy_from_slice(&x25519_public(scalar)?);
            ss.copy_from_slice(shared.as_bytes());
            Ok(())
        }
        fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), CoreError> {
            X25519.decapsulate(sk, ct, ss)
        }
    }

    /// Reusable recipient bound to one runtime and one immutable public key.
    /// Drops its public tables when released. It never retains an ephemeral
    /// scalar, shared secret, ciphertext or application context.
    ///
    /// Only reuse a recipient key if the surrounding protocol permits it.
    /// Keep using ordinary encapsulation for ephemeral handshake keys.
    ///
    /// A table is optional. Choose it explicitly for a stable recipient.
    ///
    /// ```no_run
    /// use q_periapt_sdk::{Error, PublicKey, Runtime, X25519Precomputation};
    /// fn send(rt: &Runtime, key: &PublicKey) -> Result<(), Error> {
    ///     let mut peer = rt.prepare_peer(key)?;
    ///     let _installed = peer.precompute_x25519_with(X25519Precomputation::Compact)?;
    ///     let _first = peer.encapsulate(b"first")?;
    ///     let _second = peer.encapsulate(b"second")?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// The bound recipient and runtime must outlive every use.
    ///
    /// ```compile_fail,E0505
    /// use q_periapt_sdk::{Error, PublicKey, Runtime};
    /// fn invalid(rt: &Runtime, key: PublicKey) -> Result<(), Error> {
    ///     let peer = rt.prepare_peer(&key)?;
    ///     drop(key);
    ///     let _ = peer.encapsulate(b"context")?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// ```compile_fail,E0505
    /// use q_periapt_sdk::{Error, PublicKey, Runtime};
    /// fn invalid(rt: Runtime, key: &PublicKey) -> Result<(), Error> {
    ///     let peer = rt.prepare_peer(key)?;
    ///     drop(rt);
    ///     let _ = peer.encapsulate(b"context")?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// Passing a second public key to the prepared operation is a type error.
    ///
    /// ```compile_fail,E0061
    /// use q_periapt_sdk::{Error, PreparedPeer, PublicKey};
    /// fn invalid(peer: &PreparedPeer<'_>, other: &PublicKey) -> Result<(), Error> {
    ///     let _ = peer.encapsulate(other, b"context")?;
    ///     Ok(())
    /// }
    /// ```
    pub struct PreparedPeer<'a> {
        runtime: &'a Runtime,
        peer: &'a PublicKey,
        pq: Pq<'a>,
        traditional: Traditional<'a>,
    }

    /// Owned public recipient data retained by one runtime.
    #[cfg(feature = "repeated-peer")]
    pub(super) struct Cached {
        peer: PublicKey,
        expanded: Box<PreparedPublicKey768>,
        table: Option<Table>,
    }

    #[cfg(feature = "repeated-peer")]
    impl Runtime {
        /// Encapsulates with a single-entry cache of prepared public recipient data.
        ///
        /// The `repeated-peer` feature enables this opt-in path. A cache miss
        /// pays the preparation cost and retains the expanded public key only
        /// after successful encapsulation. The `repeated-peer-compact` feature
        /// additionally requests compact X25519 precomputation, trading extra
        /// preparation time and memory for repeated-recipient performance.
        /// Recipients without a usable table retain ordinary X25519.
        ///
        /// Every encapsulation independently checks runtime lifecycle, policy,
        /// context and quota, and obtains fresh entropy. Cache synchronization
        /// does not span preparation or backend operations.
        ///
        /// The cache retains no secrets or caller borrows. Replacement or
        /// runtime destruction releases its reference to the cached data;
        /// concurrent operations may retain their own references until done.
        /// Concurrent successful misses may replace one another.
        ///
        /// # Errors
        ///
        /// Returns preparation, precomputation or encapsulation errors, or
        /// [`Error::Backend`] if the cache mutex is poisoned.
        pub fn encapsulate_repeated(
            &self,
            peer: &PublicKey,
            context: &[u8],
        ) -> Result<Encapsulation, Error> {
            let cached = {
                let slot = self.repeated_peer.lock().map_err(|_| Error::Backend)?;
                slot.as_ref()
                    .filter(|cached| {
                        cached.peer.pq == peer.pq && cached.peer.traditional == peer.traditional
                    })
                    .map(Arc::clone)
            };

            if let Some(cached) = cached {
                let pq = Pq {
                    encoded: &cached.peer.pq,
                    expanded: cached.expanded.as_ref(),
                };
                let traditional = Traditional {
                    encoded: &cached.peer.traditional,
                    table: cached.table.as_ref(),
                };
                return self.encapsulate_using_fill::<_, _, Digest256>(
                    &cached.peer,
                    context,
                    |out| getrandom::fill(out).map_err(|_| Error::Entropy),
                    &pq,
                    &traditional,
                );
            }

            let prepared = self.prepare_peer(peer)?;
            #[cfg(feature = "repeated-peer-compact")]
            let prepared = {
                let mut prepared = prepared;
                prepared.precompute_x25519_with(X25519Precomputation::Compact)?;
                prepared
            };

            let result = prepared.encapsulate(context)?;
            let cached = Arc::new(Cached {
                peer: peer.clone(),
                expanded: prepared.pq.expanded,
                table: prepared.traditional.table,
            });
            let evicted = {
                let mut slot = self.repeated_peer.lock().map_err(|_| Error::Backend)?;
                slot.replace(cached)
            };
            drop(evicted);
            Ok(result)
        }
    }

    impl Runtime {
        /// Validate and expand the ML-KEM part of a borrowed peer key.
        /// The X25519 share is checked at use. Preparing a key does not
        /// grant a lease on the policy or bypass operation quotas.
        pub fn prepare_peer<'a>(&'a self, peer: &'a PublicKey) -> Result<PreparedPeer<'a>, Error> {
            let _operation = self.state.begin()?;
            let expanded = PreparedPublicKey768::new(&peer.pq).map_err(native_error)?;
            Ok(PreparedPeer {
                runtime: self,
                peer,
                pq: Pq {
                    encoded: &peer.pq,
                    expanded: Box::new(expanded),
                },
                traditional: Traditional {
                    encoded: &peer.traditional,
                    table: None,
                },
            })
        }
    }

    #[cfg(feature = "linux-x86_64-split")]
    enum Route<'a> {
        Direct(&'a Runtime, &'a PublicKey),
        Prepared(PreparedPeer<'a>),
    }

    /// An opt-in sending plan for one immutable, reusable recipient.
    /// It holds no quota lease, application context, entropy or shared secret.
    #[cfg(feature = "linux-x86_64-split")]
    pub struct BatchSender<'a>(Route<'a>);

    #[cfg(feature = "linux-x86_64-split")]
    impl Runtime {
        /// Plan a nonempty batch for a protocol that permits recipient reuse.
        /// The count is a public performance hint, never an authorization limit.
        /// A single send uses Direct and checks the peer at send time.
        /// Two sends share ML-KEM preparation with ordinary X25519.
        /// Three or more request Compact up front. As with precomputation,
        /// a peer without an Edwards lift returns `Ok(None)` in this case.
        /// No message is sent and no alternative route is selected on failure.
        pub fn batch_sender<'a>(
            &'a self,
            peer: &'a PublicKey,
            expected_uses: usize,
        ) -> Result<Option<BatchSender<'a>>, Error> {
            match expected_uses {
                0 => Err(Error::InvalidLength),
                1 => {
                    let _operation = self.state.begin()?;
                    Ok(Some(BatchSender(Route::Direct(self, peer))))
                }
                _ => {
                    let mut prepared = self.prepare_peer(peer)?;
                    if expected_uses >= 3
                        && !prepared.precompute_x25519_with(X25519Precomputation::Compact)?
                    {
                        return Ok(None);
                    }
                    Ok(Some(BatchSender(Route::Prepared(prepared))))
                }
            }
        }
    }

    #[cfg(feature = "linux-x86_64-split")]
    impl BatchSender<'_> {
        /// Whether this plan shares ML-KEM preparation across sends.
        pub fn uses_prepared_peer(&self) -> bool {
            matches!(&self.0, Route::Prepared(_))
        }

        /// Whether this plan installed a Compact table for the bound peer.
        pub fn uses_compact(&self) -> bool {
            match &self.0 {
                Route::Direct(..) => false,
                Route::Prepared(peer) => peer.x25519_precomputation().is_some(),
            }
        }

        /// Send once with fresh platform randomness and normal SDK admission.
        pub fn encapsulate(&self, context: &[u8]) -> Result<Encapsulation, Error> {
            match &self.0 {
                Route::Direct(rt, peer) => rt.encapsulate(peer, context),
                Route::Prepared(peer) => peer.encapsulate(context),
            }
        }
    }

    impl PreparedPeer<'_> {
        /// Identifies the ML-KEM implementation bound to this recipient during
        /// preparation. The value is for local diagnostics only.
        pub fn ml_kem_implementation_id(&self) -> &'static str {
            self.pq.expanded.implementation_id()
        }

        /// The installed public table. Returns `None` for ordinary X25519,
        /// including a twist for which installation returned `Ok(false)`.
        pub fn x25519_precomputation(&self) -> Option<X25519Precomputation> {
            self.traditional.table.as_ref().map(|table| match table {
                Table::Compact(_) => X25519Precomputation::Compact,
                Table::Full(_) => X25519Precomputation::Full,
            })
        }

        /// Opt in to a fixed-peer X25519 table for long-lived recipients.
        /// Returns true if installed. A twist input has no Edwards lift and
        /// returns false, leaving the standard X25519 operation selected.
        /// A small-order Edwards lift is rejected. Repeated calls are idempotent.
        pub fn precompute_x25519(&mut self) -> Result<bool, Error> {
            self.precompute_x25519_with(X25519Precomputation::Full)
        }

        /// Select a table explicitly. Repeating the same choice is cheap.
        /// Switching replaces the old table only after construction succeeds.
        /// Returns false for a twist, as in [Self::precompute_x25519].
        pub fn precompute_x25519_with(
            &mut self,
            choice: X25519Precomputation,
        ) -> Result<bool, Error> {
            use X25519Precomputation::{Compact, Full};
            let _op = self.runtime.state.begin()?;
            if matches!(
                (&self.traditional.table, choice),
                (Some(Table::Full(_)), Full) | (Some(Table::Compact(_)), Compact)
            ) {
                return Ok(true);
            }
            let Some(point) = MontgomeryPoint(self.peer.traditional).to_edwards(0) else {
                return Ok(false);
            };
            if point.is_small_order() {
                return Err(Error::InvalidKeyShare);
            }
            self.traditional.table = Some(match choice {
                Full => Table::Full(full_table(&point)),
                Compact => Table::Compact(CompactTable::create(&point)?),
            });
            Ok(true)
        }

        /// Encapsulate under the bound runtime with fresh platform randomness.
        /// Each call independently checks admission, quotas and context length.
        pub fn encapsulate(&self, application_context: &[u8]) -> Result<Encapsulation, Error> {
            self.encapsulate_from_entropy(application_context, |out| {
                getrandom::fill(out).map_err(|_| Error::Entropy)
            })
        }

        pub(super) fn encapsulate_from_entropy(
            &self,
            context: &[u8],
            fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
        ) -> Result<Encapsulation, Error> {
            self.runtime.encapsulate_using_fill::<_, _, Digest256>(
                self.peer,
                context,
                fill,
                &self.pq,
                &self.traditional,
            )
        }

        #[cfg(test)]
        pub(super) fn encapsulate_with(
            &self,
            context: &[u8],
            rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
        ) -> Result<Encapsulation, Error> {
            self.runtime.encapsulate_using::<_, _, Digest256>(
                self.peer,
                context,
                rng,
                &self.pq,
                &self.traditional,
            )
        }

        #[cfg(test)]
        pub(super) fn rust_hash(
            &self,
            context: &[u8],
            rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
        ) -> Result<Encapsulation, Error> {
            self.runtime
                .encapsulate_using::<_, _, q_periapt_backends::StreamingSha3_256Xof>(
                    self.peer,
                    context,
                    rng,
                    &self.pq,
                    &self.traditional,
                )
        }
    }
}
