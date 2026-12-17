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
pub use policy_update::{OwnedPolicyUpdate, PolicyOwner, PolicyUpdate};

use q_periapt_backends::{
    MlDsa65, MlKem768, PreparedMlKem768Key, StreamingSha3_256Xof, DEFAULT_SUITE_ID,
    ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_KEYGEN_SEED_LEN,
    ML_KEM_768_PK_LEN, X25519,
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
    trust_root_digest: [u8; 32],
    trust_root: Arc<[u8; ML_DSA_65_VK_LEN]>,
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
    fn kem(&self) -> Result<HybridKem<'_, MlKem768, X25519, StreamingSha3_256Xof>, Error> {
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

/// Immutable verified configuration and resource/lifecycle owner.
/// No constructor accepts an unsigned policy or a 40-byte decision.
pub struct Runtime {
    state: Arc<State>,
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
            trust_root,
            last_trusted,
            limits,
            UpdateMode::CallerManaged,
        )
    }

    fn from_signed_policy_with_mode(
        toml: &[u8],
        signature: &[u8],
        trust_root: &[u8],
        last_trusted: Option<&TrustedPolicyState>,
        limits: Limits,
        update_mode: UpdateMode,
    ) -> Result<Self, Error> {
        if !(1..=MAX_SIGNED_POLICY_BYTES).contains(&toml.len())
            || signature.len() != ML_DSA_65_SIG_LEN
            || trust_root.len() != ML_DSA_65_VK_LEN
        {
            return Err(Error::InvalidLength);
        }
        if !(1..=1024).contains(&limits.max_live_keys) || !(1..=64).contains(&limits.max_in_flight)
        {
            return Err(Error::InvalidLimits);
        }
        let policy =
            Policy::load_signed_monotonic(&MlDsa65, trust_root, toml, signature, last_trusted)
                .map_err(|_| Error::PolicyDenied)?;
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
            state: Arc::new(State {
                configuration,
                digest: policy.trusted_state().digest(),
                trust_root_digest: Sha256::digest(trust_root).into(),
                trust_root: Arc::new(trust_root.try_into().map_err(|_| Error::InvalidLength)?),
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
        root.copy_from_slice(&self.state.trust_root_digest);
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
        self.generate_with(|out| getrandom::fill(out).map_err(|_| Error::Entropy))
    }

    fn generate_with(
        &self,
        mut rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<HybridKey, Error> {
        let _operation = self.state.begin()?;
        reserve(&self.state.keys, self.state.limits.max_live_keys)?;
        let key_lease = KeyLease(Arc::clone(&self.state));
        let mut seed = ZeroizingBytes::<ML_KEM_768_KEYGEN_SEED_LEN>::zeroed();
        let mut traditional = Box::new(ZeroizingBytes::<32>::zeroed());
        rng(seed.as_mut_bytes())?;
        rng(traditional.as_mut_bytes())?;
        let pq = MlKem768::prepare(seed.as_bytes())?;
        let public = PublicKey {
            pq: *pq.encapsulation_key(),
            traditional: X25519::public_key(traditional.as_bytes()),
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
        self.encapsulate_with(peer, application_context, |out| {
            getrandom::fill(out).map_err(|_| Error::Entropy)
        })
    }

    fn encapsulate_with(
        &self,
        peer: &PublicKey,
        context: &[u8],
        rng: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Encapsulation, Error> {
        self.encapsulate_using::<_, _, StreamingSha3_256Xof>(peer, context, rng, &MlKem768, &X25519)
    }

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
        let _operation = self.state.begin()?;
        check_context(context)?;
        let mut coins = ZeroizingBytes::<32>::zeroed();
        let mut scalar = ZeroizingBytes::<32>::zeroed();
        rng(coins.as_mut_bytes())?;
        rng(scalar.as_mut_bytes())?;
        let mut ciphertext = Ciphertext {
            pq: [0; ML_KEM_768_CT_LEN],
            traditional: [0; 32],
        };
        let Configuration::Enabled(decision) = self.state.configuration else {
            return Err(Error::PolicyDenied);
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
            coins.as_bytes(),
            scalar.as_bytes(),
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

#[cfg(feature = "prepared-peer")]
mod prepared {
    use super::*;
    use curve25519_dalek::{
        edwards::EdwardsBasepointTable, montgomery::MontgomeryPoint, traits::BasepointTable,
    };
    use q_periapt_backends::prepared_peer::{NativeError, PeerSha3, PreparedPublicKey768};
    use q_periapt_core::{Error as CoreError, Kem, Xof256};
    use zeroize::Zeroizing;

    fn native_error(status: NativeError) -> CoreError {
        match status {
            NativeError::InvalidPublicKey => CoreError::InvalidKeyShare,
            _ => CoreError::Backend,
        }
    }

    struct Pq<'a> {
        encoded: &'a [u8; 1184],
        expanded: Box<PreparedPublicKey768>,
    }

    impl Kem for Pq<'_> {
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

    use curve25519_dalek::{edwards::EdwardsPoint, scalar::clamp_integer, traits::Identity};
    use subtle::{ConditionallyNegatable, ConditionallySelectable, ConstantTimeEq};

    // Row i contains multiples 1..8 of 16^(STRIDE*i) P. Using extended
    // points avoids the per-entry affine conversions during construction.
    const ROWS: usize = 16;
    const STRIDE: usize = 64 / ROWS;
    pub(super) type CompactRows = [EdwardsPoint; ROWS * 8];
    struct CompactTable(Box<CompactRows>);

    impl CompactTable {
        fn create(point: &EdwardsPoint) -> Result<Self, Error> {
            // Append public multiples directly to their final allocation.
            // Avoid materializing a whole row in the caller's stack frame.
            let mut points = Vec::new();
            points
                .try_reserve_exact(ROWS * 8)
                .map_err(|_| Error::ResourceLimit)?;
            let mut base = *point;
            for i in 0..ROWS {
                let mut multiple = base;
                points.push(multiple);
                for _ in 1..8 {
                    multiple += base;
                    points.push(multiple);
                }
                if i + 1 < ROWS {
                    // The last entry is 8B. Advance from this point to
                    // 16^STRIDE B using public, fixed groups of doublings.
                    const REMAINING: usize = 4 * STRIDE - 3;
                    base = multiple;
                    for _ in 0..REMAINING / 3 {
                        base = base.mul_by_cofactor();
                    }
                    for _ in 0..REMAINING % 3 {
                        base += base;
                    }
                }
            }
            Ok(Self(points.try_into().map_err(|_| Error::Backend)?))
        }

        fn rows(&self) -> &[[EdwardsPoint; 8]] {
            self.0.as_chunks::<8>().0
        }

        fn mul_base_clamped(&self, scalar: [u8; 32]) -> EdwardsPoint {
            // Decompose the clamped *integer*, without reduction mod l.
            // Digits 0..62 are in [-8,7]. Clamping caps the last nibble
            // at 7, so the top digit plus carry is at most +8.
            let clamped = Zeroizing::new(clamp_integer(scalar));
            let mut digits = Zeroizing::new([0u8; 64]);
            let mut carry = 0u8;
            for (i, (digit, byte)) in digits
                .iter_mut()
                .zip(clamped.iter().flat_map(|&x| [x & 15, x >> 4]))
                .enumerate()
            {
                let d = byte + carry;
                carry = if i < 63 { (d + 8) >> 4 } else { 0 };
                *digit = d.wrapping_sub(carry << 4);
            }

            // Horner evaluation by column combines all 64 digits with
            // 12 doublings. Only the public column selects a position.
            // Scan all eight entries even for zero and select the sign
            // with subtle. Never index the table by a scalar digit.
            let mut sum = Zeroizing::new(EdwardsPoint::identity());
            for col in (0..STRIDE).rev() {
                if col + 1 < STRIDE {
                    // Multiply the accumulated column by 16 using three
                    // dedicated doublings in dalek and one final addition.
                    *sum = sum.mul_by_cofactor();
                    *sum = *sum + *sum;
                }
                let column = digits.iter().skip(col).step_by(STRIDE);
                for (row, &digit) in self.rows().iter().zip(column) {
                    let sign = digit >> 7;
                    let magnitude = (digit ^ 0u8.wrapping_sub(sign)).wrapping_add(sign);
                    let mut selected = Zeroizing::new(EdwardsPoint::identity());
                    for (i, entry) in (1u8..=8).zip(row) {
                        selected.conditional_assign(entry, i.ct_eq(&magnitude));
                    }
                    selected.conditional_negate(sign.into());
                    *sum += *selected;
                }
            }
            *sum
        }
    }

    #[test]
    fn compact_rows_match_repeated_addition() {
        use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

        for torsion in EIGHT_TORSION {
            for point in [torsion, ED25519_BASEPOINT_POINT + torsion] {
                let table = CompactTable::create(&point).expect("compact rows");
                let mut base = point;
                assert_eq!(table.rows().len(), ROWS);
                for row in table.rows() {
                    let mut expected = base;
                    for entry in row {
                        assert_eq!(*entry, expected);
                        expected += base;
                    }
                    for _ in 0..4 * STRIDE {
                        base += base;
                    }
                }
                for scalar in [[0; 32], [0x78; 32], [0x88; 32], [0xff; 32]] {
                    assert_eq!(table.mul_base_clamped(scalar), point.mul_clamped(scalar));
                }
            }
        }
    }

    /// Public storage and setup trade-off for a repeatedly used recipient.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum X25519Precomputation {
        /// A smaller table of extended points with inexpensive construction.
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

    struct Traditional<'a> {
        encoded: &'a [u8; 32],
        table: Option<Table>,
    }

    impl Kem for Traditional<'_> {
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
            let scalar: &[u8; 32] = randomness
                .try_into()
                .map_err(|_| CoreError::InvalidLength)?;
            let point = Zeroizing::new(match table {
                Table::Full(t) => t.mul_base_clamped(*scalar),
                Table::Compact(t) => t.mul_base_clamped(*scalar),
            });
            let shared = Zeroizing::new(point.to_montgomery());
            if *shared == MontgomeryPoint::default() {
                return Err(CoreError::InvalidKeyShare);
            }
            ct.copy_from_slice(&X25519::public_key(scalar));
            ss.copy_from_slice(shared.as_bytes());
            Ok(())
        }
        fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), CoreError> {
            X25519.decapsulate(sk, ct, ss)
        }
    }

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
            self.encapsulate_with(application_context, |out| {
                getrandom::fill(out).map_err(|_| Error::Entropy)
            })
        }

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
                .encapsulate_using::<_, _, StreamingSha3_256Xof>(
                    self.peer,
                    context,
                    rng,
                    &self.pq,
                    &self.traditional,
                )
        }
    }
}
