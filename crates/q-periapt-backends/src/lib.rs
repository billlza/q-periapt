#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! # q-periapt-backends
//!
//! Third-party primitive backends wired into the `q-periapt-core` traits:
//! - **ML-KEM** (FIPS 203) via the target-selected `mlkem-native` integration:
//!   [`MlKem512`], [`MlKem768`], [`MlKem1024`] expose the FIPS-expanded decapsulation
//!   key format and are therefore confined to `ContextBound`; [`MlKem768XWingSeed`]
//!   exposes the X-Wing seed-derived key format and is the only ML-KEM backend here
//!   marked `COMPAT_XWING_SAFE` for the byte-exact `CompatXWing` profile.
//! - **ML-DSA** (FIPS 204) via `fips204`: [`MlDsa44`], [`MlDsa65`], [`MlDsa87`]
//!   with context/hedged and SHAKE-128 pre-hash support.
//! - [`X25519`] — X25519 ECDH-as-KEM via `x25519-dalek`, deterministic from a 32-byte
//!   scalar. It is the absorbed traditional slot in canonical X-Wing. If a caller
//!   instead places it in the first slot whose ct/pk `CompatXWing` omits, the
//!   default-false capabilities make `q-periapt-kem` reject that construction.
//! - [`Sha3_256Xof`] — the combiner XOF (SHA3-256).
//! - Off by default (cargo feature): `slh-dsa` ⇒
//!   `SlhDsaSha2_128s`/`_192s`/`_256s` (FIPS 205, via `fips205`).
//!
//! This is the single high-level primitive-adapter crate. Native C and `unsafe`
//! integration stay below it in `q-periapt-mlkem-native-sys`; security-critical
//! composition stays in the dependency-free `q-periapt-core`.
//!
//! ## Guides and evidence
//!
//! - [Dependency policy](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/docs/SDK_DEPENDENCY_POLICY.md)
//! - [Proofs, performance and release evidence](https://github.com/billlza/q-periapt/blob/main/docs/EVIDENCE_INDEX.md)
//! - [Changelog](https://github.com/billlza/q-periapt/blob/main/CHANGELOG.md)

use q_periapt_core::{Error, Kem, PreparedKem, Xof256, ZeroizingBytes, SHARED_SECRET_LEN};
use q_periapt_mlkem_native_sys::{
    Error as NativeMlKemError, MlKem1024 as NativeMlKem1024, MlKem512 as NativeMlKem512,
    MlKem768 as NativeMlKem768,
};
use sha3::{Digest, Sha3_256};
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use x25519_dalek::{PublicKey, StaticSecret};

// Keep the SDK on the existing backend boundary, including for optional operations.
#[cfg(any(feature = "prepared-peer", feature = "portable-one-shot"))]
#[doc(hidden)]
pub mod prepared_peer {
    pub use q_periapt_mlkem_native_sys::PeerSha3;
    #[cfg(feature = "prepared-peer")]
    pub use q_periapt_mlkem_native_sys::{Error as NativeError, PreparedPublicKey768};
}

#[cfg(any(feature = "aws-lc-policy", feature = "aws-lc-x25519"))]
mod aws_lc;
#[cfg(feature = "aws-lc-x25519")]
pub use aws_lc::AwsLcX25519;
#[cfg(feature = "aws-lc-policy")]
pub use aws_lc::{AwsLcPolicyVerifier, PreparedAwsLcPolicyVerifier};

mod contextbound_key;
pub use contextbound_key::{ExpandedKeyImportError, PreparedMlKem768Key};
mod streaming_sha3;
pub use streaming_sha3::StreamingSha3_256Xof;

const _: [(); 64] = [(); q_periapt_mlkem_native_sys::KEY_GENERATION_SEED_LEN];
const _: [(); 32] = [(); q_periapt_mlkem_native_sys::ENCAPSULATION_SEED_LEN];
const _: [(); SHARED_SECRET_LEN] = [(); q_periapt_mlkem_native_sys::SHARED_SECRET_LEN];

fn map_mlkem_error(error: NativeMlKemError) -> Error {
    match error {
        NativeMlKemError::InvalidPublicKey => Error::InvalidKeyShare,
        NativeMlKemError::Aliasing
        | NativeMlKemError::InvalidDecapsulationKey
        | NativeMlKemError::KeyGenerationFailed
        | NativeMlKemError::OutOfMemory
        | NativeMlKemError::UnexpectedStatus(_) => Error::Backend,
    }
}

#[cfg(test)]
mod xwing_kat;

// Multi-backend differential: mlkem-native vs the independent RustCrypto `ml-kem`
// implementation (byte-identical keygen/encaps/decaps under FIPS 203).
#[cfg(test)]
mod differential;

// NIST ACVP (FIPS 203) ground-truth conformance vectors for ML-KEM-768.
#[cfg(test)]
mod acvp;

// Generative property-based tests of combiner / hybrid-KEM invariants.
#[cfg(test)]
mod proptests;

// ContextBound combiner reference vectors (positive KAT, independently cross-checked).
#[cfg(test)]
mod contextbound_kat;

// Enhanced-mode suite (ML-KEM-1024 + X25519) end-to-end pinned KAT.
#[cfg(test)]
mod enhanced_kat;

// Optional, off-by-default backends (see Cargo.toml [features]).
#[cfg(feature = "slh-dsa")]
mod slhdsa;
#[cfg(feature = "slh-dsa")]
pub use slhdsa::{SlhDsaSha2_128s, SlhDsaSha2_192s, SlhDsaSha2_256s, SLH_DSA_BACKEND_ALGORITHMS};

mod mldsa;
pub use mldsa::{
    MlDsa44, MlDsa65, MlDsa87, PreparedMlDsa65Signer, PreparedMlDsa65Verifier,
    ML_DSA_44_KEYGEN_SEED_LEN, ML_DSA_44_SIGN_RAND_LEN, ML_DSA_44_SIG_LEN, ML_DSA_44_SK_LEN,
    ML_DSA_44_VK_LEN, ML_DSA_65_KEYGEN_SEED_LEN, ML_DSA_65_SIGN_RAND_LEN, ML_DSA_65_SIG_LEN,
    ML_DSA_65_SK_LEN, ML_DSA_65_VK_LEN, ML_DSA_87_KEYGEN_SEED_LEN, ML_DSA_87_SIGN_RAND_LEN,
    ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN, ML_DSA_87_VK_LEN, ML_DSA_BACKEND_ALGORITHMS,
};

// NIST ACVP (FIPS 205) ground-truth conformance vectors for SLH-DSA-SHA2-{128,192,256}s.
#[cfg(all(test, feature = "slh-dsa"))]
mod acvp_slhdsa;

/// X25519 public-key / secret-key / ciphertext length, bytes.
pub const X25519_LEN: usize = 32;

/// Default concrete hybrid suite exposed by the fixed FFI/WASM product surfaces.
pub const DEFAULT_SUITE_ID: &[u8] = b"ML-KEM-768+X25519";

/// Default concrete hybrid suite as a NUL-terminated C string.
pub const DEFAULT_SUITE_ID_CSTR: &[u8] = b"ML-KEM-768+X25519\0";

/// Exact `mlkem-native` implementation selected for this compilation target.
pub const ML_KEM_IMPLEMENTATION_ID: &str = q_periapt_mlkem_native_sys::IMPLEMENTATION_ID;

/// ML-KEM implementation selected at runtime, including CPU/OS admission for
/// the Linux AVX2 and AVX-512 candidates.
pub fn ml_kem_active_implementation_id() -> &'static str {
    q_periapt_mlkem_native_sys::active_implementation_id()
}

#[inline]
fn to_arr<const N: usize>(s: &[u8]) -> Result<[u8; N], Error> {
    <[u8; N]>::try_from(s).map_err(|_| Error::InvalidLength)
}

#[inline]
fn to_zeroizing<const N: usize>(s: &[u8]) -> Result<ZeroizingBytes<N>, Error> {
    if s.len() != N {
        return Err(Error::InvalidLength);
    }
    let mut owned = ZeroizingBytes::zeroed();
    owned.as_mut_bytes().copy_from_slice(s);
    Ok(owned)
}

#[inline]
fn write_exact(dst: &mut [u8], src: &[u8]) -> Result<(), Error> {
    if dst.len() != src.len() {
        return Err(Error::InvalidLength);
    }
    dst.copy_from_slice(src);
    Ok(())
}

#[inline]
fn sha3_256(data: &[u8]) -> [u8; SHARED_SECRET_LEN] {
    Sha3_256::digest(data).into()
}

#[inline]
fn shake256_zeroizing<const N: usize>(data: &[u8]) -> ZeroizingBytes<N> {
    let mut state = Shake256::default();
    Update::update(&mut state, data);
    let mut reader = state.finalize_xof();
    let mut output = ZeroizingBytes::<N>::zeroed();
    XofReader::read(&mut reader, output.as_mut_bytes());
    output
}

#[cfg(test)]
fn shake256<const N: usize>(data: &[u8]) -> [u8; N] {
    *shake256_zeroizing::<N>(data).as_bytes()
}

/// Anchors each backend family's registry to a single macro invocation,
/// crate-wide.
///
/// `macro_rules!` expands where it is invoked, so a `*_BACKEND_ALGORITHMS` const
/// is only ever the registry of *its own* module. A second invocation of a
/// declaration macro in a different module would expand a second const there —
/// a fully working backend in a registry every consumer, including
/// `q-periapt-cli`'s CBOM, is unaware of. Trait coherence is the one crate-wide
/// namespace a declarative macro can write into, so each declaration macro
/// defines its registry as the associated const of `impl ... for ()` and
/// publishes `*_BACKEND_ALGORITHMS` by reading that back. A second invocation,
/// in any module of this crate, is then `error[E0119]: conflicting
/// implementations` at the anchor rather than a silent second registry.
///
/// Each family gets its own anchor trait, so the three macros do not collide
/// with each other; none of them is `#[macro_export]`ed, so every invocation
/// that can exist is inside this crate and hits the same anchor.
pub(crate) trait MlKemBackendRegistry {
    /// The FIPS 203 identifiers of every ML-KEM backend this crate declares.
    const ALGORITHMS: &'static [&'static str];
}

/// The ML-DSA half of the registry anchor — see [`MlKemBackendRegistry`].
pub(crate) trait MlDsaBackendRegistry {
    /// The FIPS 204 algorithms of every ML-DSA backend this crate declares.
    const ALGORITHMS: &'static [q_periapt_sig::SigAlg];
}

/// The SLH-DSA half of the registry anchor — see [`MlKemBackendRegistry`].
#[cfg(feature = "slh-dsa")]
pub(crate) trait SlhDsaBackendRegistry {
    /// The FIPS 205 algorithms of every SLH-DSA backend this crate declares.
    const ALGORITHMS: &'static [q_periapt_sig::SigAlg];
}

/// Declares every ML-KEM (FIPS 203) backend over an `mlkem-native` parameter
/// type, and the registry of the algorithms they report.
///
/// Per parameter set it expands the public length constants, the unit struct,
/// its seed-deterministic `generate` associated fn, and the [`Kem`] impl. All
/// parameter sets share this boilerplate (validated expanded-key import,
/// C2PRI ⇒ ciphertext-binding), differing only in module and byte lengths — so
/// they are generated from one definition rather than hand-copied.
///
/// One invocation declares them all, so a parameter set added to it lands in
/// [`ML_KEM_BACKEND_ALGORITHMS`] from the same `$alg` literal its
/// `Kem::algorithm` returns. The macro has exactly one rule — the per-backend
/// expansion is inlined into that rule's repetition rather than reachable as a
/// second rule or a macro of its own — so no invocation can declare a backend
/// without also expanding the registry, and the registry it expands is anchored
/// by [`MlKemBackendRegistry`] so that a second invocation anywhere in this
/// crate fails to compile instead of registering elsewhere.
macro_rules! mlkem_backends {
    ($(
        {
            $name:ident, $native:ident, $alg:literal,
            $pk_len:ident = $pk:literal,
            $sk_len:ident = $sk:literal,
            $ct_len:ident = $ct:literal,
            $seed_len:ident = $seed:literal,
            $rand_len:ident = $rand:literal,
            $struct_doc:literal
        }
    ),+ $(,)?) => {
        $(
            /// Encapsulation-key (public key) length in bytes.
            pub const $pk_len: usize = $pk;
            /// Decapsulation-key (secret key) length in bytes.
            pub const $sk_len: usize = $sk;
            /// Ciphertext length in bytes.
            pub const $ct_len: usize = $ct;
            /// Key-generation seed length in bytes (FIPS 203 `d || z`).
            pub const $seed_len: usize = $seed;
            /// Encapsulation randomness length in bytes.
            pub const $rand_len: usize = $rand;

            const _: [(); $pk] = [(); $native::PUBLIC_KEY_LEN];
            const _: [(); $sk] = [(); $native::DECAPSULATION_KEY_LEN];
            const _: [(); $ct] = [(); $native::CIPHERTEXT_LEN];

            #[doc = $struct_doc]
            #[derive(Clone, Copy, Debug, Default)]
            pub struct $name;

            impl $name {
                /// Deterministically generate a key pair from a 64-byte seed.
                /// Returns `(decapsulation_key, encapsulation_key)`.
                ///
                /// The decapsulation key is returned **by value** as a plain array,
                /// so wiping every copy the return path materializes is the
                /// caller's responsibility. Long-term keying paths should prefer
                /// [`Self::generate_zeroizing`], which keeps the secret inside one
                /// zeroizing heap owner end to end.
                ///
                /// # Errors
                ///
                /// Returns [`Error::Backend`] if the pinned primitive cannot
                /// complete deterministic key generation.
                pub fn generate(
                    seed: [u8; $seed_len],
                ) -> Result<([u8; $sk_len], [u8; $pk_len]), Error> {
                    let seed = ZeroizingBytes::from_bytes(seed);
                    let (decapsulation_key, encapsulation_key) =
                        Self::generate_zeroizing(seed.as_bytes())?;
                    Ok((*decapsulation_key.as_bytes(), encapsulation_key))
                }

                /// Deterministically generate a key pair from a borrowed 64-byte
                /// seed, returning `(decapsulation_key, encapsulation_key)` with
                /// the secret held in one stable zeroizing heap owner.
                ///
                /// The seed is borrowed (no by-value copy crosses this boundary)
                /// and the expanded decapsulation key is written by the primitive
                /// directly into the boxed [`ZeroizingBytes`] — mirroring
                /// [`MlKem768XWingSeed::prepare`], moving the owner afterwards
                /// moves only the box pointer, never the secret bytes, so no
                /// unwiped stack copy of the key is left behind.
                ///
                /// # Errors
                ///
                /// Returns [`Error::Backend`] if the pinned primitive cannot
                /// complete deterministic key generation.
                pub fn generate_zeroizing(
                    seed: &[u8; $seed_len],
                ) -> Result<(Box<ZeroizingBytes<$sk_len>>, [u8; $pk_len]), Error> {
                    let mut encapsulation_key = [0u8; $pk_len];
                    let mut decapsulation_key = Box::new(ZeroizingBytes::<$sk_len>::zeroed());
                    $native::keypair_derand(
                        seed,
                        &mut encapsulation_key,
                        decapsulation_key.as_mut_bytes(),
                    )
                    .map_err(map_mlkem_error)?;
                    Ok((decapsulation_key, encapsulation_key))
                }
            }

            impl Kem for $name {
                const C2PRI: bool = true; // ML-KEM's primitive has FO ciphertext self-binding.
                                          // This backend accepts arbitrary FIPS-expanded decapsulation keys. The expanded key
                                          // format exposes rejection-seed material that can be adversarially imported/cached
                                          // outside the seed-derived X-Wing key schedule. Use ContextBound for this raw-key
                                          // backend; use MlKem768XWingSeed for byte-exact X-Wing compatibility.
                const COMPAT_XWING_SAFE: bool = false;

                fn algorithm(&self) -> &'static str {
                    $alg
                }

                fn encapsulate(
                    &self,
                    pk: &[u8],
                    randomness: &[u8],
                    ct: &mut [u8],
                    ss: &mut [u8],
                ) -> Result<(), Error> {
                    if ct.len() != $ct_len || ss.len() != SHARED_SECRET_LEN {
                        return Err(Error::InvalidLength);
                    }
                    let public_key = to_arr::<$pk_len>(pk)?;
                    let randomness = to_zeroizing::<$rand_len>(randomness)?;
                    let mut ciphertext = [0u8; $ct_len];
                    let mut shared_secret = ZeroizingBytes::<SHARED_SECRET_LEN>::zeroed();
                    $native::encapsulate_derand(
                        &public_key,
                        randomness.as_bytes(),
                        &mut ciphertext,
                        shared_secret.as_mut_bytes(),
                    )
                    .map_err(map_mlkem_error)?;
                    write_exact(ct, &ciphertext)?;
                    write_exact(ss, shared_secret.as_bytes())
                }

                fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), Error> {
                    if ss.len() != SHARED_SECRET_LEN {
                        return Err(Error::InvalidLength);
                    }
                    let decapsulation_key = to_zeroizing::<$sk_len>(sk)?;
                    let ciphertext = to_arr::<$ct_len>(ct)?;
                    let mut shared_secret = ZeroizingBytes::<SHARED_SECRET_LEN>::zeroed();
                    $native::decapsulate(
                        decapsulation_key.as_bytes(),
                        &ciphertext,
                        shared_secret.as_mut_bytes(),
                    )
                    .map_err(map_mlkem_error)?;
                    write_exact(ss, shared_secret.as_bytes())
                }
            }
        )+

        // The crate's one ML-KEM registry, defined as a crate-wide-unique trait
        // impl so that a second `mlkem_backends!` invocation -- in this module
        // or any other -- is `error[E0119]: conflicting implementations` rather
        // than a second registry const in a module nothing reads.
        impl crate::MlKemBackendRegistry for () {
            const ALGORITHMS: &'static [&'static str] = &[$($alg),+];
        }

        /// The FIPS 203 identifier of every ML-KEM backend declared through
        /// `mlkem_backends!`, in declaration order.
        ///
        /// Generated by the same invocation that defines those backends, from
        /// the same literal each one's [`Kem::algorithm`] returns, so a
        /// parameter set added there is in this slice by construction. The macro
        /// has one rule, which always expands this const, and the const reads it
        /// back from the crate-wide-unique anchor impl above — so this is the
        /// crate's only ML-KEM registry, whichever module the invocation is
        /// written in.
        ///
        /// It is **not** an inventory of the crate: [`MlKem768XWingSeed`],
        /// [`X25519`] and [`Sha3_256Xof`] are hand-written impls and are
        /// absent, and a further backend written as a hand-written `impl Kem`
        /// would be absent too. It is also a list of identifiers, not of types:
        /// two backends reporting the same identifier appear once.
        pub const ML_KEM_BACKEND_ALGORITHMS: &[&str] =
            <() as crate::MlKemBackendRegistry>::ALGORITHMS;
    };
}

mlkem_backends!(
    {
        MlKem768,
        NativeMlKem768,
        "ML-KEM-768",
        ML_KEM_768_PK_LEN = 1184,
        ML_KEM_768_SK_LEN = 2400,
        ML_KEM_768_CT_LEN = 1088,
        ML_KEM_768_KEYGEN_SEED_LEN = 64,
        ML_KEM_768_ENCAPS_RAND_LEN = 32,
        "ML-KEM-768 backend (FIPS 203) via the target-selected mlkem-native integration."
    },
    {
        MlKem1024,
        NativeMlKem1024,
        "ML-KEM-1024",
        ML_KEM_1024_PK_LEN = 1568,
        ML_KEM_1024_SK_LEN = 3168,
        ML_KEM_1024_CT_LEN = 1568,
        ML_KEM_1024_KEYGEN_SEED_LEN = 64,
        ML_KEM_1024_ENCAPS_RAND_LEN = 32,
        "ML-KEM-1024 backend (FIPS 203, NIST level 5) via the target-selected mlkem-native integration — the enhanced-mode KEM."
    },
    {
        MlKem512,
        NativeMlKem512,
        "ML-KEM-512",
        ML_KEM_512_PK_LEN = 800,
        ML_KEM_512_SK_LEN = 1632,
        ML_KEM_512_CT_LEN = 768,
        ML_KEM_512_KEYGEN_SEED_LEN = 64,
        ML_KEM_512_ENCAPS_RAND_LEN = 32,
        "ML-KEM-512 backend (FIPS 203, NIST level 1) via the target-selected mlkem-native integration — the smallest parameter set."
    },
);

/// X-Wing seed decapsulation key length, bytes.
pub const ML_KEM_768_XWING_SEED_LEN: usize = 32;

/// ML-KEM-768 backend whose decapsulation key is the 32-byte X-Wing seed format.
///
/// `CompatXWing` is sound only when the omitted PQ fields are self-bound by the key
/// schedule. This backend derives the FIPS 203 `(d || z)` seed from a single 32-byte
/// seed with SHAKE-256, matching X-Wing's seed-derived key format; it never accepts an
/// arbitrary expanded ML-KEM decapsulation key from the caller.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlKem768XWingSeed;

#[inline]
fn mlkem768_xwing_dz(
    seed: &[u8; ML_KEM_768_XWING_SEED_LEN],
) -> ZeroizingBytes<ML_KEM_768_KEYGEN_SEED_LEN> {
    shake256_zeroizing::<ML_KEM_768_KEYGEN_SEED_LEN>(seed)
}

/// Process-local prepared ML-KEM-768 X-Wing key.
///
/// This owner contains the seed-derived 2400-byte expanded decapsulation key
/// and its paired public encapsulation key. The expanded key is held only in
/// zeroizing RAII storage and is erased on drop. It intentionally implements
/// neither `Clone`, `Copy`, nor `Debug`, and its fields are private: callers can
/// create it only through [`MlKem768XWingSeed::prepare`] from the stable 32-byte
/// seed representation, never from arbitrary expanded-key bytes.
///
/// ```compile_fail
/// use q_periapt_backends::{MlKem768XWingSeed, ML_KEM_768_XWING_SEED_LEN};
/// use q_periapt_core::ZeroizingBytes;
/// let key = MlKem768XWingSeed::prepare(ZeroizingBytes::from_bytes(
///     [7; ML_KEM_768_XWING_SEED_LEN],
/// ))?;
/// let duplicate = key.clone();
/// # Ok::<(), q_periapt_core::Error>(())
/// ```
///
/// ```compile_fail
/// use q_periapt_backends::{MlKem768XWingSeed, ML_KEM_768_XWING_SEED_LEN};
/// use q_periapt_core::ZeroizingBytes;
/// let key = MlKem768XWingSeed::prepare(ZeroizingBytes::from_bytes(
///     [7; ML_KEM_768_XWING_SEED_LEN],
/// ))?;
/// println!("{key:?}");
/// # Ok::<(), q_periapt_core::Error>(())
/// ```
///
/// ```compile_fail
/// use q_periapt_backends::{
///     PreparedMlKem768XWingKey, ML_KEM_768_PK_LEN, ML_KEM_768_SK_LEN,
/// };
/// use q_periapt_core::ZeroizingBytes;
/// let key = PreparedMlKem768XWingKey {
///     expanded_decapsulation_key: Box::new(ZeroizingBytes::<ML_KEM_768_SK_LEN>::zeroed()),
///     encapsulation_key: [0; ML_KEM_768_PK_LEN],
/// };
/// ```
pub struct PreparedMlKem768XWingKey {
    expanded_decapsulation_key: Box<ZeroizingBytes<ML_KEM_768_SK_LEN>>,
    encapsulation_key: [u8; ML_KEM_768_PK_LEN],
}

impl PreparedMlKem768XWingKey {
    /// Borrow the public encapsulation key paired with this prepared owner.
    #[must_use]
    pub fn encapsulation_key(&self) -> &[u8; ML_KEM_768_PK_LEN] {
        &self.encapsulation_key
    }
}

impl MlKem768XWingSeed {
    /// Expand an owned 32-byte X-Wing seed exactly once into a process-local
    /// prepared decapsulation key and its paired public key.
    ///
    /// The stable serialized private-key representation remains the 32-byte
    /// seed used by [`Self::generate`]. The 2400-byte expanded form never crosses
    /// this strongly typed owner and is securely erased when the owner is
    /// dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] if deterministic ML-KEM key generation fails.
    pub fn prepare(
        seed: ZeroizingBytes<ML_KEM_768_XWING_SEED_LEN>,
    ) -> Result<PreparedMlKem768XWingKey, Error> {
        let key_generation_seed = mlkem768_xwing_dz(seed.as_bytes());
        let mut encapsulation_key = [0u8; ML_KEM_768_PK_LEN];
        // Keep the large expanded key at one stable allocation: moving the
        // prepared owner then moves only this pointer, rather than copying 2400
        // secret bytes through successive stack frames before final Drop.
        let mut expanded_decapsulation_key =
            Box::new(ZeroizingBytes::<ML_KEM_768_SK_LEN>::zeroed());
        NativeMlKem768::keypair_derand(
            key_generation_seed.as_bytes(),
            &mut encapsulation_key,
            expanded_decapsulation_key.as_mut_bytes(),
        )
        .map_err(map_mlkem_error)?;
        Ok(PreparedMlKem768XWingKey {
            expanded_decapsulation_key,
            encapsulation_key,
        })
    }

    /// Deterministically generate a key pair from a 32-byte X-Wing seed.
    /// Returns `(seed_decapsulation_key, encapsulation_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] if expansion or deterministic ML-KEM key
    /// generation fails.
    pub fn generate(
        seed: [u8; ML_KEM_768_XWING_SEED_LEN],
    ) -> Result<([u8; ML_KEM_768_XWING_SEED_LEN], [u8; ML_KEM_768_PK_LEN]), Error> {
        let prepared = Self::prepare(ZeroizingBytes::from_bytes(seed))?;
        Ok((seed, *prepared.encapsulation_key()))
    }
}

impl Kem for MlKem768XWingSeed {
    const C2PRI: bool = true;
    const COMPAT_XWING_SAFE: bool = true;

    fn algorithm(&self) -> &'static str {
        "ML-KEM-768(seed-dk)"
    }

    fn encapsulate(
        &self,
        pk: &[u8],
        randomness: &[u8],
        ct: &mut [u8],
        ss: &mut [u8],
    ) -> Result<(), Error> {
        MlKem768.encapsulate(pk, randomness, ct, ss)
    }

    fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), Error> {
        let seed = to_zeroizing::<ML_KEM_768_XWING_SEED_LEN>(sk)?;
        let prepared = Self::prepare(seed)?;
        self.decapsulate_prepared(&prepared, ct, ss)
    }
}

impl PreparedKem for MlKem768XWingSeed {
    type PreparedKey = PreparedMlKem768XWingKey;

    fn prepared_encapsulation_key<'a>(&self, key: &'a Self::PreparedKey) -> &'a [u8] {
        key.encapsulation_key()
    }

    fn decapsulate_prepared(
        &self,
        key: &Self::PreparedKey,
        ct: &[u8],
        ss: &mut [u8],
    ) -> Result<(), Error> {
        if ss.len() != SHARED_SECRET_LEN {
            return Err(Error::InvalidLength);
        }
        let ciphertext = to_arr::<ML_KEM_768_CT_LEN>(ct)?;
        let mut shared_secret = ZeroizingBytes::<SHARED_SECRET_LEN>::zeroed();
        NativeMlKem768::decapsulate(
            key.expanded_decapsulation_key.as_bytes(),
            &ciphertext,
            shared_secret.as_mut_bytes(),
        )
        .map_err(map_mlkem_error)?;
        write_exact(ss, shared_secret.as_bytes())
    }
}

/// X25519 ECDH-as-KEM backend (deterministic from a 32-byte scalar).
#[derive(Clone, Copy, Debug, Default)]
pub struct X25519;

impl X25519 {
    /// Derive only the public key from a borrowed secret scalar.
    /// The primitive's internal scalar copy is erased by `x25519-dalek/zeroize`.
    #[must_use]
    pub fn public_key(secret: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
        PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
    }

    /// Deterministically derive a key pair from a 32-byte secret scalar.
    /// Returns `(secret_key, public_key)`.
    #[must_use]
    pub fn generate(secret: [u8; X25519_LEN]) -> ([u8; X25519_LEN], [u8; X25519_LEN]) {
        let s = StaticSecret::from(secret);
        let p = PublicKey::from(&s);
        (s.to_bytes(), p.to_bytes())
    }
}

impl Kem for X25519 {
    // Both capabilities default to false. X25519 is valid as the traditional
    // slot whose ct/pk CompatXWing absorbs, but cannot occupy the omitted first slot.

    fn algorithm(&self) -> &'static str {
        "X25519"
    }

    fn encapsulate(
        &self,
        pk: &[u8],
        randomness: &[u8],
        ct: &mut [u8],
        ss: &mut [u8],
    ) -> Result<(), Error> {
        // The ephemeral scalar is the caller-supplied randomness; the ciphertext
        // is the ephemeral public key.
        let eph = StaticSecret::from(to_arr::<X25519_LEN>(randomness)?);
        let peer = PublicKey::from(to_arr::<X25519_LEN>(pk)?);
        let eph_pub = PublicKey::from(&eph);
        let shared = eph.diffie_hellman(&peer);
        // Reject a low-order / non-contributory peer key (all-zero shared secret). The hybrid would
        // still be safe via ML-KEM, but a zero classical leg must never key — defense-in-depth.
        if !shared.was_contributory() {
            return Err(Error::InvalidKeyShare);
        }
        write_exact(ct, eph_pub.as_bytes())?;
        write_exact(ss, shared.as_bytes())
    }

    fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), Error> {
        let secret = StaticSecret::from(to_arr::<X25519_LEN>(sk)?);
        let eph_pub = PublicKey::from(to_arr::<X25519_LEN>(ct)?);
        let shared = secret.diffie_hellman(&eph_pub);
        if !shared.was_contributory() {
            return Err(Error::InvalidKeyShare);
        }
        write_exact(ss, shared.as_bytes())
    }
}

/// Inline staging capacity for [`Sha3_256Xof`]. The CompatXWing / X-Wing combiner
/// input is a single 134-byte SHA3-256 block, so this keeps that path — the only
/// performance-sensitive one — entirely on the stack (no heap allocation).
const SHA3_XOF_INLINE_CAP: usize = 200;

/// Maximum number of disjoint secret transcript ranges tracked without falling
/// back to erasing the entire staging buffer. The combiner's two component
/// secrets plus conservatively sensitive caller context require three entries;
/// the extra entry keeps the generic XOF surface useful without making the
/// hot-path state dynamically allocated.
const SHA3_XOF_SECRET_RANGE_CAP: usize = 4;

/// SHA3-256-based [`Xof256`] for the combiner (fixed 32-byte output), via RustCrypto.
///
/// The digest backend exposes one-shot SHA3-256, so absorbed chunks are staged
/// contiguously and hashed at finalize; SHA3-256 over the concatenation equals the
/// incremental hash, so the digest is byte-identical to X-Wing. The hot path — the
/// 134-byte single-block CompatXWing combiner — stages into a fixed inline buffer
/// and **never allocates**; only the larger multi-KB ContextBound transcript spills
/// to the heap. This makes the X-Wing-compatible combiner allocation-free: it does
/// the minimal single-block Keccak work with no per-`update` sponge bookkeeping and
/// no heap traffic, while producing identical bytes.
pub struct Sha3_256Xof {
    inline: [u8; SHA3_XOF_INLINE_CAP],
    inline_len: usize,
    spill: Vec<u8>,
    secret_ranges: [(usize, usize); SHA3_XOF_SECRET_RANGE_CAP],
    secret_range_count: usize,
    wipe_all: bool,
}

impl Sha3_256Xof {
    fn staged_len(&self) -> usize {
        if self.spill.capacity() == 0 {
            self.inline_len
        } else {
            self.spill.len()
        }
    }

    fn record_secret_range(&mut self, len: usize) {
        if len == 0 || self.wipe_all {
            return;
        }
        let start = self.staged_len();
        let Some(end) = start.checked_add(len) else {
            self.wipe_all = true;
            return;
        };
        let Some(slot) = self.secret_ranges.get_mut(self.secret_range_count) else {
            self.wipe_all = true;
            return;
        };
        *slot = (start, end);
        self.secret_range_count += 1;
    }

    fn ranges_are_valid(&self, transcript_len: usize) -> bool {
        self.inline_len <= self.inline.len()
            && self.secret_range_count <= self.secret_ranges.len()
            && self
                .secret_ranges
                .iter()
                .take(self.secret_range_count)
                .all(|&(start, end)| start <= end && end <= transcript_len)
    }

    fn wipe_range_intersections(
        storage: &mut [u8],
        initialized_len: usize,
        ranges: &[(usize, usize); SHA3_XOF_SECRET_RANGE_CAP],
        range_count: usize,
    ) -> bool {
        if initialized_len > storage.len() || range_count > ranges.len() {
            return false;
        }
        for &(start, end) in ranges.iter().take(range_count) {
            let intersection_start = start.min(initialized_len);
            let intersection_end = end.min(initialized_len);
            if intersection_start < intersection_end {
                let Some(secret) = storage.get_mut(intersection_start..intersection_end) else {
                    return false;
                };
                q_periapt_core::secure_wipe(secret);
            }
        }
        true
    }

    fn wipe_live_spill_before_reallocation(&mut self) {
        if self.spill.is_empty() {
            return;
        }
        let spill_len = self.spill.len();
        let metadata_valid = self.secret_range_count <= self.secret_ranges.len()
            && self
                .secret_ranges
                .iter()
                .take(self.secret_range_count)
                .all(|&(start, end)| start <= end && end <= spill_len);
        if self.wipe_all
            || !metadata_valid
            || !Self::wipe_range_intersections(
                self.spill.as_mut_slice(),
                spill_len,
                &self.secret_ranges,
                self.secret_range_count,
            )
        {
            q_periapt_core::secure_wipe(self.spill.as_mut_slice());
        }
    }

    fn ensure_spill_capacity(&mut self, required: usize) {
        if self.spill.capacity() >= required {
            return;
        }
        let target_capacity = self
            .spill
            .capacity()
            .checked_mul(2)
            .map_or(required, |doubled| doubled.max(required));
        // Copy first, then volatile-wipe the secret-bearing ranges in the old
        // allocation before replacing it. This preserves secret hygiene even
        // for generic callers that did not pre-reserve the complete transcript.
        // Geometric growth retains Vec's amortized behavior for that generic
        // incremental path; an explicit initial reserve remains exact.
        let mut replacement = Vec::new();
        if replacement.try_reserve_exact(target_capacity).is_err() {
            self.wipe_and_abort();
        }
        replacement.extend_from_slice(&self.spill);
        self.wipe_live_spill_before_reallocation();
        self.spill = replacement;
    }

    fn wipe_and_abort(&mut self) -> ! {
        // A live slice and initialized Vec cannot legitimately exceed usize, so
        // callers use this for corrupted private state, impossible address-space
        // requests, and allocation failure. `abort` skips Drop, so wipe the live
        // staging copies synchronously before terminating.
        self.wipe_all = true;
        self.wipe_staged_secrets();
        std::process::abort()
    }

    fn append_bytes(&mut self, data: &[u8]) {
        // A known-large reservation selects heap staging before the first byte;
        // an unreserved transcript selects it when the inline buffer overflows.
        if self.spill.capacity() != 0 {
            let Some(required) = self.spill.len().checked_add(data.len()) else {
                self.wipe_and_abort();
            };
            self.ensure_spill_capacity(required);
            self.spill.extend_from_slice(data);
            return;
        }

        let Some(end) = self.inline_len.checked_add(data.len()) else {
            self.wipe_and_abort();
        };
        match self.inline.get_mut(self.inline_len..end) {
            Some(dst) => {
                dst.copy_from_slice(data);
                self.inline_len = end;
            }
            None => {
                // Inline capacity exceeded: migrate the initialized prefix. Keep
                // inline_len because the inline copy remains live until Drop and
                // may contain an earlier secret range that must also be erased.
                self.ensure_spill_capacity(end);
                let Some(staged) = self.inline.get(..self.inline_len) else {
                    self.wipe_and_abort();
                };
                self.spill.extend_from_slice(staged);
                self.spill.extend_from_slice(data);
            }
        }
    }

    fn wipe_staged_secrets(&mut self) {
        let transcript_len = self.staged_len();
        let spill_len = self.spill.len();
        let metadata_valid = self.ranges_are_valid(transcript_len);
        let selective_ok = metadata_valid
            && Self::wipe_range_intersections(
                &mut self.inline,
                self.inline_len,
                &self.secret_ranges,
                self.secret_range_count,
            )
            && Self::wipe_range_intersections(
                self.spill.as_mut_slice(),
                spill_len,
                &self.secret_ranges,
                self.secret_range_count,
            );

        if self.wipe_all || !selective_ok {
            // Metadata corruption, range overflow, or legacy/unclassified input
            // always falls back to the original whole-buffer erase behavior.
            q_periapt_core::secure_wipe(&mut self.inline);
            q_periapt_core::secure_wipe(self.spill.as_mut_slice());
        }
        self.inline_len = 0;
        self.secret_ranges = [(0, 0); SHA3_XOF_SECRET_RANGE_CAP];
        self.secret_range_count = 0;
        self.wipe_all = false;
    }
}

impl Drop for Sha3_256Xof {
    fn drop(&mut self) {
        // Erase every staging copy of explicitly secret or legacy/unclassified
        // input before releasing storage. Public transcript bytes need no volatile
        // erase; malformed range metadata fails closed to a whole-buffer wipe.
        self.wipe_staged_secrets();
    }
}

impl Default for Sha3_256Xof {
    fn default() -> Self {
        <Self as Xof256>::new()
    }
}

impl Xof256 for Sha3_256Xof {
    fn new() -> Self {
        Self {
            inline: [0u8; SHA3_XOF_INLINE_CAP],
            inline_len: 0,
            spill: Vec::new(),
            secret_ranges: [(0, 0); SHA3_XOF_SECRET_RANGE_CAP],
            secret_range_count: 0,
            wipe_all: false,
        }
    }

    fn reserve(&mut self, additional: usize) {
        // Stage a known-large transcript directly in its reserved allocation.
        // If absorption has started, migrate its initialized prefix once and
        // retain inline_len so Drop also erases any surviving inline secrets.
        // Later growth still wipes the replaced allocation before releasing it.
        let Some(required) = self.staged_len().checked_add(additional) else {
            self.wipe_and_abort();
        };
        if required > SHA3_XOF_INLINE_CAP {
            let migrate_inline = self.spill.capacity() == 0;
            self.ensure_spill_capacity(required);
            if migrate_inline {
                let Some(staged) = self.inline.get(..self.inline_len) else {
                    self.wipe_and_abort();
                };
                self.spill.extend_from_slice(staged);
            }
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        // Preserve the legacy contract conservatively: unclassified input may
        // contain secrets, so erase the complete staging buffer on Drop.
        self.wipe_all = true;
        self.append_bytes(data);
    }

    fn absorb_public(&mut self, data: &[u8]) {
        self.append_bytes(data);
    }

    fn absorb_secret(&mut self, data: &[u8]) {
        self.record_secret_range(data.len());
        self.append_bytes(data);
    }

    fn squeeze32(mut self) -> [u8; SHARED_SECRET_LEN] {
        if self.spill.capacity() == 0 {
            let Some(staged) = self.inline.get(..self.inline_len) else {
                self.wipe_and_abort();
            };
            sha3_256(staged)
        } else {
            sha3_256(&self.spill)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use q_periapt_sig::{Signer, Verifier};

    #[test]
    fn sha3_256_known_answer() {
        // SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
        let mut x = Sha3_256Xof::new();
        x.absorb_public(b"");
        let d = x.squeeze32();
        let expected = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
        let got: String = d.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn sha3_large_reserve_activates_spill_before_absorb() {
        let mut x = Sha3_256Xof::new();
        x.reserve(SHA3_XOF_INLINE_CAP + 1);

        assert!(x.spill.is_empty());
        assert!(x.spill.capacity() > SHA3_XOF_INLINE_CAP);

        x.absorb_public(b"prefix");
        assert_eq!(x.inline_len, 0);
        assert_eq!(x.spill, b"prefix");
        assert_eq!(x.squeeze32(), sha3_256(b"prefix"));
    }

    #[test]
    fn sha3_reserve_after_inline_absorb_migrates_prefix_once() {
        let mut x = Sha3_256Xof::new();
        x.absorb_public(b"prefix");
        x.reserve(SHA3_XOF_INLINE_CAP + 1);
        x.reserve(SHA3_XOF_INLINE_CAP + 32);
        x.absorb_public(b"suffix");

        assert_eq!(x.inline_len, b"prefix".len());
        assert_eq!(x.spill, b"prefixsuffix");
        assert_eq!(x.squeeze32(), sha3_256(b"prefixsuffix"));
    }

    #[test]
    fn sha3_reservation_boundaries_preserve_digest_and_inline_capacity() {
        for len in [
            0,
            1,
            134,
            SHA3_XOF_INLINE_CAP,
            SHA3_XOF_INLINE_CAP + 1,
            2500,
        ] {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let expected = sha3_256(&input);
            for reserve in [0, len, len + SHA3_XOF_INLINE_CAP + 1] {
                let mut x = Sha3_256Xof::new();
                x.reserve(reserve);
                x.absorb_public(&[]);
                x.absorb_secret(&[]);
                for chunk in input.chunks(31) {
                    x.absorb_secret(chunk);
                    x.reserve(0);
                }
                if len <= SHA3_XOF_INLINE_CAP && reserve <= SHA3_XOF_INLINE_CAP {
                    assert_eq!(x.spill.capacity(), 0);
                }
                assert_eq!(x.squeeze32(), expected, "len={len}, reserve={reserve}");
            }
        }
    }

    #[test]
    fn sha3_reserve_after_secret_preserves_wiping_of_both_copies() {
        let prefix = b"public-prefix";
        let secret = [0x5Au8; 32];
        let suffix = b"public-suffix";
        let mut x = Sha3_256Xof::new();
        x.absorb_public(prefix);
        x.absorb_secret(&secret);
        x.reserve(SHA3_XOF_INLINE_CAP + 1);
        x.absorb_public(suffix);

        let secret_start = prefix.len();
        let secret_end = secret_start + secret.len();
        assert_eq!(x.inline_len, secret_end);
        assert_eq!(&x.inline[secret_start..secret_end], &secret);
        assert_eq!(&x.spill[secret_start..secret_end], &secret);
        x.wipe_staged_secrets();

        assert_eq!(&x.inline[..secret_start], prefix);
        assert_eq!(&x.inline[secret_start..secret_end], &[0u8; 32]);
        assert_eq!(&x.spill[..secret_start], prefix);
        assert_eq!(&x.spill[secret_start..secret_end], &[0u8; 32]);
        assert_eq!(&x.spill[secret_end..], suffix);
    }

    #[test]
    fn sha3_staging_wipes_only_inline_secret_ranges() {
        let prefix = b"public-prefix";
        let secret = [0xA5u8; 32];
        let suffix = b"public-suffix";
        let mut x = Sha3_256Xof::new();
        x.absorb_public(prefix);
        x.absorb_secret(&secret);
        x.absorb_public(suffix);
        assert!(x.spill.is_empty());

        let secret_start = prefix.len();
        let secret_end = secret_start + secret.len();
        let suffix_end = secret_end + suffix.len();
        x.wipe_staged_secrets();

        assert_eq!(&x.inline[..secret_start], prefix);
        assert_eq!(&x.inline[secret_start..secret_end], &[0u8; 32]);
        assert_eq!(&x.inline[secret_end..suffix_end], suffix);
    }

    #[test]
    fn sha3_staging_wipes_inline_and_spill_secret_copies() {
        let prefix = b"public-prefix";
        let secret = [0x5Au8; 32];
        let suffix = vec![0xC3u8; SHA3_XOF_INLINE_CAP];
        let mut x = Sha3_256Xof::new();
        x.absorb_public(prefix);
        x.absorb_secret(&secret);
        x.absorb_public(&suffix);
        assert!(
            !x.spill.is_empty(),
            "large public suffix must trigger spill"
        );

        let secret_start = prefix.len();
        let secret_end = secret_start + secret.len();
        let suffix_end = secret_end + suffix.len();
        x.wipe_staged_secrets();

        assert_eq!(&x.inline[..secret_start], prefix);
        assert_eq!(&x.inline[secret_start..secret_end], &[0u8; 32]);
        assert_eq!(&x.spill[..secret_start], prefix);
        assert_eq!(&x.spill[secret_start..secret_end], &[0u8; 32]);
        assert_eq!(&x.spill[secret_end..suffix_end], suffix.as_slice());
    }

    #[test]
    fn sha3_staging_tracks_secret_that_triggers_and_follows_spill() {
        let prefix = vec![0x11u8; SHA3_XOF_INLINE_CAP - 4];
        let first_secret = [0x22u8; 16];
        let public_middle = b"middle";
        let second_secret = [0x33u8; 8];
        let mut x = Sha3_256Xof::new();
        x.absorb_public(&prefix);
        x.absorb_secret(&first_secret);
        x.absorb_public(public_middle);
        x.absorb_secret(&second_secret);
        assert!(!x.spill.is_empty());

        let first_start = prefix.len();
        let first_end = first_start + first_secret.len();
        let middle_end = first_end + public_middle.len();
        let second_end = middle_end + second_secret.len();
        x.wipe_staged_secrets();

        assert_eq!(&x.inline[..first_start], prefix.as_slice());
        assert_eq!(&x.inline[first_start..SHA3_XOF_INLINE_CAP], &[0u8; 4]);
        assert_eq!(&x.spill[..first_start], prefix.as_slice());
        assert_eq!(&x.spill[first_start..first_end], &[0u8; 16]);
        assert_eq!(&x.spill[first_end..middle_end], public_middle);
        assert_eq!(&x.spill[middle_end..second_end], &[0u8; 8]);
    }

    #[test]
    fn sha3_staging_range_overflow_and_invalid_metadata_wipe_all() {
        let mut x = Sha3_256Xof::new();
        for value in 0..=SHA3_XOF_SECRET_RANGE_CAP {
            x.absorb_public(&[0x40 + value as u8]);
            x.absorb_secret(&[0x80 + value as u8]);
        }
        assert!(x.wipe_all, "range-capacity exhaustion must fail closed");
        let initialized = x.inline_len;
        x.wipe_staged_secrets();
        assert_eq!(&x.inline[..initialized], vec![0u8; initialized]);

        let mut invalid = Sha3_256Xof::new();
        invalid.absorb_public(b"public");
        invalid.secret_ranges[0] = (1, usize::MAX);
        invalid.secret_range_count = 1;
        invalid.wipe_staged_secrets();
        assert_eq!(&invalid.inline[..b"public".len()], &[0u8; 6]);

        let mut arithmetic_overflow = Sha3_256Xof::new();
        arithmetic_overflow.absorb_public(b"public");
        arithmetic_overflow.record_secret_range(usize::MAX);
        assert!(
            arithmetic_overflow.wipe_all,
            "range arithmetic overflow must fail closed"
        );
        arithmetic_overflow.wipe_staged_secrets();
        assert_eq!(&arithmetic_overflow.inline[..b"public".len()], &[0u8; 6]);
    }

    #[test]
    fn sha3_staging_empty_secret_is_free_and_classification_preserves_digest() {
        let mut public_secret = Sha3_256Xof::new();
        public_secret.absorb_public(b"prefix");
        public_secret.absorb_secret(&[]);
        assert_eq!(public_secret.secret_range_count, 0);
        public_secret.absorb_secret(b"secret");
        public_secret.absorb_public(b"suffix");

        let mut legacy = Sha3_256Xof::new();
        legacy.absorb(b"prefix");
        legacy.absorb(b"secret");
        legacy.absorb(b"suffix");
        assert_eq!(public_secret.squeeze32(), legacy.squeeze32());
    }

    #[test]
    fn sha3_legacy_absorb_and_spill_range_overflow_wipe_every_live_byte() {
        let mut legacy = Sha3_256Xof::new();
        legacy.absorb(b"public-but-unclassified");
        legacy.absorb(b"secret");
        let inline_len = legacy.inline_len;
        assert!(legacy.wipe_all);
        legacy.wipe_staged_secrets();
        assert_eq!(&legacy.inline[..inline_len], vec![0u8; inline_len]);

        let mut overflow = Sha3_256Xof::new();
        overflow.absorb_public(&vec![0x71u8; SHA3_XOF_INLINE_CAP + 1]);
        for value in 0..=SHA3_XOF_SECRET_RANGE_CAP {
            overflow.absorb_secret(&[0x90 + value as u8]);
            overflow.absorb_public(&[0x30 + value as u8]);
        }
        assert!(overflow.wipe_all);
        let spill_len = overflow.spill.len();
        overflow.wipe_staged_secrets();
        assert_eq!(&overflow.spill[..spill_len], vec![0u8; spill_len]);
    }

    #[test]
    fn sha3_spill_reallocation_wipes_old_secret_ranges_and_grows_geometrically() {
        let prefix = vec![0x41u8; SHA3_XOF_INLINE_CAP + 1];
        let secret = [0x52u8; 16];
        let suffix = b"suffix";
        let mut x = Sha3_256Xof::new();
        x.absorb_public(&prefix);
        x.absorb_secret(&secret);
        x.absorb_public(suffix);

        let secret_start = prefix.len();
        let secret_end = secret_start + secret.len();
        let suffix_end = secret_end + suffix.len();
        x.wipe_live_spill_before_reallocation();
        assert_eq!(&x.spill[..secret_start], prefix.as_slice());
        assert_eq!(&x.spill[secret_start..secret_end], &[0u8; 16]);
        assert_eq!(&x.spill[secret_end..suffix_end], suffix);

        let mut growth = Sha3_256Xof::new();
        growth.absorb_public(&prefix);
        let old_capacity = growth.spill.capacity();
        let additional = old_capacity + 1 - growth.spill.len();
        growth.absorb_public(&vec![0x63u8; additional]);
        assert!(
            growth.spill.capacity() >= old_capacity * 2,
            "unreserved incremental spill growth must remain amortized"
        );
    }

    #[test]
    fn mlkem768_roundtrip() {
        let (sk, pk) = MlKem768::generate([7u8; 64]).unwrap();
        let kem = MlKem768;
        let mut ct = [0u8; ML_KEM_768_CT_LEN];
        let mut ss_e = [0u8; 32];
        kem.encapsulate(&pk, &[3u8; 32], &mut ct, &mut ss_e)
            .unwrap();
        let mut ss_d = [0u8; 32];
        kem.decapsulate(&sk, &ct, &mut ss_d).unwrap();
        assert_eq!(ss_e, ss_d, "ML-KEM-768 encaps/decaps must agree");
        assert_ne!(ss_e, [0u8; 32], "shared secret must be non-trivial");
    }

    #[test]
    fn xwing_serialized_and_prepared_keys_are_byte_equivalent() {
        let seed = [0x27u8; ML_KEM_768_XWING_SEED_LEN];
        let (serialized_seed, serialized_pk) = MlKem768XWingSeed::generate(seed).unwrap();
        assert_eq!(serialized_seed.len(), ML_KEM_768_XWING_SEED_LEN);

        let prepared = MlKem768XWingSeed::prepare(ZeroizingBytes::from_bytes(seed)).unwrap();
        assert_eq!(prepared.encapsulation_key(), &serialized_pk);
        assert!(
            core::mem::needs_drop::<PreparedMlKem768XWingKey>(),
            "the prepared expanded key must retain its zeroizing RAII owner"
        );

        let mut ciphertext = [0u8; ML_KEM_768_CT_LEN];
        let mut encapsulated_secret = [0u8; SHARED_SECRET_LEN];
        MlKem768XWingSeed
            .encapsulate(
                &serialized_pk,
                &[0x39; ML_KEM_768_ENCAPS_RAND_LEN],
                &mut ciphertext,
                &mut encapsulated_secret,
            )
            .unwrap();

        let mut serialized_secret = [0u8; SHARED_SECRET_LEN];
        MlKem768XWingSeed
            .decapsulate(&serialized_seed, &ciphertext, &mut serialized_secret)
            .unwrap();
        let mut prepared_secret = [0u8; SHARED_SECRET_LEN];
        MlKem768XWingSeed
            .decapsulate_prepared(&prepared, &ciphertext, &mut prepared_secret)
            .unwrap();

        assert_eq!(encapsulated_secret, serialized_secret);
        assert_eq!(serialized_secret, prepared_secret);

        fn consume_prepared(key: PreparedMlKem768XWingKey) -> [u8; ML_KEM_768_PK_LEN] {
            *key.encapsulation_key()
        }
        assert_eq!(consume_prepared(prepared), serialized_pk);
    }

    #[test]
    fn xwing_prepared_key_preserves_implicit_rejection() {
        let prepared = MlKem768XWingSeed::prepare(ZeroizingBytes::from_bytes(
            [0x41; ML_KEM_768_XWING_SEED_LEN],
        ))
        .unwrap();
        let mut valid_ciphertext = [0u8; ML_KEM_768_CT_LEN];
        let mut valid_secret = [0u8; SHARED_SECRET_LEN];
        MlKem768XWingSeed
            .encapsulate(
                prepared.encapsulation_key(),
                &[0x52; ML_KEM_768_ENCAPS_RAND_LEN],
                &mut valid_ciphertext,
                &mut valid_secret,
            )
            .unwrap();

        let mut invalid_ciphertext = valid_ciphertext;
        invalid_ciphertext[ML_KEM_768_CT_LEN / 2] ^= 1;
        let mut rejected_a = [0u8; SHARED_SECRET_LEN];
        let mut rejected_b = [0u8; SHARED_SECRET_LEN];
        MlKem768XWingSeed
            .decapsulate_prepared(&prepared, &invalid_ciphertext, &mut rejected_a)
            .unwrap();
        MlKem768XWingSeed
            .decapsulate_prepared(&prepared, &invalid_ciphertext, &mut rejected_b)
            .unwrap();

        assert_eq!(rejected_a, rejected_b);
        assert_ne!(rejected_a, valid_secret);
    }

    #[test]
    fn concurrent_xwing_prepared_keys_are_independent() {
        let workers = [
            (0x61u8, 0x71u8),
            (0x62u8, 0x72u8),
            (0x63u8, 0x73u8),
            (0x64u8, 0x74u8),
        ]
        .map(|(seed_byte, coins_byte)| {
            std::thread::spawn(move || {
                let prepared = MlKem768XWingSeed::prepare(ZeroizingBytes::from_bytes(
                    [seed_byte; ML_KEM_768_XWING_SEED_LEN],
                ))
                .unwrap();
                let public_key = *prepared.encapsulation_key();
                let mut ciphertext = [0u8; ML_KEM_768_CT_LEN];
                let mut encapsulated = [0u8; SHARED_SECRET_LEN];
                MlKem768XWingSeed
                    .encapsulate(
                        &public_key,
                        &[coins_byte; ML_KEM_768_ENCAPS_RAND_LEN],
                        &mut ciphertext,
                        &mut encapsulated,
                    )
                    .unwrap();
                let mut decapsulated = [0u8; SHARED_SECRET_LEN];
                MlKem768XWingSeed
                    .decapsulate_prepared(&prepared, &ciphertext, &mut decapsulated)
                    .unwrap();
                assert_eq!(encapsulated, decapsulated);
                (public_key, ciphertext, decapsulated)
            })
        });

        let results = workers.map(|worker| worker.join().unwrap());
        for left in 0..results.len() {
            for right in (left + 1)..results.len() {
                assert_ne!(results[left].0, results[right].0);
                assert_ne!(results[left].1, results[right].1);
                assert_ne!(results[left].2, results[right].2);
            }
        }
    }

    #[test]
    fn mlkem_algorithm_strings() {
        // `algorithm()` is generated from the `mlkem_backends!` `$alg` literal — pin the
        // three strings so a future macro edit can't silently relabel a backend.
        assert_eq!(MlKem512.algorithm(), "ML-KEM-512");
        assert_eq!(MlKem768.algorithm(), "ML-KEM-768");
        assert_eq!(MlKem1024.algorithm(), "ML-KEM-1024");
    }

    #[test]
    fn x25519_roundtrip() {
        let (sk, pk) = X25519::generate([9u8; 32]);
        let kem = X25519;
        let mut ct = [0u8; 32];
        let mut ss_e = [0u8; 32];
        kem.encapsulate(&pk, &[5u8; 32], &mut ct, &mut ss_e)
            .unwrap();
        let mut ss_d = [0u8; 32];
        kem.decapsulate(&sk, &ct, &mut ss_d).unwrap();
        assert_eq!(ss_e, ss_d, "X25519 encaps/decaps must agree");
    }

    #[test]
    fn x25519_rejects_low_order_point() {
        // The all-zero public key is a low-order point: the DH yields an all-zero (non-contributory)
        // shared secret, which must be rejected rather than keyed.
        let low_order = [0u8; 32];
        let (mut ct, mut ss) = ([0u8; 32], [0u8; 32]);
        assert!(
            X25519
                .encapsulate(&low_order, &[5u8; 32], &mut ct, &mut ss)
                .is_err(),
            "encaps to a low-order pk must fail"
        );
        let (sk, _) = X25519::generate([9u8; 32]);
        assert!(
            X25519.decapsulate(&sk, &low_order, &mut ss).is_err(),
            "decaps of a low-order ct must fail"
        );
    }

    #[test]
    fn hybrid_real_roundtrip_context_bound_expanded_and_compat_seed_dk() {
        use q_periapt_core::Profile;
        use q_periapt_kem::{
            HybridKem, PqCiphertext, PqPublicKey, PqSecretKey, TradCiphertext, TradPublicKey,
            TradSecretKey,
        };

        let (sk_pq, pk_pq) = MlKem768::generate([7u8; 64]).unwrap();
        let (sk_trad, pk_trad) = X25519::generate([9u8; 32]);
        let ctx = b"q-periapt/v1/test-transcript";

        {
            let (pq, trad) = (MlKem768, X25519);
            let kem = HybridKem::<_, _, Sha3_256Xof>::new(
                &pq,
                &trad,
                Profile::ContextBound,
                b"ML-KEM-768+X25519",
                1,
            )
            .unwrap();

            let mut ct_pq = [0u8; ML_KEM_768_CT_LEN];
            let mut ct_trad = [0u8; X25519_LEN];
            let enc = kem
                .encapsulate(
                    &pk_pq,
                    &pk_trad,
                    ctx,
                    &[11u8; 32],
                    &[22u8; 32],
                    &mut ct_pq,
                    &mut ct_trad,
                )
                .unwrap();

            let dec = kem
                .decapsulate(
                    PqSecretKey::new(&sk_pq),
                    PqCiphertext::new(&ct_pq),
                    PqPublicKey::new(&pk_pq),
                    TradSecretKey::new(&sk_trad),
                    TradCiphertext::new(&ct_trad),
                    TradPublicKey::new(&pk_trad),
                    ctx,
                )
                .unwrap();

            assert_eq!(
                enc.as_bytes(),
                dec.as_bytes(),
                "ContextBound expanded-key hybrid encap/decap must agree"
            );
        }

        {
            let seed_pq = [7u8; ML_KEM_768_XWING_SEED_LEN];
            let (sk_pq, pk_pq) = MlKem768XWingSeed::generate(seed_pq).unwrap();
            let prepared_pq =
                MlKem768XWingSeed::prepare(ZeroizingBytes::from_bytes(seed_pq)).unwrap();
            let (pq, trad) = (MlKem768XWingSeed, X25519);
            let kem = HybridKem::<_, _, Sha3_256Xof>::new(&pq, &trad, Profile::CompatXWing, b"", 0)
                .unwrap();
            let mut ct_pq = [0u8; ML_KEM_768_CT_LEN];
            let mut ct_trad = [0u8; X25519_LEN];
            let enc = kem
                .encapsulate(
                    &pk_pq,
                    &pk_trad,
                    b"",
                    &[11u8; 32],
                    &[22u8; 32],
                    &mut ct_pq,
                    &mut ct_trad,
                )
                .unwrap();
            let dec = kem
                .decapsulate(
                    PqSecretKey::new(&sk_pq),
                    PqCiphertext::new(&ct_pq),
                    PqPublicKey::new(&pk_pq),
                    TradSecretKey::new(&sk_trad),
                    TradCiphertext::new(&ct_trad),
                    TradPublicKey::new(&pk_trad),
                    b"",
                )
                .unwrap();
            let prepared_dec = kem
                .decapsulate_prepared(
                    &prepared_pq,
                    PqCiphertext::new(&ct_pq),
                    TradSecretKey::new(&sk_trad),
                    TradCiphertext::new(&ct_trad),
                    TradPublicKey::new(&pk_trad),
                    b"",
                )
                .unwrap();
            assert_eq!(
                enc.as_bytes(),
                dec.as_bytes(),
                "CompatXWing seed-dk hybrid encap/decap must agree"
            );
            assert_eq!(
                dec.as_bytes(),
                prepared_dec.as_bytes(),
                "serialized and prepared hybrid paths must be byte-identical"
            );
        }
    }

    #[test]
    fn compat_rejects_x25519_in_the_omitted_first_slot() {
        use q_periapt_core::{Error, Profile};
        use q_periapt_kem::HybridKem;

        let result = HybridKem::<_, _, Sha3_256Xof>::new(
            &X25519,
            &MlKem768XWingSeed,
            Profile::CompatXWing,
            b"",
            0,
        );
        assert!(matches!(result.err(), Some(Error::PolicyDenied)));
    }

    #[test]
    fn enhanced_hybrid_real_roundtrip_context_bound_and_rejects_compat() {
        // The enhanced suite: ML-KEM-1024 + X25519. The raw expanded-key backend is
        // confined to ContextBound; the buffers are sized to the 1024 ciphertext
        // (1568, NOT the 768 length). Proves the enhanced HybridKem actually round-trips.
        use q_periapt_core::Profile;
        use q_periapt_kem::{
            HybridKem, PqCiphertext, PqPublicKey, PqSecretKey, TradCiphertext, TradPublicKey,
            TradSecretKey,
        };

        let (sk_pq, pk_pq) = MlKem1024::generate([7u8; 64]).unwrap();
        let (sk_trad, pk_trad) = X25519::generate([9u8; 32]);
        let ctx = b"q-periapt/v1/enhanced-transcript";

        {
            let (pq, trad) = (MlKem1024, X25519);
            let kem = HybridKem::<_, _, Sha3_256Xof>::new(
                &pq,
                &trad,
                Profile::ContextBound,
                b"ML-KEM-1024+X25519",
                1,
            )
            .unwrap();

            let mut ct_pq = [0u8; ML_KEM_1024_CT_LEN];
            let mut ct_trad = [0u8; X25519_LEN];
            let enc = kem
                .encapsulate(
                    &pk_pq,
                    &pk_trad,
                    ctx,
                    &[11u8; 32],
                    &[22u8; 32],
                    &mut ct_pq,
                    &mut ct_trad,
                )
                .unwrap();

            let dec = kem
                .decapsulate(
                    PqSecretKey::new(&sk_pq),
                    PqCiphertext::new(&ct_pq),
                    PqPublicKey::new(&pk_pq),
                    TradSecretKey::new(&sk_trad),
                    TradCiphertext::new(&ct_trad),
                    TradPublicKey::new(&pk_trad),
                    ctx,
                )
                .unwrap();

            assert_eq!(
                enc.as_bytes(),
                dec.as_bytes(),
                "enhanced ContextBound hybrid encap/decap must agree"
            );
        }
        assert!(matches!(
            HybridKem::<_, _, Sha3_256Xof>::new(&MlKem1024, &X25519, Profile::CompatXWing, b"", 0)
                .err(),
            Some(Error::PolicyDenied)
        ));
    }

    #[test]
    fn deterministic_encaps() {
        // Same randomness ⇒ identical ciphertext+secret (KAT precondition).
        let (_sk, pk) = MlKem768::generate([1u8; 64]).unwrap();
        let kem = MlKem768;
        let (mut ct1, mut ss1) = ([0u8; ML_KEM_768_CT_LEN], [0u8; 32]);
        let (mut ct2, mut ss2) = ([0u8; ML_KEM_768_CT_LEN], [0u8; 32]);
        kem.encapsulate(&pk, &[42u8; 32], &mut ct1, &mut ss1)
            .unwrap();
        kem.encapsulate(&pk, &[42u8; 32], &mut ct2, &mut ss2)
            .unwrap();
        assert_eq!(ct1, ct2);
        assert_eq!(ss1, ss2);
    }

    #[test]
    fn mlkem768_rejects_malformed_expanded_keys_without_partial_output() {
        const EMBEDDED_EK_OFFSET: usize =
            ML_KEM_768_SK_LEN - ML_KEM_768_PK_LEN - (2 * SHARED_SECRET_LEN);
        const EMBEDDED_EK_HASH_OFFSET: usize = ML_KEM_768_SK_LEN - (2 * SHARED_SECRET_LEN);

        let (sk, pk) = MlKem768::generate([0x31; ML_KEM_768_KEYGEN_SEED_LEN]).unwrap();
        let mut ct = [0u8; ML_KEM_768_CT_LEN];
        let mut expected_secret = [0u8; SHARED_SECRET_LEN];
        MlKem768
            .encapsulate(
                &pk,
                &[0x42; ML_KEM_768_ENCAPS_RAND_LEN],
                &mut ct,
                &mut expected_secret,
            )
            .unwrap();

        let mut bad_hash = sk;
        bad_hash[EMBEDDED_EK_HASH_OFFSET] ^= 1;
        let mut output = [0xA5; SHARED_SECRET_LEN];
        assert_eq!(
            MlKem768.decapsulate(&bad_hash, &ct, &mut output),
            Err(Error::Backend),
            "expanded key import must validate H(ek)"
        );
        assert_eq!(
            output, [0xA5; SHARED_SECRET_LEN],
            "failed key import must not partially overwrite the output"
        );

        let mut noncanonical_ek = sk;
        noncanonical_ek[EMBEDDED_EK_OFFSET] = 0xFF;
        noncanonical_ek[EMBEDDED_EK_OFFSET + 1] = 0x0F;
        assert_eq!(
            MlKem768.decapsulate(&noncanonical_ek, &ct, &mut output),
            Err(Error::Backend),
            "embedded ek coefficients outside the ML-KEM modulus must be rejected"
        );
        assert_eq!(output, [0xA5; SHARED_SECRET_LEN]);

        let malformed = [0xFF; ML_KEM_768_SK_LEN];
        let no_panic = std::panic::catch_unwind(|| {
            let mut scratch = [0x5A; SHARED_SECRET_LEN];
            let result = MlKem768.decapsulate(&malformed, &ct, &mut scratch);
            (result, scratch)
        });
        let (result, scratch) = no_panic.expect("malformed fixed-length dk must not panic");
        assert_eq!(result, Err(Error::Backend));
        assert_eq!(scratch, [0x5A; SHARED_SECRET_LEN]);
    }

    #[test]
    fn mlkem768_malformed_ciphertext_uses_deterministic_implicit_rejection() {
        let (sk, pk) = MlKem768::generate([0x17; ML_KEM_768_KEYGEN_SEED_LEN]).unwrap();
        let mut valid_ct = [0u8; ML_KEM_768_CT_LEN];
        let mut valid_secret = [0u8; SHARED_SECRET_LEN];
        MlKem768
            .encapsulate(
                &pk,
                &[0x29; ML_KEM_768_ENCAPS_RAND_LEN],
                &mut valid_ct,
                &mut valid_secret,
            )
            .unwrap();

        let mut malformed_ct = valid_ct;
        malformed_ct[0] ^= 1;
        let mut rejected_secret_a = [0u8; SHARED_SECRET_LEN];
        let mut rejected_secret_b = [0u8; SHARED_SECRET_LEN];
        MlKem768
            .decapsulate(&sk, &malformed_ct, &mut rejected_secret_a)
            .unwrap();
        MlKem768
            .decapsulate(&sk, &malformed_ct, &mut rejected_secret_b)
            .unwrap();

        assert_eq!(rejected_secret_a, rejected_secret_b);
        assert_ne!(rejected_secret_a, valid_secret);
    }

    #[test]
    fn mlkem768_rejects_malformed_public_key_atomically() {
        let malformed_pk = [0xFF; ML_KEM_768_PK_LEN];
        let mut ct = [0xA5; ML_KEM_768_CT_LEN];
        let mut secret = [0x5A; SHARED_SECRET_LEN];
        assert_eq!(
            MlKem768.encapsulate(
                &malformed_pk,
                &[0x11; ML_KEM_768_ENCAPS_RAND_LEN],
                &mut ct,
                &mut secret,
            ),
            Err(Error::InvalidKeyShare)
        );
        assert_eq!(ct, [0xA5; ML_KEM_768_CT_LEN]);
        assert_eq!(secret, [0x5A; SHARED_SECRET_LEN]);
    }

    #[test]
    fn mldsa65_sign_verify_and_reject() {
        let (sk, vk) = MlDsa65::generate([4u8; 32]);
        let signer = MlDsa65;
        let msg = b"authenticated handshake transcript";
        let mut sig = [0u8; ML_DSA_65_SIG_LEN];
        let n = signer.sign(&sk, msg, &[9u8; 32], &mut sig).unwrap();
        assert_eq!(n, ML_DSA_65_SIG_LEN);

        let verifier = MlDsa65;
        verifier.verify(&vk, msg, &sig).unwrap();
        assert!(verifier.verify(&vk, b"tampered message", &sig).is_err());
        let mut bad = sig;
        bad[0] ^= 0xFF;
        assert!(verifier.verify(&vk, msg, &bad).is_err());
    }

    #[test]
    fn mldsa65_context_boundary_is_explicit_and_atomic() {
        let (sk, vk) = MlDsa65::generate([0x36; ML_DSA_65_KEYGEN_SEED_LEN]);
        let randomness = [0x47; ML_DSA_65_SIGN_RAND_LEN];
        let context_255 = [0x58; 255];
        let context_256 = [0x69; 256];
        let mut signature = [0u8; ML_DSA_65_SIG_LEN];

        MlDsa65
            .sign_ctx(
                &sk,
                b"context boundary",
                &context_255,
                &randomness,
                &mut signature,
            )
            .unwrap();
        MlDsa65
            .verify_ctx(&vk, b"context boundary", &context_255, &signature)
            .unwrap();

        let mut untouched = [0xA5; ML_DSA_65_SIG_LEN];
        assert_eq!(
            MlDsa65.sign_ctx(
                &sk,
                b"context boundary",
                &context_256,
                &randomness,
                &mut untouched,
            ),
            Err(Error::InvalidLength)
        );
        assert_eq!(untouched, [0xA5; ML_DSA_65_SIG_LEN]);
        assert_eq!(
            MlDsa65.verify_ctx(&vk, b"context boundary", &context_256, &signature),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn mldsa65_malformed_keys_fail_without_panics_or_partial_output() {
        let (_valid_sk, valid_vk) = MlDsa65::generate([0x62; ML_DSA_65_KEYGEN_SEED_LEN]);
        let malformed_sk = [0xFF; ML_DSA_65_SK_LEN];
        let arbitrary_vk = [0xFF; ML_DSA_65_VK_LEN];
        let randomness = [0x73; ML_DSA_65_SIGN_RAND_LEN];
        let no_panic = std::panic::catch_unwind(|| {
            let mut signature = [0xA5; ML_DSA_65_SIG_LEN];
            let result = MlDsa65.sign(&malformed_sk, b"malformed key", &randomness, &mut signature);
            (result, signature)
        });
        let (result, signature) = no_panic.expect("malformed fixed-length sk must not panic");
        assert_eq!(result, Err(Error::Backend));
        assert_eq!(signature, [0xA5; ML_DSA_65_SIG_LEN]);

        let malformed_signature = [0xFF; ML_DSA_65_SIG_LEN];
        let no_panic = std::panic::catch_unwind(|| {
            MlDsa65.verify(&valid_vk, b"malformed signature", &malformed_signature)
        });
        assert_eq!(
            no_panic.expect("malformed fixed-length signature must not panic"),
            Err(Error::Backend)
        );

        // Every fixed-length ML-DSA public-key bit pattern is a canonical packed t1 value.
        // It is therefore importable, but cannot validate an unrelated malformed signature.
        assert_eq!(
            MlDsa65.verify(&arbitrary_vk, b"arbitrary public key", &malformed_signature),
            Err(Error::Backend)
        );
    }

    #[test]
    fn mldsa44_and_87_reject_noncanonical_small_secret_coefficients_atomically() {
        let mut signature_44 = [0xA5; ML_DSA_44_SIG_LEN];
        assert_eq!(
            MlDsa44.sign(
                &[0xFF; ML_DSA_44_SK_LEN],
                b"non-canonical eta=2 key",
                &[0x11; ML_DSA_44_SIGN_RAND_LEN],
                &mut signature_44,
            ),
            Err(Error::Backend)
        );
        assert_eq!(signature_44, [0xA5; ML_DSA_44_SIG_LEN]);

        let mut signature_87 = [0x5A; ML_DSA_87_SIG_LEN];
        assert_eq!(
            MlDsa87.sign(
                &[0xFF; ML_DSA_87_SK_LEN],
                b"non-canonical eta=2 key",
                &[0x22; ML_DSA_87_SIGN_RAND_LEN],
                &mut signature_87,
            ),
            Err(Error::Backend)
        );
        assert_eq!(signature_87, [0x5A; ML_DSA_87_SIG_LEN]);
    }

    #[test]
    fn mldsa65_wrong_output_length_does_not_write() {
        let (sk, _) = MlDsa65::generate([0x84; ML_DSA_65_KEYGEN_SEED_LEN]);
        let mut short = [0xA5; ML_DSA_65_SIG_LEN - 1];
        assert_eq!(
            MlDsa65.sign(
                &sk,
                b"wrong output length",
                &[0x95; ML_DSA_65_SIGN_RAND_LEN],
                &mut short,
            ),
            Err(Error::InvalidLength)
        );
        assert_eq!(short, [0xA5; ML_DSA_65_SIG_LEN - 1]);
    }
}
