//! FIPS 204 ML-DSA adapters.
//!
//! The product ABI uses verification for signed policy documents. Signing remains
//! available to Rust callers for research and tooling, but the upstream production
//! signing loop has the rejection-sampling timing exception required by ML-DSA and
//! is not covered by the former libcrux/hax source-level assurance claim.

use super::{to_arr, to_zeroizing, write_exact};
use fips204::{
    ml_dsa_44, ml_dsa_65, ml_dsa_87, pre_hash,
    traits::{
        KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer,
        Verifier as Fips204Verifier,
    },
};
use q_periapt_core::{Error, ZeroizingBytes};
use q_periapt_sig::{SigAlg, Signer, Verifier};
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128,
};

/// The SHAKE128 HashML-DSA variant uses a 256-bit digest. The public adapter still
/// accepts the message; fips204 0.5 receives this digest and its explicit OID.
fn shake128_prehash(message: &[u8]) -> ZeroizingBytes<32> {
    let mut state = Shake128::default();
    Update::update(&mut state, message);
    let mut reader = state.finalize_xof();
    let mut digest = ZeroizingBytes::<32>::zeroed();
    XofReader::read(&mut reader, digest.as_mut_bytes());
    digest
}

#[inline]
fn validate_context(context: &[u8]) -> Result<(), Error> {
    if context.len() > usize::from(u8::MAX) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Validate the packed `s1 || s2` portion of an expanded ML-DSA signing key before
/// handing it to the backend. FIPS 204 requires each small coefficient to be in
/// `[-eta, eta]`; rejecting unused bit patterns here prevents a non-canonical byte
/// string from being expanded into out-of-range secret coefficients.
fn validate_small_secret_coefficients(
    signing_key: &[u8],
    eta: u8,
    packed_len: usize,
) -> Result<(), Error> {
    const PREFIX_LEN: usize = 128;
    let packed_end = PREFIX_LEN.checked_add(packed_len).ok_or(Error::Backend)?;
    let packed = signing_key
        .get(PREFIX_LEN..packed_end)
        .ok_or(Error::Backend)?;

    match eta {
        2 => {
            let (groups, remainder) = packed.as_chunks::<3>();
            for [first, second, third] in groups {
                let encoded =
                    u32::from(*first) | (u32::from(*second) << 8) | (u32::from(*third) << 16);
                for shift in (0..24).step_by(3) {
                    if ((encoded >> shift) & 0b111) > 4 {
                        return Err(Error::Backend);
                    }
                }
            }
            if !remainder.is_empty() {
                return Err(Error::Backend);
            }
        }
        4 => {
            for byte in packed {
                if (byte & 0x0F) > 8 || (byte >> 4) > 8 {
                    return Err(Error::Backend);
                }
            }
        }
        _ => return Err(Error::Backend),
    }

    Ok(())
}

/// Declares every FIPS 204 parameter-set adapter this crate ships, and the
/// registry of the algorithms they report.
///
/// Per parameter set: expanded signing keys first pass the adapter's canonical
/// packed-coefficient check and then `fips204`'s decoder; malformed
/// fixed-length encodings fail explicitly.
///
/// One invocation declares them all, so a parameter set added to it lands in
/// [`ML_DSA_BACKEND_ALGORITHMS`] from the same `$alg` expression its
/// `Signer::algorithm` returns. The macro has exactly one rule — the per-backend
/// expansion is inlined into that rule's repetition rather than reachable as a
/// second rule or a macro of its own — so no invocation can declare a backend
/// without also expanding the registry, and the registry it expands is anchored
/// by [`crate::MlDsaBackendRegistry`] so that a second invocation anywhere in
/// this crate fails to compile instead of registering elsewhere.
macro_rules! mldsa_backends {
    ($(
        {
            $name:ident, $m:ident, $alg:expr,
            $sk_len:ident = $sk:literal,
            $vk_len:ident = $vk:literal,
            $sig_len:ident = $sig:literal,
            $seed_len:ident = $seed:literal,
            $rand_len:ident = $rand:literal,
            $eta:literal,
            $packed_small_len:literal,
            $struct_doc:literal
        }
    ),+ $(,)?) => {
        $(
            /// Expanded signing-key length in bytes (FIPS 204).
            pub const $sk_len: usize = $sk;
            /// Verification-key length in bytes.
            pub const $vk_len: usize = $vk;
            /// Signature length in bytes.
            pub const $sig_len: usize = $sig;
            /// Key-generation seed length in bytes.
            pub const $seed_len: usize = $seed;
            /// Signing-randomness length in bytes.
            pub const $rand_len: usize = $rand;

            #[doc = $struct_doc]
            #[derive(Clone, Copy, Debug, Default)]
            pub struct $name;

            impl $name {
                /// Deterministically generate a key pair from a 32-byte seed.
                /// Returns `(expanded_signing_key, verification_key)`.
                #[must_use]
                pub fn generate(seed: [u8; $seed_len]) -> ([u8; $sk_len], [u8; $vk_len]) {
                    let seed = ZeroizingBytes::from_bytes(seed);
                    let (verification_key, signing_key) = $m::KG::keygen_from_seed(seed.as_bytes());
                    (signing_key.into_bytes(), verification_key.into_bytes())
                }

                /// External `ML-DSA.Sign` with explicit context and caller randomness.
                /// An all-zero randomness value selects deterministic signing; other
                /// values provide the FIPS 204 hedged variant.
                pub fn sign_ctx(
                    &self,
                    sk: &[u8],
                    msg: &[u8],
                    context: &[u8],
                    randomness: &[u8],
                    out_sig: &mut [u8],
                ) -> Result<usize, Error> {
                    validate_context(context)?;
                    if out_sig.len() != $sig_len {
                        return Err(Error::InvalidLength);
                    }
                    let sk = to_zeroizing::<$sk_len>(sk)?;
                    let randomness = to_zeroizing::<$rand_len>(randomness)?;
                    validate_small_secret_coefficients(sk.as_bytes(), $eta, $packed_small_len)?;
                    let signing_key =
                        $m::PrivateKey::try_from_bytes(*sk.as_bytes()).map_err(|_| Error::Backend)?;
                    let signature = signing_key
                        .try_sign_with_seed(randomness.as_bytes(), msg, context)
                        .map_err(|_| Error::Backend)?;
                    write_exact(out_sig, &signature)?;
                    Ok($sig_len)
                }

                /// External `ML-DSA.Verify` with an explicit context.
                pub fn verify_ctx(
                    &self,
                    pk: &[u8],
                    msg: &[u8],
                    context: &[u8],
                    sig: &[u8],
                ) -> Result<(), Error> {
                    validate_context(context)?;
                    let verification_key = $m::PublicKey::try_from_bytes(to_arr::<$vk_len>(pk)?)
                        .map_err(|_| Error::Backend)?;
                    let signature = to_arr::<$sig_len>(sig)?;
                    verification_key
                        .verify(msg, &signature, context)
                        .then_some(())
                        .ok_or(Error::Backend)
                }

                /// `HashML-DSA.Sign` using SHAKE128 pre-hashing and explicit context.
                pub fn sign_pre_hashed_shake128(
                    &self,
                    sk: &[u8],
                    msg: &[u8],
                    context: &[u8],
                    randomness: &[u8],
                    out_sig: &mut [u8],
                ) -> Result<usize, Error> {
                    validate_context(context)?;
                    if out_sig.len() != $sig_len {
                        return Err(Error::InvalidLength);
                    }
                    let sk = to_zeroizing::<$sk_len>(sk)?;
                    let randomness = to_zeroizing::<$rand_len>(randomness)?;
                    validate_small_secret_coefficients(sk.as_bytes(), $eta, $packed_small_len)?;
                    let signing_key =
                        $m::PrivateKey::try_from_bytes(*sk.as_bytes()).map_err(|_| Error::Backend)?;
                    let digest = shake128_prehash(msg);
                    let signature = signing_key
                        .try_hash_sign_with_seed(
                            randomness.as_bytes(), digest.as_bytes(), context, &pre_hash::SHAKE_128,
                        )
                        .map_err(|_| Error::Backend)?;
                    write_exact(out_sig, &signature)?;
                    Ok($sig_len)
                }

                /// `HashML-DSA.Verify` using SHAKE128 pre-hashing and explicit context.
                pub fn verify_pre_hashed_shake128(
                    &self,
                    pk: &[u8],
                    msg: &[u8],
                    context: &[u8],
                    sig: &[u8],
                ) -> Result<(), Error> {
                    validate_context(context)?;
                    let verification_key = $m::PublicKey::try_from_bytes(to_arr::<$vk_len>(pk)?)
                        .map_err(|_| Error::Backend)?;
                    let signature = to_arr::<$sig_len>(sig)?;
                    let digest = shake128_prehash(msg);
                    verification_key
                        .hash_verify(digest.as_bytes(), &signature, context, &pre_hash::SHAKE_128)
                        .then_some(())
                        .ok_or(Error::Backend)
                }
            }

            impl Signer for $name {
                fn algorithm(&self) -> SigAlg {
                    $alg
                }

                fn sign(
                    &self,
                    sk: &[u8],
                    msg: &[u8],
                    randomness: &[u8],
                    out_sig: &mut [u8],
                ) -> Result<usize, Error> {
                    self.sign_ctx(sk, msg, b"", randomness, out_sig)
                }
            }

            impl Verifier for $name {
                fn algorithm(&self) -> SigAlg {
                    $alg
                }

                fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
                    self.verify_ctx(pk, msg, b"", sig)
                }
            }
        )+

        // The crate's one ML-DSA registry, anchored crate-wide -- see
        // `crate::MlKemBackendRegistry` for why the const is read back out of a
        // trait impl instead of being written directly.
        impl crate::MlDsaBackendRegistry for () {
            const ALGORITHMS: &'static [SigAlg] = &[$($alg),+];
        }

        /// The FIPS 204 algorithm of every ML-DSA backend declared through
        /// `mldsa_backends!`, in declaration order.
        ///
        /// Generated by the same invocation that defines those backends, from
        /// the same expression each one's `Signer::algorithm` returns, so a
        /// parameter set added there is in this slice by construction. The macro
        /// has one rule, which always expands this const, and the const reads it
        /// back from the crate-wide-unique anchor impl above — so this is the
        /// crate's only ML-DSA registry, whichever module the invocation is
        /// written in. It covers the ML-DSA family only: a signature backend
        /// written as a hand-written `impl Signer`, and the SLH-DSA family
        /// behind the `slh-dsa` feature, are not here.
        pub const ML_DSA_BACKEND_ALGORITHMS: &[SigAlg] =
            <() as crate::MlDsaBackendRegistry>::ALGORITHMS;
    };
}

mldsa_backends!(
    {
        MlDsa65,
        ml_dsa_65,
        SigAlg::MlDsa65,
        ML_DSA_65_SK_LEN = 4032,
        ML_DSA_65_VK_LEN = 1952,
        ML_DSA_65_SIG_LEN = 3309,
        ML_DSA_65_KEYGEN_SEED_LEN = 32,
        ML_DSA_65_SIGN_RAND_LEN = 32,
        4,
        1408,
        "ML-DSA-65 backend (FIPS 204) via fips204."
    },
    {
        MlDsa87,
        ml_dsa_87,
        SigAlg::MlDsa87,
        ML_DSA_87_SK_LEN = 4896,
        ML_DSA_87_VK_LEN = 2592,
        ML_DSA_87_SIG_LEN = 4627,
        ML_DSA_87_KEYGEN_SEED_LEN = 32,
        ML_DSA_87_SIGN_RAND_LEN = 32,
        2,
        1440,
        "ML-DSA-87 backend (FIPS 204, NIST level 5) via fips204."
    },
    {
        MlDsa44,
        ml_dsa_44,
        SigAlg::MlDsa44,
        ML_DSA_44_SK_LEN = 2560,
        ML_DSA_44_VK_LEN = 1312,
        ML_DSA_44_SIG_LEN = 2420,
        ML_DSA_44_KEYGEN_SEED_LEN = 32,
        ML_DSA_44_SIGN_RAND_LEN = 32,
        2,
        768,
        "ML-DSA-44 backend (FIPS 204, NIST level 2) via fips204."
    },
);

/// A parsed raw ML-DSA-65 public key for verifying many pure, empty-context messages.
/// Each verification still checks the supplied key, message and signature.
pub struct PreparedMlDsa65Verifier {
    encoded: [u8; ML_DSA_65_VK_LEN],
    parsed: ml_dsa_65::PublicKey,
}

impl PreparedMlDsa65Verifier {
    /// Decode the exact public encoding once. The caller must authenticate its origin.
    pub fn new(pk: &[u8]) -> Result<Self, Error> {
        let encoded = to_arr(pk)?;
        let parsed = ml_dsa_65::PublicKey::try_from_bytes(encoded).map_err(|_| Error::Backend)?;
        Ok(Self { encoded, parsed })
    }

    /// The original public verification key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }
}

impl Verifier for PreparedMlDsa65Verifier {
    fn algorithm(&self) -> SigAlg {
        SigAlg::MlDsa65
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let signature = sig.try_into().map_err(|_| Error::InvalidLength)?;
        if pk.len() != ML_DSA_65_VK_LEN {
            return Err(Error::InvalidLength);
        }
        if pk != self.as_bytes() || !self.parsed.verify(msg, signature, b"") {
            return Err(Error::Backend);
        }
        Ok(())
    }
}

/// ML-DSA-65 signing owner created from the original key generation seed.
/// The provider erases the prepared private key on drop.
pub struct PreparedMlDsa65Signer(Box<ml_dsa_65::PrivateKey>);

impl PreparedMlDsa65Signer {
    /// Generate the same verification key and keep the provider's private signing representation.
    #[must_use]
    pub fn from_seed(
        seed: &ZeroizingBytes<ML_DSA_65_KEYGEN_SEED_LEN>,
    ) -> (Self, [u8; ML_DSA_65_VK_LEN]) {
        let (public, private) = ml_dsa_65::KG::keygen_from_seed(seed.as_bytes());
        (Self(Box::new(private)), public.into_bytes())
    }

    /// Sign exactly this message and context with the caller's original randomness.
    pub fn sign_ctx(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &ZeroizingBytes<ML_DSA_65_SIGN_RAND_LEN>,
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], Error> {
        validate_context(context)?;
        self.0
            .try_sign_with_seed(randomness.as_bytes(), message, context)
            .map_err(|_| Error::Backend)
    }
}

#[cfg(test)]
mod prepared_signer_tests {
    use super::*;
    #[test]
    fn original_seed_context_and_coins_reproduce_the_wire() {
        let seed = ZeroizingBytes::from_bytes([7; 32]);
        let coins = ZeroizingBytes::from_bytes([11; 32]);
        let (signer, public) = PreparedMlDsa65Signer::from_seed(&seed);
        let (sk, expected) = MlDsa65::generate(*seed.as_bytes());
        assert_eq!(public, expected);
        for context in [b"".as_slice(), b"session".as_slice()] {
            let mut wire = [0; ML_DSA_65_SIG_LEN];
            MlDsa65
                .sign_ctx(&sk, b"message", context, coins.as_bytes(), &mut wire)
                .expect("original signature");
            assert_eq!(
                signer
                    .sign_ctx(b"message", context, &coins)
                    .expect("prepared signature"),
                wire
            );
            MlDsa65
                .verify_ctx(&public, b"message", context, &wire)
                .expect("both components match");
        }
        assert!(signer.sign_ctx(b"message", &[1; 256], &coins).is_err());
    }
}
