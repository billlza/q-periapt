// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Optional safe adapters. Each operation has a single provider chosen at build time.
use q_periapt_core::Error;

#[cfg(feature = "aws-lc-policy")]
use q_periapt_sig::{SigAlg, Verifier};

/// Pure ML-DSA-65 verification with empty context for signed SDK policy bytes.
/// Signing and other signature modes keep their existing implementations.
#[cfg(feature = "aws-lc-policy")]
pub struct AwsLcPolicyVerifier;

#[cfg(feature = "aws-lc-policy")]
impl Verifier for AwsLcPolicyVerifier {
    fn algorithm(&self) -> SigAlg {
        SigAlg::MlDsa65
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};
        // Only the fixed raw public key and signature encodings are part of the SDK.
        if pk.len() != crate::ML_DSA_65_VK_LEN || sig.len() != crate::ML_DSA_65_SIG_LEN {
            return Err(Error::InvalidLength);
        }
        UnparsedPublicKey::new(&ML_DSA_65, pk)
            .verify(msg, sig)
            .map_err(|_| Error::Backend)
    }
}

/// Parsed raw ML-DSA-65 verification key for repeated signed SDK policies.
#[cfg(feature = "aws-lc-policy")]
pub struct PreparedAwsLcPolicyVerifier(aws_lc_rs::signature::ParsedPublicKey);

#[cfg(feature = "aws-lc-policy")]
impl PreparedAwsLcPolicyVerifier {
    /// Decode an exact raw verification key. Pinning is the caller's responsibility.
    pub fn new(pk: &[u8]) -> Result<Self, Error> {
        use aws_lc_rs::signature::{ParsedPublicKey, ML_DSA_65};
        if pk.len() != crate::ML_DSA_65_VK_LEN {
            return Err(Error::InvalidLength);
        }
        let key = ParsedPublicKey::new(&ML_DSA_65, pk).map_err(|_| Error::Backend)?;
        if key.as_ref() != pk {
            return Err(Error::Backend);
        }
        Ok(Self(key))
    }

    /// The original public verification key.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[cfg(feature = "aws-lc-policy")]
impl Verifier for PreparedAwsLcPolicyVerifier {
    fn algorithm(&self) -> SigAlg {
        SigAlg::MlDsa65
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        if pk.len() != crate::ML_DSA_65_VK_LEN || sig.len() != crate::ML_DSA_65_SIG_LEN {
            return Err(Error::InvalidLength);
        }
        if pk != self.as_bytes() {
            return Err(Error::Backend);
        }
        self.0.verify_sig(msg, sig).map_err(|_| Error::Backend)
    }
}

#[cfg(feature = "aws-lc-x25519")]
use aws_lc_rs::agreement::{agree, PrivateKey, UnparsedPublicKey, X25519};
#[cfg(feature = "aws-lc-x25519")]
use q_periapt_core::{ct_eq, Kem};

/// X25519 for the traditional slot, using the caller's exact 32-byte scalar.
#[cfg(feature = "aws-lc-x25519")]
pub struct AwsLcX25519;

#[cfg(feature = "aws-lc-x25519")]
impl AwsLcX25519 {
    fn private(scalar: &[u8]) -> Result<PrivateKey, Error> {
        if scalar.len() != 32 {
            return Err(Error::InvalidLength);
        }
        PrivateKey::from_private_key(&X25519, scalar).map_err(|_| Error::Backend)
    }

    fn public(key: &PrivateKey) -> Result<[u8; 32], Error> {
        key.compute_public_key()
            .map_err(|_| Error::Backend)?
            .as_ref()
            .try_into()
            .map_err(|_| Error::Backend)
    }

    /// Derive a raw public key. Provider errors are returned to the caller.
    pub fn public_key(scalar: &[u8; 32]) -> Result<[u8; 32], Error> {
        Self::public(&Self::private(scalar)?)
    }

    fn exchange(key: &PrivateKey, peer: &[u8], ss: &mut [u8]) -> Result<(), Error> {
        if peer.len() != 32 || ss.len() != 32 {
            return Err(Error::InvalidLength);
        }
        let peer = UnparsedPublicKey::new(&X25519, peer);
        agree(key, peer, Error::InvalidKeyShare, |secret| {
            if secret.len() != 32 {
                return Err(Error::Backend);
            }
            if ct_eq(secret, &[0; 32]) != 0 {
                return Err(Error::InvalidKeyShare);
            }
            ss.copy_from_slice(secret);
            Ok(())
        })
    }
}

#[cfg(feature = "aws-lc-x25519")]
impl Kem for AwsLcX25519 {
    fn algorithm(&self) -> &'static str {
        crate::X25519.algorithm()
    }

    fn encapsulate(
        &self,
        pk: &[u8],
        randomness: &[u8],
        ct: &mut [u8],
        ss: &mut [u8],
    ) -> Result<(), Error> {
        if ct.len() != 32 || pk.len() != 32 || ss.len() != 32 {
            return Err(Error::InvalidLength);
        }
        let key = Self::private(randomness)?;
        let public = Self::public(&key)?;
        Self::exchange(&key, pk, ss)?;
        ct.copy_from_slice(&public);
        Ok(())
    }

    fn decapsulate(&self, sk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), Error> {
        Self::exchange(&Self::private(sk)?, ct, ss)
    }
}

#[cfg(all(test, feature = "aws-lc-x25519"))]
#[test]
fn invalid_shares_and_lengths_never_publish_outputs() {
    let mut ct = [0x55; 32];
    let mut ss = [0x66; 32];
    for (peer, expected) in [
        (&[0_u8; 32][..], Error::InvalidKeyShare),
        (&[1_u8; 31][..], Error::InvalidLength),
        (&[2_u8; 33][..], Error::InvalidLength),
    ] {
        assert_eq!(
            AwsLcX25519.encapsulate(peer, &[9; 32], &mut ct, &mut ss),
            Err(expected)
        );
        assert_eq!(
            AwsLcX25519.decapsulate(&[9; 32], peer, &mut ss),
            Err(expected)
        );
        assert_eq!(ct, [0x55; 32]);
        assert_eq!(ss, [0x66; 32]);
    }
}
