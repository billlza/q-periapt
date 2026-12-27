// SPDX-License-Identifier: Apache-2.0 OR MIT

use sha3::{Digest, Sha3_256};

use super::*;

const TEST_INVARIANT_STATUS: i32 = i32::MIN;

fn invariant<T>(value: Option<T>) -> Result<T, Error> {
    value.ok_or(Error::UnexpectedStatus(TEST_INVARIANT_STATUS))
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[test]
fn implementation_identity_is_exact() {
    assert_eq!(
        IMPLEMENTATION_ID == "mlkem-native-2.1.0/portable-c+qp-768-one-shot",
        cfg!(all(
            feature = "portable-one-shot",
            any(
                all(target_arch = "x86_64", target_env = "gnu"),
                all(target_arch = "aarch64", target_env = "musl")
            ),
            target_endian = "little",
            target_os = "linux",
            target_vendor = "unknown",
            target_pointer_width = "64",
            not(qpn_mlkem_x86_dispatch)
        ))
    );
    let arm_candidate = cfg!(all(
        feature = "aarch64-one-shot",
        target_arch = "aarch64",
        any(
            all(
                target_os = "linux",
                target_env = "gnu",
                target_vendor = "unknown"
            ),
            all(target_os = "macos", target_vendor = "apple")
        )
    ));
    assert_eq!(
        IMPLEMENTATION_ID.starts_with("mlkem-native-2.1.0/aarch64-")
            && IMPLEMENTATION_ID.ends_with("+qp-768-one-shot"),
        arm_candidate
    );
    #[cfg(not(qpn_mlkem_x86_dispatch))]
    {
        let supported = [
            "mlkem-native-2.1.0/portable-c",
            "mlkem-native-2.1.0/portable-c+qp-768-one-shot",
            "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar",
            "mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a",
            "mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a+qp-768-one-shot",
            "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar+qp-768-one-shot",
        ];
        assert!(supported.contains(&IMPLEMENTATION_ID));
        assert_eq!(active_implementation_id(), IMPLEMENTATION_ID);
    }
    #[cfg(qpn_mlkem_x86_dispatch)]
    {
        #[cfg(feature = "linux-x86_64-avx512")]
        {
            assert_eq!(
                IMPLEMENTATION_ID,
                "mlkem-native-2.1.0/x86_64-chained+avx2+portable-dispatch"
            );
            if raw::chained_available() {
                assert!(raw::avx2_available());
                assert_eq!(
                    active_implementation_id(),
                    "mlkem-native-2.1.0/x86_64-chained-avx512"
                );
                return;
            }
        }
        #[cfg(qpn_mlkem_x86_split)]
        assert_eq!(
            IMPLEMENTATION_ID,
            "mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot-dispatch"
        );
        #[cfg(all(not(feature = "linux-x86_64-avx512"), not(qpn_mlkem_x86_split)))]
        assert_eq!(
            IMPLEMENTATION_ID,
            "mlkem-native-2.1.0/x86_64-avx2+portable-dispatch"
        );
        assert_eq!(
            active_implementation_id(),
            if cfg!(qpn_mlkem_x86_split) && raw::avx2_available() {
                "mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot"
            } else if cfg!(qpn_mlkem_x86_split) {
                "mlkem-native-2.1.0/portable-c+qp-768-one-shot"
            } else if raw::avx2_available() {
                "mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2"
            } else {
                "mlkem-native-2.1.0/portable-c"
            }
        );
    }
}

#[cfg(any(feature = "portable-one-shot", feature = "aarch64-one-shot"))]
#[test]
fn every_public_coefficient_checks_the_modulus() -> Result<(), Error> {
    for pos in 0..768 {
        let start = 3 * (pos / 2);
        for value in [0_u32, 3328, 3329, 4095] {
            let mut pk = [0_u8; 1184];
            let encoded = (value << (12 * (pos % 2))).to_le_bytes();
            invariant(pk.get_mut(start..start + 3))?.copy_from_slice(invariant(encoded.get(..3))?);
            let (mut ct, mut ss) = ([0xa5; 1088], [0xa5; 32]);
            let result = MlKem768::encapsulate_derand(&pk, &[1; 32], &mut ct, &mut ss);
            if value < 3329 {
                result?;
                let prepared = PreparedPublicKey768::new(&pk)?;
                let (mut other_ct, mut other_ss) = ([0; 1088], [0; 32]);
                prepared.encapsulate_derand(&[1; 32], &mut other_ct, &mut other_ss)?;
                assert!(ct == other_ct && ss == other_ss);
            } else {
                assert_eq!(result, Err(Error::InvalidPublicKey));
                assert!(all_zero(&ct) && all_zero(&ss));
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "portable-one-shot", feature = "aarch64-one-shot"))]
#[test]
fn fresh_and_expanded_recipients_match() -> Result<(), Error> {
    let mut pk = [0u8; 1184];
    let mut sk = [0u8; 2400];
    for i in 0..=u8::MAX {
        MlKem768::keypair_derand(&[i; 64], &mut pk, &mut sk)?;
        let peer = PreparedPublicKey768::new(&pk)?;
        assert_eq!(peer.implementation_id(), active_implementation_id());
        let coins = [i.wrapping_add(1); 32];
        let (mut ct, mut ss) = ([0u8; 1088], [0u8; 32]);
        let (mut expanded_ct, mut expanded_ss) = ([0u8; 1088], [0u8; 32]);
        MlKem768::encapsulate_derand(&pk, &coins, &mut ct, &mut ss)?;
        peer.encapsulate_derand(&coins, &mut expanded_ct, &mut expanded_ss)?;
        assert!(ct == expanded_ct && ss == expanded_ss);
        let mut received = [0u8; 32];
        MlKem768::decapsulate(&sk, &ct, &mut received)?;
        assert!(received == ss);
    }
    Ok(())
}

macro_rules! parameter_set_test {
    (
        $test_name:ident,
        $type_name:ident,
        public_key_len = $public_key_len:literal,
        decapsulation_key_len = $decapsulation_key_len:literal,
        ciphertext_len = $ciphertext_len:literal,
        embedded_public_key_offset = $embedded_public_key_offset:literal
    ) => {
        #[test]
        fn $test_name() -> Result<(), Error> {
            assert_eq!($type_name::PUBLIC_KEY_LEN, $public_key_len);
            assert_eq!($type_name::DECAPSULATION_KEY_LEN, $decapsulation_key_len);
            assert_eq!($type_name::CIPHERTEXT_LEN, $ciphertext_len);

            let key_generation_seed = [0x42_u8; KEY_GENERATION_SEED_LEN];
            let mut public_key = [0xa5_u8; $public_key_len];
            let mut decapsulation_key = [0xa5_u8; $decapsulation_key_len];
            $type_name::keypair_derand(
                &key_generation_seed,
                &mut public_key,
                &mut decapsulation_key,
            )?;
            assert!(!all_zero(&public_key));
            assert!(!all_zero(&decapsulation_key));

            let mut repeated_public_key = [0_u8; $public_key_len];
            let mut repeated_decapsulation_key = [0_u8; $decapsulation_key_len];
            $type_name::keypair_derand(
                &key_generation_seed,
                &mut repeated_public_key,
                &mut repeated_decapsulation_key,
            )?;
            assert_eq!(repeated_public_key, public_key);
            assert_eq!(repeated_decapsulation_key, decapsulation_key);

            let encapsulation_seed = [0x24_u8; ENCAPSULATION_SEED_LEN];
            let mut ciphertext = [0xa5_u8; $ciphertext_len];
            let mut sender_secret = [0xa5_u8; SHARED_SECRET_LEN];
            $type_name::encapsulate_derand(
                &public_key,
                &encapsulation_seed,
                &mut ciphertext,
                &mut sender_secret,
            )?;
            assert!(!all_zero(&ciphertext));
            assert!(!all_zero(&sender_secret));

            let mut repeated_ciphertext = [0_u8; $ciphertext_len];
            let mut repeated_sender_secret = [0_u8; SHARED_SECRET_LEN];
            $type_name::encapsulate_derand(
                &public_key,
                &encapsulation_seed,
                &mut repeated_ciphertext,
                &mut repeated_sender_secret,
            )?;
            assert_eq!(repeated_ciphertext, ciphertext);
            assert_eq!(repeated_sender_secret, sender_secret);

            let mut recipient_secret = [0xa5_u8; SHARED_SECRET_LEN];
            $type_name::decapsulate(&decapsulation_key, &ciphertext, &mut recipient_secret)?;
            assert_eq!(recipient_secret, sender_secret);

            let mut invalid_public_key = public_key;
            invariant(invalid_public_key.get_mut(..3))?.fill(0xff);
            let mut failed_ciphertext = [0xa5_u8; $ciphertext_len];
            let mut failed_sender_secret = [0xa5_u8; SHARED_SECRET_LEN];
            assert_eq!(
                $type_name::encapsulate_derand(
                    &invalid_public_key,
                    &encapsulation_seed,
                    &mut failed_ciphertext,
                    &mut failed_sender_secret,
                ),
                Err(Error::InvalidPublicKey)
            );
            assert!(all_zero(&failed_ciphertext));
            assert!(all_zero(&failed_sender_secret));

            let mut invalid_hash_key = decapsulation_key;
            let hash_start = $decapsulation_key_len - 64;
            let invalid_hash_byte = invariant(invalid_hash_key.get_mut(hash_start))?;
            *invalid_hash_byte ^= 1;
            let mut failed_recipient_secret = [0xa5_u8; SHARED_SECRET_LEN];
            assert_eq!(
                $type_name::decapsulate(
                    &invalid_hash_key,
                    &ciphertext,
                    &mut failed_recipient_secret,
                ),
                Err(Error::InvalidDecapsulationKey)
            );
            assert!(all_zero(&failed_recipient_secret));

            // Recompute H(EK) after corrupting the embedded public key. This
            // makes the hash check pass and proves the separate modulus check
            // remains part of the strict expanded-key import path.
            let mut noncanonical_embedded_key = decapsulation_key;
            let embedded_public_key_end = $embedded_public_key_offset + $public_key_len;
            let recomputed_hash = {
                let embedded_public_key = invariant(
                    noncanonical_embedded_key
                        .get_mut($embedded_public_key_offset..embedded_public_key_end),
                )?;
                invariant(embedded_public_key.get_mut(..3))?.fill(0xff);
                Sha3_256::digest(embedded_public_key)
            };
            let stored_hash_end = hash_start + SHARED_SECRET_LEN;
            invariant(noncanonical_embedded_key.get_mut(hash_start..stored_hash_end))?
                .copy_from_slice(&recomputed_hash);
            failed_recipient_secret.fill(0xa5);
            assert_eq!(
                $type_name::decapsulate(
                    &noncanonical_embedded_key,
                    &ciphertext,
                    &mut failed_recipient_secret,
                ),
                Err(Error::InvalidDecapsulationKey)
            );
            assert!(all_zero(&failed_recipient_secret));

            // Shared references can overlap in safe Rust. The boundary must
            // reject that before entering a C function whose contract requires
            // all inputs to be disjoint.
            let overlapping_seed = invariant(public_key.first_chunk::<ENCAPSULATION_SEED_LEN>())?;
            failed_ciphertext.fill(0xa5);
            failed_sender_secret.fill(0xa5);
            assert_eq!(
                $type_name::encapsulate_derand(
                    &public_key,
                    overlapping_seed,
                    &mut failed_ciphertext,
                    &mut failed_sender_secret,
                ),
                Err(Error::Aliasing)
            );
            assert!(all_zero(&failed_ciphertext));
            assert!(all_zero(&failed_sender_secret));

            let overlapping_ciphertext =
                invariant(decapsulation_key.first_chunk::<$ciphertext_len>())?;
            failed_recipient_secret.fill(0xa5);
            assert_eq!(
                $type_name::decapsulate(
                    &decapsulation_key,
                    overlapping_ciphertext,
                    &mut failed_recipient_secret,
                ),
                Err(Error::Aliasing)
            );
            assert!(all_zero(&failed_recipient_secret));

            let mut invalid_ciphertext = ciphertext;
            let first_ciphertext_byte = invariant(invalid_ciphertext.first_mut())?;
            *first_ciphertext_byte ^= 1;
            let mut rejection_secret = [0xa5_u8; SHARED_SECRET_LEN];
            $type_name::decapsulate(
                &decapsulation_key,
                &invalid_ciphertext,
                &mut rejection_secret,
            )?;
            assert_ne!(rejection_secret, sender_secret);
            let mut repeated_rejection_secret = [0_u8; SHARED_SECRET_LEN];
            $type_name::decapsulate(
                &decapsulation_key,
                &invalid_ciphertext,
                &mut repeated_rejection_secret,
            )?;
            assert_eq!(repeated_rejection_secret, rejection_secret);

            Ok(())
        }
    };
}

parameter_set_test!(
    mlkem512_contract,
    MlKem512,
    public_key_len = 800,
    decapsulation_key_len = 1632,
    ciphertext_len = 768,
    embedded_public_key_offset = 768
);

parameter_set_test!(
    mlkem768_contract,
    MlKem768,
    public_key_len = 1184,
    decapsulation_key_len = 2400,
    ciphertext_len = 1088,
    embedded_public_key_offset = 1152
);

parameter_set_test!(
    mlkem1024_contract,
    MlKem1024,
    public_key_len = 1568,
    decapsulation_key_len = 3168,
    ciphertext_len = 1568,
    embedded_public_key_offset = 1536
);

#[test]
fn raw_status_codes_are_mapped_without_fallback() {
    use raw::{CallResult, Operation};

    assert_eq!(map_call(CallResult::Aliasing), Err(Error::Aliasing));
    assert_eq!(
        map_call(CallResult::Status(Operation::Keypair, MLK_ERR_PCT_FAIL)),
        Err(Error::KeyGenerationFailed)
    );
    assert_eq!(
        map_call(CallResult::Status(
            Operation::Encapsulate,
            MLK_ERR_INVALID_PK
        )),
        Err(Error::InvalidPublicKey)
    );
    assert_eq!(
        map_call(CallResult::Status(
            Operation::CheckEmbeddedPublicKey,
            MLK_ERR_INVALID_PK
        )),
        Err(Error::InvalidDecapsulationKey)
    );
    assert_eq!(
        map_call(CallResult::Status(
            Operation::Decapsulate,
            MLK_ERR_INVALID_SK
        )),
        Err(Error::InvalidDecapsulationKey)
    );
    assert_eq!(
        map_call(CallResult::Status(
            Operation::Encapsulate,
            MLK_ERR_OUT_OF_MEMORY
        )),
        Err(Error::OutOfMemory)
    );
    assert_eq!(
        map_call(CallResult::Status(Operation::Decapsulate, -3)),
        Err(Error::UnexpectedStatus(-3))
    );
    // Codes reserved for a different operation and the obsolete generic failure
    // are not reclassified as a valid input error or silently accepted.
    for (operation, status) in [
        (Operation::Keypair, MLK_ERR_INVALID_PK),
        (Operation::Encapsulate, MLK_ERR_INVALID_SK),
        (Operation::CheckEmbeddedPublicKey, MLK_ERR_INVALID_SK),
        (Operation::Decapsulate, MLK_ERR_PCT_FAIL),
        (Operation::Decapsulate, -1),
    ] {
        assert_eq!(
            map_call(CallResult::Status(operation, status)),
            Err(Error::UnexpectedStatus(status))
        );
    }
    assert_eq!(
        map_call(CallResult::Status(Operation::Keypair, 7)),
        Err(Error::UnexpectedStatus(7))
    );
}
