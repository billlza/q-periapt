// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Report the selected ML-KEM implementation after checking all three parameter sets.
//! The deterministic inputs below are public test fixtures only.
//!
//! Run with `cargo run --locked --release -p q-periapt-backends --example archive_dispatch`.
//! On Linux x86-64, append `--features linux-x86_64-avx512` to test runtime selection.
use q_periapt_mlkem_native_sys::{active_implementation_id, Error, MlKem1024, MlKem512, MlKem768};

macro_rules! exercise {
    ($kem:ident) => {{
        let mut pk = [0; $kem::PUBLIC_KEY_LEN];
        let mut dk = [0; $kem::DECAPSULATION_KEY_LEN];
        let mut ct = [0; $kem::CIPHERTEXT_LEN];
        let mut expected = [0; 32];
        let mut actual = [0; 32];
        for i in 0..32_u8 {
            $kem::keypair_derand(&[i; 64], &mut pk, &mut dk)?;
            $kem::encapsulate_derand(&pk, &[i + 1; 32], &mut ct, &mut expected)?;
            $kem::decapsulate(&dk, &ct, &mut actual)?;
            assert_eq!(actual, expected);
            ct[0] ^= 1;
            $kem::decapsulate(&dk, &ct, &mut actual)?;
            assert_ne!(actual, expected);
            let rejected = actual;
            $kem::decapsulate(&dk, &ct, &mut actual)?;
            assert_eq!(actual, rejected);
        }
    }};
}

fn main() -> Result<(), Error> {
    let active = active_implementation_id();
    exercise!(MlKem512);
    exercise!(MlKem768);
    exercise!(MlKem1024);
    assert_eq!(active_implementation_id(), active);
    println!("{active}");
    Ok(())
}
