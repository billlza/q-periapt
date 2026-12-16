// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Paired throughput of the safe sys API against its AVX2-only build.
//! Both crates resolve calls into one pinned archive. Inputs are public fixtures.
use std::hint::black_box;
use std::time::Instant;

fn blocks(label: &str, state: &mut u64, mut call: impl FnMut(bool, usize)) {
    for i in 0..64 {
        call(false, i % 32);
        call(true, i % 32);
    }
    for block in 0..31 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        let first = *state & 1;
        let mut elapsed = [0_u128; 2];
        for tier in [first, 1 - first] {
            let start = Instant::now();
            for i in 0..512 {
                call(tier == 1, i % 32);
            }
            elapsed[tier as usize] = start.elapsed().as_nanos();
        }
        println!("{label},{block},{first},{},{}", elapsed[0], elapsed[1]);
    }
}

macro_rules! measure {
    ($kem:ident, $rank:literal, $state:expr) => {{
        use candidate::$kem as C;
        use control::$kem as A;
        let mut input = Vec::new();
        let mut pk = [0; C::PUBLIC_KEY_LEN];
        let mut dk = [0; C::DECAPSULATION_KEY_LEN];
        let mut ct = [0; C::CIPHERTEXT_LEN];
        let mut secret = [0; 32];
        for i in 0..32_u8 {
            let seed = [i; 64];
            let coins = [i + 1; 32];
            A::keypair_derand(&seed, &mut pk, &mut dk).unwrap();
            A::encapsulate_derand(&pk, &coins, &mut ct, &mut secret).unwrap();
            let reference = (pk, dk, ct, secret);
            C::keypair_derand(&seed, &mut pk, &mut dk).unwrap();
            C::encapsulate_derand(&pk, &coins, &mut ct, &mut secret).unwrap();
            assert_eq!(reference, (pk, dk, ct, secret));
            for run in [false, true] {
                if run {
                    C::decapsulate(&dk, &ct, &mut secret).unwrap();
                } else {
                    A::decapsulate(&dk, &ct, &mut secret).unwrap();
                }
                assert_eq!(secret, reference.3);
            }
            input.push((seed, coins, pk, dk, ct));
        }
        blocks(concat!($rank, "-keyGen"), $state, |new, i| {
            let seed = black_box(&input[i].0);
            if new {
                C::keypair_derand(seed, &mut pk, &mut dk).unwrap();
            } else {
                A::keypair_derand(seed, &mut pk, &mut dk).unwrap();
            }
            black_box((&pk, &dk));
        });
        blocks(concat!($rank, "-encap"), $state, |new, i| {
            let x = black_box(&input[i]);
            if new {
                C::encapsulate_derand(&x.2, &x.1, &mut ct, &mut secret).unwrap();
            } else {
                A::encapsulate_derand(&x.2, &x.1, &mut ct, &mut secret).unwrap();
            }
            black_box((&ct, &secret));
        });
        blocks(concat!($rank, "-decap"), $state, |new, i| {
            let x = black_box(&input[i]);
            if new {
                C::decapsulate(&x.3, &x.4, &mut secret).unwrap();
            } else {
                A::decapsulate(&x.3, &x.4, &mut secret).unwrap();
            }
            black_box(&secret);
        });
    }};
}

fn main() {
    let mut seed = std::env::args().nth(1).unwrap().parse::<u64>().unwrap();
    assert_ne!(seed, 0);
    println!("{}", control::active_implementation_id());
    println!("{}", candidate::active_implementation_id());
    println!("operation,block,first,control_ns,candidate_ns");
    measure!(MlKem512, "512", &mut seed);
    measure!(MlKem768, "768", &mut seed);
    measure!(MlKem1024, "1024", &mut seed);
}
