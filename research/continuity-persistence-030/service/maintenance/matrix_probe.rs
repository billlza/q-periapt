// SPDX-License-Identifier: Apache-2.0 OR MIT
// Isolated provider measurement using the original, independently verified public corpus.
use fips204::ml_dsa_65::{PrivateKey, KG};
use fips204::traits::{KeyGen, SerDes, Signer};
use std::{env, fs, io::Read, time::Instant};

const CONTEXT: &[u8] = b"Q-PERIAPT-CONTINUITY-IDENTITY-CANDIDATE/v1";

struct Sample {
    key: usize,
    coins: [u8; 32],
    bound: Vec<u8>,
    expected: Vec<u8>,
}

fn main() {
    let corpus = fs::read(env::args_os().nth(1).expect("public corpus")).expect("read corpus");
    let mut input = corpus.as_slice();
    let mut keys: Vec<PrivateKey> = Vec::new();
    let mut samples = Vec::new();
    for index in 1_u8..=4 {
        let (pk, sk) = KG::keygen_from_seed(&[index; 32]);
        let mut stored = [0; 1985];
        input.read_exact(&mut stored).expect("original public key");
        assert_eq!(&stored[..1952], pk.into_bytes());
        keys.push(sk);
        for purpose in [7_u8, 8] {
            for (n, len) in [0_u32, 1, 31, 32, 135, 136, 241, 1024]
                .into_iter()
                .enumerate()
            {
                let mut length = [0; 4];
                input.read_exact(&mut length).expect("wire length");
                let mut wire = vec![0; u32::from_be_bytes(length) as usize];
                input.read_exact(&mut wire).expect("wire");
                let body_len = len as usize + 4;
                assert_eq!(wire.len(), 4 + body_len + 3309 + 64);
                assert_eq!(wire[..4], (body_len as u32).to_be_bytes());
                let mut bound = Vec::from(CONTEXT);
                bound.push(purpose);
                bound.extend_from_slice(&wire[..4 + body_len]);
                samples.push(Sample {
                    key: usize::from(index - 1),
                    coins: [index + n as u8; 32],
                    bound,
                    expected: wire[4 + body_len..4 + body_len + 3309].to_vec(),
                });
            }
        }
    }
    assert!(input.is_empty());
    for block in 0..8 {
        for i in 0..samples.len() {
            let offset = if block % 2 == 0 {
                i
            } else {
                samples.len() - 1 - i
            };
            let number = (offset + 7 * block) % samples.len();
            let sample = &samples[number];
            let first = fips204::research_matrix_time();
            let start = Instant::now();
            let actual = keys[sample.key]
                .try_sign_with_seed(&sample.coins, &sample.bound, CONTEXT)
                .expect("original signing operation");
            let ns = start.elapsed().as_nanos();
            let last = fips204::research_matrix_time();
            assert_eq!(actual.as_slice(), sample.expected);
            assert_eq!(last.0 - first.0, 1);
            println!("{block},{number},{ns},{}", last.1 - first.1);
        }
    }
}
