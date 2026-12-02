use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128, Shake256,
};

fn main() {
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    assert!(std::arch::is_aarch64_feature_detected!("sha3"));
    for size in [0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 4096] {
        let input: Vec<_> = (0..size).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        for width in [128, 256] {
            for output in [0, 1, 32, 64, 135, 136, 137, 168, 169, 500] {
                let mut bytes = vec![0; output];
                if width == 128 {
                    let mut hash = Shake128::default();
                    hash.update(&input);
                    hash.finalize_xof().read(&mut bytes);
                } else {
                    let mut hash = Shake256::default();
                    hash.update(&input);
                    hash.finalize_xof().read(&mut bytes);
                }
                print!("{width},{size},{output},");
                for b in bytes {
                    print!("{b:02x}");
                }
                println!();
            }
        }
    }
}
