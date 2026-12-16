# How Rust build settings affect the comparison

16 December 2026 · Apple Silicon · rustc 1.98.1 · Clang 21 · ml-kem 0.3.8 · mlkem-native 2.1.0

Use **1.68–1.70×** for ML-KEM-768 in the CPU-tuned comparison with Rust release overflow checks off. The 4.43–4.45× result in the [initial packet](../20261216-apple) applies specifically to the checked workspace profile. For the same tuned release comparison, portable C takes about **45% more time** than RustCrypto. The choice of implementation matters.

## Time ratio of RustCrypto to Q-Periapt

A value above one favours Q-Periapt. Both use pre-expanded public keys. Timings exclude key construction, external randomness generation and transport. Each interval spans the two medians of paired ratios obtained with different input and order seeds on one machine.

| Rust CPU target | Rust overflow checks | Arm 512 | Arm 768 | Arm 1024 | Portable C 768 |
|---|---|---:|---:|---:|---:|
| Default | On | 3.554–3.606 | 4.430–4.455 | 4.518–4.572 | 1.800–1.807 |
| Native | On | 3.098–3.107 | 3.815–3.848 | 3.885–3.925 | 1.587–1.591 |
| Native | Off | 1.402–1.410 | 1.683–1.699 | 1.624–1.630 | 0.687–0.689 |
| Default | Off | 1.402–1.478 | 1.738–1.749 | 1.614–1.659 | 0.696–0.697 |

The Arm path won 384 of 384 paired blocks across the two profiles with overflow checks off. The portable C implementation lost all 384 of those blocks against the same Rust library. With both compilers targeting the local Arm hardware and Rust overflow checks off, median ML-KEM-768 time was 1.79–1.85 µs for the Arm owner and 3.03–3.10 µs for RustCrypto.

The Rust flags affect both the driver and Rust dependencies. Both CPU settings expose SHA3 to Rust on this host. The C objects retain the same architecture flags in all four builds. All builds use opt-level 3, thin LTO for Rust, one codegen unit and the same dependency lock. Each build checks the same public vectors, rejected encodings and deterministic ciphertext and shared-secret pairs before timing. Each profile was built separately, in table order. Differences between profiles include run-to-run variation. The repository's shipping overflow checks remain enabled. The [one-shot C reuse experiment](../20261216-apple/one-shot) uses no Rust code.

## Reproduction

Run `python3 -I -S -B replay.py` from this directory with its sibling packet present. It verifies both manifests and recomputes 48 paired cells from 1,536 blocks. The checked profile comes from the sibling packet. The other three are stored here with their executable digests and build logs. Temporary build paths in those logs were replaced with a neutral label. The target files were collected with `rustc +1.98.1 --print cfg` with and without `-C target-cpu=native`.

For a fresh experiment use [the four-profile workflow](https://github.com/billlza/q-periapt/blob/633023ae4402a71865068236d68a8fe1f89cf437/.github/workflows/measure-prepared-interop.yml) or call `compare.py` once per profile with a fresh output directory as shown there. Local builds used the offline Cargo cache. [Hosted checks](https://github.com/billlza/q-periapt/actions/runs/49739490689) run separately on Linux x86-64, Linux arm64 and macOS.
