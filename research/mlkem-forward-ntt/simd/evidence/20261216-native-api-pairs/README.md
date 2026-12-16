# Native ML-KEM Rust API comparisons

[Source 2f851475](https://github.com/billlza/q-periapt/commit/2f851475dce0df4e64c2813886f956e13bdda3ed) · [macOS, Linux Arm and Linux x86 CI](https://github.com/billlza/q-periapt/actions/runs/49725396385) · [raw blocks](apple-local/blocks.csv) · [seed summaries](apple-local/summary.csv) · [driver](driver/main.rs.txt)

## Linux verification

Both [hosted jobs](https://github.com/billlza/q-periapt/actions/runs/49725396385) verified all deterministic outputs before timing. The native API was faster in 576/576 pairs per job. These ratios compare RustCrypto time with Q-Periapt time. The x86 worker selected AVX2 even though the build exposed the opt-in AVX-512 tier. These Linux results measure the selected paths only.

| Runner | Selected implementation | ML-KEM-768 keygen | Encapsulation | Decapsulation | All 18 cell medians | Raw ZIP |
|---|---|---:|---:|---:|---:|---|
| [linux-x86_64](linux-x86_64/summary.csv) | `mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2` | 1.844–1.848 | 1.222–1.222 | 1.379–1.380 | 1.072–2.202 | [16966809432](https://github.com/billlza/q-periapt/actions/runs/49725396385/artifacts/16966809432) |
| [linux-arm64](linux-arm64/summary.csv) | `mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar` | 2.262–2.266 | 1.269–1.270 | 1.574–1.575 | 1.084–2.266 | [16967134211](https://github.com/billlza/q-periapt/actions/runs/49725396385/artifacts/16967134211) |

[The job receipts](linux-receipts.json) retain the runner-selected implementation, source revision, artifact URL, expiry and ZIP digest. The per-seed CSV files are the exact summary lines printed by each job. The original binary, system information, raw blocks, driver and lockfile are in each ZIP. The GitHub retention deadline for the two ZIPs is 16 March 2027. This timing comparison uses the same API boundaries as the Apple run below.

## Local Apple Silicon results

The native arm64 build selected mlkem-native 2.1.0 with Armv8.4-A arithmetic and FIPS 202. Its C archive matches the [direct parent build](https://github.com/billlza/q-periapt/blob/1e8906cc1038b72f907a94609951c5e21cbf627e/research/mlkem-forward-ntt/simd/evidence/20261216-apple-dispatch/ARM.md). These measurements compare two implementations on one host. They do not measure an improvement introduced by the new x86 code.

| ML-KEM | Operation | Q-Periapt sys µs | RustCrypto 0.3.8 µs | Paired speed ratio |
|---|---|---:|---:|---:|
| 512 | keygen | 2.915–2.936 | 5.858–5.881 | 1.971–2.005 |
| 512 | encap | 3.271–3.272 | 4.749–4.831 | 1.446–1.464 |
| 512 | decap | 4.309–4.493 | 7.153–7.308 | 1.607–1.665 |
| 768 | keygen | 4.793–4.995 | 9.733–9.969 | 2.009–2.010 |
| 768 | encap | 4.975–5.106 | 6.527–6.736 | 1.313–1.317 |
| 768 | decap | 6.571–6.713 | 9.807–9.965 | 1.471–1.499 |
| 1024 | keygen | 6.900–6.938 | 14.044–14.137 | 2.036–2.044 |
| 1024 | encap | 7.333–7.724 | 8.742–8.998 | 1.191–1.196 |
| 1024 | decap | 9.480–9.500 | 12.964–13.039 | 1.367–1.371 |

Each range spans the two ordering seeds. For each seed and operation the time is the median batch duration divided by 512. The speed ratio is the median of the 32 within-block RustCrypto / Q-Periapt duration ratios. The native interface used less time in all 576 pairs. These are repeated observations on one machine, without CPU affinity or fixed frequency. The ranges are descriptive.

## Effect of measurement order

Splitting the original blocks by which implementation ran first preserves the direction in all 36 groups. Each seed, parameter set and operation has 16 native-first and 16 RustCrypto-first blocks. For ML-KEM-768, the group medians span 1.995–2.021× for key generation, 1.308–1.326× for encapsulation and 1.456–1.503× for decapsulation. These groups reuse the same 576 pairs. Run `python3 -I -S apple-local/order.py.txt` to verify the input digest and reproduce the [order breakdown](apple-local/order-summary.csv).

## Comparison boundary

Both APIs run in one optimized executable with ThinLTO, one codegen unit and overflow checks. RustCrypto uses the default allocator, hazmat for deterministic encapsulation, and zeroize. Both receive the same 32 fixed public test inputs per parameter set. The harness checks public keys, ciphertexts, shared secrets and successful decapsulation before timing. The seeds 203038 and 203039 control execution order only. For each cell, 16 blocks run Q-Periapt first and 16 run RustCrypto first. Each timed batch follows 64 warm-up operations. Random-number generation, I/O and fixture construction are outside the timed interval.

Q-Periapt writes caller-owned byte arrays and processes the serialized keys. RustCrypto works with its in-memory key objects. Key generation includes dropping the RustCrypto object with zeroization enabled. The native wrapper reuses output buffers. Encapsulation and decapsulation reuse RustCrypto's parsed keys. Results describe the APIs under these workloads. They should not be attributed to an isolated transform, a protocol handshake, or the entire SDK.

## Reproduction

Run from the source tree containing this packet with the 1.98.1 toolchain. For an offline replay copy driver/summarize.py.txt alongside a fresh copy of apple-local/blocks.csv and run it in that directory. The original logs use $ROOT in place of the local checkout path.

```sh
set -eu
mkdir -p target/mlkem-api-pair
for file in Cargo.toml Cargo.lock main.rs summarize.py; do
  cp "research/mlkem-forward-ntt/simd/evidence/20261216-native-api-pairs/driver/$file.txt" "target/mlkem-api-pair/$file"
done
cd target/mlkem-api-pair
export RUSTFLAGS='-D warnings'
cargo +1.98.1 fetch --locked
cargo +1.98.1 clippy --offline --locked --release -- -D warnings
cargo +1.98.1 build --offline --locked --release
target/release/mlkem-api-pair > blocks.csv
python3 -I -S summarize.py
```
