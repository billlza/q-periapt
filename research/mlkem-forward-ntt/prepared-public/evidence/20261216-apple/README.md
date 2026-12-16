# Reusing an ML-KEM encapsulation key

16 December 2026 · Apple Silicon · arm64 macOS 26.7.3 · Clang 21 · rustc 1.98.1 for the API comparison

The experimental owner validates a public key, decodes the polynomial vector, expands the transposed public matrix, and computes H(ek) once. Each encapsulation generates a fresh noise vector from its own input and clears the temporary work area. The owner stores only public data. A failed replacement revokes the previous value. The object is process-local and backend-specific. Never serialize it or reuse randomness. No SDK, wire format or dispatch defaults changed.

[Source and reproduction scripts](https://github.com/billlza/q-periapt/tree/5467649746fcf86b4672c6d6894f36cc750b1773/research/mlkem-forward-ntt/prepared-public) · [One-shot CI](https://github.com/billlza/q-periapt/actions/runs/49737634358) · [Prepared API CI](https://github.com/billlza/q-periapt/actions/runs/49738202347)

## Apple native results

| ML-KEM | Context bytes per key | Two calls per preparation | Four calls | Already prepared | RustCrypto time / Q-Periapt time, both prepared |
| --- | ---: | ---: | ---: | ---: | ---: |
| 512 | 3,136 | 26.82–27.26% | 40.14–40.40% | 53.54–53.66% | 3.55–3.61× |
| 768 | 6,208 | 33.84–33.92% | 50.65–51.01% | 67.70–67.73% | 4.43–4.45× |
| 1024 | 10,304 | 35.69–36.28% | 53.84–54.09% | 71.18–71.28% | 4.52–4.57× |

Each range gives the two order-seed results. Percentages compare the prepared C implementation with the one-shot C function of the same mlkem-native 2.1.0 build. A single use including preparation yielded changes between −0.17% and +1.27% across all three levels. The repeat-use crossover in this experiment was two calls. No key generation or decapsulation speedup is claimed.

The prepared Rust comparison uses the same release process with 25 resident public keys per implementation. RustCrypto ml-kem 0.3.8 has alloc, hazmat and zeroize enabled, including its default matrix cache. Both exclude key construction. Rust calls the Q-Periapt C prototype through a private typed Rust owner. The C compilation unit uses the Armv8.4-A SHA3 implementation. This compares the available implementations with their selected builds. It does not isolate a novel algorithm or predict performance on another CPU.

## Evidence and replay

Run `python3 -I -S replay.py` here. It checks the packet hashes, every release cell, timing order, counts, and the local CLI experiment. Each release cell has 32 blocks of 256 calls with 16 blocks per order. Values are medians of paired ratios. Each seed uses distinct deterministic public inputs. The order strata are also retained in the Rust comparison. Treat blocks as repeated observations of one host. CPU model lookup was unavailable locally.

- `one-shot` holds 1,920 release blocks across Arm and portable C. A uses setting of zero rotates over 25 precomputed contexts, excluding setup. Positive values charge preparation on each group of that many calls. Every timed ciphertext and shared secret matched the control. The two UBSan files are correctness runs. They include the C instrumentation, with assembly exercised through output equality. Each run checks 75 published encapsulation vector cases and 75 unsuccessful key replacements across three levels. The initial screening run is retained separately and excluded from the table. The local binaries are identified by digest. CI also retains build outputs.
- `rustcrypto` holds 384 paired release blocks across Arm and portable C. Each tier and seed checked 75 vector cases, 75 invalid keys and 24,576 additional ciphertext and shared-secret pairs before timing. The Arm owner won 192/192 blocks. Portable C won 191/192. The Rust driver pins its dependency graph and passes Clippy with warnings denied.
- `codeql` covers a separate compiler experiment using rustc 1.99.1 on a local ARM64 source snapshot with fips204 0.5.0. Its lock digest and source digest are in env.json. Four fresh target directories in ABBA order test the CLI test-link command with a native target. All four had the same 153 normalized compiler units. The candidate reduced the median logical size by 57.53% and elapsed time by 25.40%. This is a local proxy for a compile step. The actual cross-target experiment uses the updated dependencies and pinned 1.99.0 compiler. [Two-file patch](https://github.com/billlza/q-periapt/commit/f06595195fc8b8b2431f424eb737179347990764) · [Paired CI](https://github.com/billlza/q-periapt/actions/runs/49737025193) · [Extraction CI](https://github.com/billlza/q-periapt/actions/runs/49738674937)

The local result files have null GitHub job identities because they were recorded outside Actions. The C harness at 49bc8a6c380e35c6a434fce415f47990d7c609bc and the Rust harness at 5467649746fcf86b4672c6d6894f36cc750b1773 both verify the 188 recorded source and vector blob identities against the working copy. Use the corresponding checkout, then run `python3 -I -S research/mlkem-forward-ntt/prepared-public/run.py . /tmp/qp-one-shot` or `python3 -I -S research/mlkem-forward-ntt/prepared-public/compare.py . /tmp/qp-paired` with a new output directory.

The benchmark accepts only deterministic public fixtures. Production integration still requires a review of the owner lifetime, error handling and backend binding in the shipping API.
