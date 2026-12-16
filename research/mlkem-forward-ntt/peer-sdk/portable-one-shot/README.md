# Portable one-shot ML-KEM-768 inside ContextBound

This experiment follows the [Linux provider comparison](https://github.com/billlza/q-periapt/tree/84a601bcf0a17689886449960d0aea2f993af8e7/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-provider-comparison/linux) on [the SDK candidate](https://github.com/billlza/q-periapt/commit/1be47b3777436bdfae42868ffa9b7629512a768d). It changes the portable implementation in a disposable measurement fixture. The SDK, published packages, provider dispatch and upstream vendor tree remain unchanged.

## Apple arm64 results

All C paths in these comparisons use portable C with Apple Clang 21 at `-O3`. Apple’s native arithmetic and SHA-3 implementation are a separate profile. Positive reductions favour the experimental code. The table reports the median of the paired elapsed-time reductions.

| Workload | Control | Candidate | Reduction | Faster blocks |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768, cycling 25 encoded keys | 11.77 µs | 9.99 µs | 15.21% | 128/128 |
| ML-KEM-768, new key per input | 13.50 µs | 9.94 µs | 26.24% | 128/128 |
| ContextBound, first process, new key per input | 53.35 µs | 49.28 µs | 7.64% | 63/64 |

Each C layout has 64 timed blocks of 64 inputs. Every block runs both implementations twice, alternating the one in the outer positions between blocks. The two layouts reverse the generated definition order. They do not guarantee a particular compiler layout. In the fresh workload each layout uses 4,096 pre-generated timed recipient keys plus 64 for warm-up. The reference, typed and compacting variants receive the same inputs. The primary manifest also includes an initial pilot taken before adding the 2,048 matrix checks. The reported numbers exclude that pilot.

### Contributions

The typed variant validates the encoded key and reconstructs the typed public vector and matrix in the same call. It uses the prepared path's existing noise, inverse and packing operations without storing a persistent recipient object. That change reduces elapsed time by 10.70% with the 25 keys and 9.31% with fresh recipients. The second change replaces four-way public matrix sampling in the portable build with serial SHAKE128 streams and compacting stores. Against the typed variant, the incremental reductions are 4.85% and 18.63%. The combined figures above are measured directly in separate blocks.

Only the public matrix uses the compacting stores. Four three-byte groups contain at most eight accepted coefficients. The fast loop enters at a count of at most 248, so its largest write index is 255. Rejected candidates do not advance the write index. The scalar tail checks the remaining capacity before every second write. The existing public-key modulus check, SHAKE stream order, rejection threshold and workspace erasure remain in place. Both build profiles checked 2,048 full matrices, 25 ACVP cases, 12,800 three-way byte comparisons and 25 noncanonical public keys per layout. These are functional checks. Binary side-channel qualification and target-specific cumulative stack bounds remain open.

## SDK comparison

The temporary Rust fixture copies the current SDK source. It uses the same ContextBound code, X25519, input bytes and policy across the four providers. Both portable variants share a private C translation unit and a separate test-only FFI crate. Key generation, deterministic fixture input derivation, output validation and final object disposal occur outside the measured intervals. Each execution tests 2,048 distinct timed recipients and 64 warm-up keys. The same input set is reused across comparisons and process launches. All four ciphertexts and shared secrets in every block must agree.

| Compared with | Median of six process medians | Range | Faster blocks |
| --- | ---: | ---: | ---: |
| Stock portable C | 7.67% | 7.16% to 8.00% | 378/384 |
| RustCrypto ml-kem 0.3.8 | 3.81% | 3.69% to 4.01% | 367/384 |
| libcrux-ml-kem 0.0.8 | 1.49% | 1.30% to 1.85% | 302/384 |

The SDK comparison uses one local executable built with Rust 1.98.1 and the upstream fips204 v0.5.1 source override. The staged lock digest precedes the local override. The effective lock digest records the same file with only the registry source and checksum for fips204 removed. The hosted runs use the registry lock. These values apply to the tested workload on this machine. They cannot be used to infer the Linux x86-64 ranking.

## Reproduction

Run `python3 -ISB check.py` here to verify the record checksums, regenerate every reported summary, and exercise ten malformed records. Per-comparison rows report the two median times in microseconds, the paired reduction, both order-specific reductions, the number of faster blocks and total blocks. In the C summaries the control comes first. In the SDK summaries the experiment comes first.

The hosted jobs pin the measured revision in each log. Use the workflow at the linked commit to reproduce each study, since the experimental branch advances between runs.

| Workload | Workflow | Actions run |
| --- | --- | --- |
| Cycling public keys | [C comparison](https://github.com/billlza/q-periapt/blob/faa1edd6d2da85f6ebf8aedbc08aa93cda61b3ab/.github/workflows/portable-one-shot.yml) | [Linux](https://github.com/billlza/q-periapt/actions/runs/49909121003) |
| Fresh recipient per input | [Fresh keys](https://github.com/billlza/q-periapt/blob/69ae146b164e76c4f0e3ba172cb41932bc384a04/.github/workflows/portable-one-shot.yml) | [Linux](https://github.com/billlza/q-periapt/actions/runs/49909500584) |
| Full SDK | [ContextBound](https://github.com/billlza/q-periapt/blob/4e5daa797f09a12c54c423e516e1442a8c5de3ff/.github/workflows/portable-one-shot.yml) | [Linux](https://github.com/billlza/q-periapt/actions/runs/49910168221) |
