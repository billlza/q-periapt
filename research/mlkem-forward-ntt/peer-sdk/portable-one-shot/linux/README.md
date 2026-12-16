# Portable C on Linux

The [arm64 worker](https://github.com/billlza/q-periapt/actions/runs/49909121003/job/153817116165) compared one-shot ML-KEM-768 implementations with 25 rotating public keys. Both C compilers passed the matrix, ACVP, equality and noncanonical-key checks at both optimization levels. The elapsed-time figures below use the optimized portable code on both sides.

| Compiler | Control | Candidate | Paired reduction | Faster blocks |
| --- | ---: | ---: | ---: | ---: |
| GCC 13.3 | 24.7069 µs | 19.6184 µs | 20.62% | 128/128 |
| Clang 18.1 | 23.9182 µs | 19.1263 µs | 20.06% | 128/128 |

In this run, reversing the definition order yielded identical optimized binary hashes with Clang. Both Apple Clang runs also had identical hashes within each workload. These are repeated executions of the same binary in those cases. GCC produced two different executable hashes. A different hash by itself does not establish a different instruction layout.

Each text record contains its job URL, original artifact URL, the artifact ZIP digest from GitHub, the exact revision, and the retained trial output from the job log. The Linux measurements here deliberately select portable C. They leave the normal Linux ARM64 backend selection intact. Run `python3 -ISB check.py` in this directory to compare recomputed and recorded summaries.

## Full Linux matrix · 16 December 2026

Each cell gives a median paired reduction in elapsed time. A negative value means that the experimental implementation took longer. The primitive trials compare against stock portable C. The SDK trials compare four ML-KEM implementations inside the same ContextBound code with identical inputs, X25519 and policy. This experiment uses a separate test bridge. The integrated SDK change is tracked in [PR 261](https://github.com/billlza/q-periapt/pull/261).

| Host | C compiler | C, 25 keys | C, fresh keys | SDK vs stock | SDK vs RustCrypto | SDK vs libcrux |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| arm64 | GCC | 20.62% | 23.15% | 5.27% | 9.14% | 14.03% |
| arm64 | Clang | 20.06% | 22.43% | 5.13% | 9.56% | 14.40% |
| x86-64 | GCC | 13.27% | 18.98% | 5.80% | −11.78% | −10.79% |
| x86-64 | Clang | 17.62% | 21.78% | 7.28% | −9.33% | −8.76% |

The [rotating](https://github.com/billlza/q-periapt/actions/runs/49909121003) and [fresh](https://github.com/billlza/q-periapt/actions/runs/49909500584) primitive jobs recorded a total of 3,072 blocks including the two component comparisons. For the combined change, 1,023 of 1,024 blocks favored the candidate. Both source orders and both execution orders are included.

The [SDK experiment](https://github.com/billlza/q-periapt/actions/runs/49910168221) retained all 768 blocks and 98,304 timed encapsulations. Against the same stock portable implementation, 255 of 256 blocks favored the candidate. The two independent comparisons used RustCrypto ml-kem 0.3.8 and libcrux-ml-kem 0.0.8 with its architecture-specific features. On x86-64 the candidate won one of 128 blocks against RustCrypto and zero against libcrux. These figures describe the forced portable path. See the separate native dispatch measurements for other configurations.

Run `shasum -a 256 -c SHA256SUMS` and `python3 -ISB check.py` from this folder. Each result file preserves the original artifact identifier, ZIP digest, source commit, build identities and timing rows. The ZIP digests identify the original remote archives. The files here are extracts from the corresponding job logs.
