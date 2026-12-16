# Incremental SDK timing for single-decode validation

[Passing workflow](https://github.com/billlza/q-periapt/actions/runs/49932690800) · [Code](https://github.com/billlza/q-periapt/tree/9e35f5115a4ee78469e7d6f02d33e1922d16c95c/research/mlkem-forward-ntt/peer-sdk/one-shot-scan) · [Control PR](https://github.com/billlza/q-periapt/pull/261)

Both release executables use the PR 261 portable feature on Linux x86-64. The control uses the original header. The candidate replaces only that header before rebuilding and running tests. The workflow checks the original header digest, requires different executables, verifies the candidate, restores the original bytes and verifies all recorded inputs. The two builds intentionally share the same feature identifier. Binary hashes and the candidate header hash distinguish them.

| C compiler | PR 261 µs | Single decode µs | Median paired reduction | Control outer | Candidate outer | Faster blocks |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GCC | 103.6698 | 101.8995 | 1.6676% | 2.3781% | 1.2307% | 63/64 |
| Clang | 102.3231 | 100.3167 | 1.9521% | 2.3284% | 1.5691% | 64/64 |

Each worker used 64 warm-up keys and 4,096 distinct timed keys with alternating ABBA and BAAB blocks. Both timed the public ContextBound encapsulation path, including platform randomness. Across the two workers there were 32,768 timed calls. Absolute times come from different hosts. Each reduction is paired against PR 261 on the same worker. Reporting a cumulative reduction against stock requires a new matched comparison.

Both workers passed the release tests (146), dispatch tests (36) and Clippy with warnings denied. [Earlier run](https://github.com/billlza/q-periapt/actions/runs/49931520140) reached the timing and test steps but failed Clippy in the benchmark example. Its two initial-* files are preserved separately and excluded from the table. The corrected example uses fixed-size slices. Run `python3 -ISB run.py gcc.log` or substitute any of the other three timing logs.

The optional integration.patch is based on bb9d16f51d13fa99d7378b2f6160e989bf219243. It contains the measured header, one development inventory digest, and regression tests for all 768 positions using four boundary values. Both `git apply --check` on the original and `git apply -R --check` on the modified files passed locally. The local patch passed 116 source and release contract tests, strict C99 compilation, UBSan and optimized C tests. The hosted study ran the candidate header with the release SDK. The extra local tests and manifest change are not present in the measured checkout. The patch has not been applied to the open PR.
