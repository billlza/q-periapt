# Portable C on Linux

The [arm64 worker](https://github.com/billlza/q-periapt/actions/runs/49909121003/job/153817116165) compared one-shot ML-KEM-768 implementations with 25 rotating public keys. Both C compilers passed the matrix, ACVP, equality and noncanonical-key checks at both optimization levels. The elapsed-time figures below use the optimized portable code on both sides.

| Compiler | Control | Candidate | Paired reduction | Faster blocks |
| --- | ---: | ---: | ---: | ---: |
| GCC 13.3 | 24.7069 µs | 19.6184 µs | 20.62% | 128/128 |
| Clang 18.1 | 23.9182 µs | 19.1263 µs | 20.06% | 128/128 |

In this run, reversing the definition order yielded identical optimized binary hashes with Clang. Both Apple Clang runs also had identical hashes within each workload. These are repeated executions of the same binary in those cases. GCC produced two different executable hashes. A different hash by itself does not establish a different instruction layout.

Each text record contains its job URL, original artifact URL, the artifact ZIP digest from GitHub, the exact revision, and the retained trial output from the job log. The Linux measurements here deliberately select portable C. They leave the normal Linux ARM64 backend selection intact. Run `python3 -ISB check.py` in this directory to compare recomputed and recorded summaries.
