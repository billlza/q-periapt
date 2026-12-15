# Repeat after the ML-DSA dependency update

[Source 93f96db9](https://github.com/billlza/q-periapt/commit/93f96db9cc9b1548e161cb20a8533757f1ddc583) · [Native job 152854295816](https://github.com/billlza/q-periapt/actions/runs/49631710556/job/152854295816) · [Initial results](../README.md)

The second workflow tested merge bf6b8ceb1139fff8363648e28bd363273ea7dfc6 with tree 49451ce4cd4b000abd28043c3f57c1a69a1a4759. Its ML-KEM source manifests and matched inputs agree with the initial experiment. The optimized shared library hashes are identical to those from the initial hosted run. All archive sizes, SHA-256 values and revisions can be checked offline.

The native host reported Intel(R) Xeon(R) 6975P-C and cc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0. With the same measurement settings, the paired forward speedup was 2.117× (31/31 wins). The table gives median times and the median of within-block latency reductions, with negative values indicating regressions. The two runs used the same order seed. Interpret them separately.

| ML-KEM operation | Candidate (µs) | vs matched-codec | Wins | vs upstream AVX2 | Wins |
|---|---:|---:|---:|---:|---:|
| 512 key generation | 5.118 | 2.31% | 29/31 | 3.71% | 29/31 |
| 512 encapsulation | 5.850 | 2.98% | 30/31 | 2.67% | 30/31 |
| 512 decapsulation | 7.506 | 4.43% | 31/31 | 1.77% | 26/31 |
| 768 key generation | 7.651 | 2.77% | 30/31 | 3.35% | 30/31 |
| 768 encapsulation | 8.414 | 2.86% | 31/31 | 3.99% | 31/31 |
| 768 decapsulation | 10.885 | 4.39% | 29/31 | 2.13% | 28/31 |
| 1024 key generation | 10.192 | 2.73% | 30/31 | 3.27% | 29/31 |
| 1024 encapsulation | 11.197 | 2.99% | 27/31 | 3.88% | 27/31 |
| 1024 decapsulation | 14.242 | 3.87% | 31/31 | 3.53% | 30/31 |

## Local inverse transform

On the Xeon Platinum 8573C the original and chained inverse transforms took 149.39 and 79.29 ns respectively, including a 512-byte input copy. The paired median speedup was 1.903× with 97 wins in 101 randomized blocks. Each block used 8,192 calls cycling through 16 signed input polynomials. The comparison checks exact equality after each distinct input and at the end of the run. Run inverse.py from the native source tree with /tmp/qpn-parent.c as the first argument, as prepared in the parent directory's reproduction instructions. This standalone inverse measurement was local.

## Replay

Run python3 check.py inside this directory. For each operation the two output entries compare the chained profile with matched-codec and upstream-avx2-registers, in that order. The script verifies archived digests, checks the input identities against the initial measurement and recomputes each result. The bounds are pointwise order-statistic intervals using the same convention as the initial measurement.
