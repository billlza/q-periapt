# Hosted fused Keccak θ qualification

[PR 241](https://github.com/billlza/q-periapt/pull/241) passed both jobs of
[Forward NTT run 49406362502](https://github.com/billlza/q-periapt/actions/runs/49406362502).
Both ZIPs are the original GitHub downloads. Their SHA-256 digests and byte
counts match the GitHub artifact records in `github-provenance.json`.
The tested PR merge was `9b37be1a1cca339cdd7727938f636179fab88862`.
Its recorded tree `d6ff540dd177f00fb8712d4cb9521ec6eb788d87` equals the
published tree of head `4c024b5abb891e9607904098760093119c9310f5`. All 17
published file blob IDs were checked at the head through the GitHub API.

The AVX-512 job ran on an Intel Xeon 6975P-C with GCC 13.3.0, pinned to
logical CPU 0. The nine profiles passed all 180 ACVP cases per profile.
The mixed and fused profiles each passed 1,634 four-state permutation and
154 SHAKE boundary cases. Their UBSan x1 and x4 integrated call counts
match operation by operation. Source input hashes, generated fixtures,
vector digests and candidate build definitions match the
[local AMD cohort](../20261214-fused-theta/README.md). CPU, compiler and
environment differ. The results below use only the hosted native job.

## Hosted paired measurements

Each row contains 31 randomized blocks. KEM batches include 512 complete
calls through ctypes. The x4 batches call the permutation 4,096 times in C.
Time is the fused profile's median in ns. Reductions are the medians of
100 × (1 − fused time / control time) across paired blocks. Brackets give
the 10th and 22nd order statistics, a pointwise 97.06% median interval
under independent continuous observations. These descriptive intervals
have no simultaneous or serial-correlation adjustment.

| Operation | Time (ns) | Reduction vs mixed (%) | Reduction vs upstream x1+x4 (%) |
|---|---:|---:|---:|
| x4 | 217.44 | 10.63 [10.19, 10.88] | 4.62 [4.40, 5.13] |
| 512-keyGen | 5230.87 | 2.43 [2.25, 2.65] | 0.61 [0.12, 1.22] |
| 512-encap | 6016.40 | 2.39 [1.99, 2.65] | 1.58 [1.21, 1.77] |
| 512-decap | 7642.97 | 1.43 [1.00, 1.73] | 1.09 [0.68, 1.49] |
| 768-keyGen | 7874.94 | 1.79 [1.29, 2.11] | 0.63 [0.20, 1.42] |
| 768-encap | 8739.44 | 2.88 [2.56, 3.33] | 0.79 [0.43, 1.13] |
| 768-decap | 11154.77 | 2.05 [1.73, 2.32] | 0.69 [0.20, 1.40] |
| 1024-keyGen | 10350.93 | 2.86 [2.33, 3.42] | 1.80 [1.28, 2.02] |
| 1024-encap | 11628.22 | 1.71 [1.46, 1.98] | 0.66 [0.30, 1.28] |
| 1024-decap | 14814.07 | 1.64 [1.28, 1.90] | 0.68 [0.37, 0.93] |

In this hosted run, all nine complete KEM medians favor fusion over both
controls and each displayed interval excludes zero. The two local AMD
runs also favor fusion over mixed in all nine KEM medians, with several
intervals spanning zero. In particular, the small hosted advantage over
upstream for ML-KEM-768 decapsulation was not consistent across local runs.
The production backend remains unchanged.

Run `sha256sum -c SHA256SUMS` and `python3 summarize.py | diff - summary.json`
in this folder to check the archives and recalculate the results offline.
