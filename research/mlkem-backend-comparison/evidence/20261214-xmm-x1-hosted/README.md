# Hosted XMM x1 qualification

[Forward NTT run 49423529005](https://github.com/billlza/q-periapt/actions/runs/49423529005)
passed both jobs on attempt 1 on 14 December 2026. GitHub tested PR #243
at merge `3c30f120674f55340a9cfc555c2d5513a6f08f45` with parents
`4c024b5abb891e9607904098760093119c9310f5` and
`f85cf6478563e9026f191fcfd217ff9ebc3b209c`. The merge and PR head both
have tree `737971be5d40c4198052f56737574e3c73ff579c`.

## Native AVX-512 job

On an Intel Xeon 6975P-C with GCC 13.3.0, CPU 0, the XMM profile reduced
single-state permutation latency by **4.88%** against the fused x4 profile
from #241. All nine complete ML-KEM operations improved by **1.59–3.90%**
against #241 and **2.77–4.13%** against upstream AVX-512 x1+x4. Each of
these eighteen paired complete-operation comparisons favored the XMM
profile in at least 30 of 31 blocks. Each lower interval endpoint exceeded
zero. The sign of every x1 and full-KEM median held in a post hoc split
by whether the candidate ran before or after each of those controls.

| Operation | Candidate median ns | Reduction vs #241 (%) | Reduction vs upstream x1+x4 (%) |
|---|---:|---:|---:|
| x1 | 201.38 | 4.88 | 5.15 |
| x4 | 217.33 | −0.16 | 7.55 |
| 512-keyGen | 5126.89 | 2.04 | 2.84 |
| 512-encap | 5902.82 | 1.59 | 2.77 |
| 512-decap | 7433.25 | 2.68 | 3.54 |
| 768-keyGen | 7702.68 | 2.46 | 3.25 |
| 768-encap | 8468.92 | 2.54 | 3.05 |
| 768-decap | 10768.97 | 3.54 | 3.82 |
| 1024-keyGen | 10196.62 | 2.07 | 3.66 |
| 1024-encap | 11227.72 | 2.73 | 3.41 |
| 1024-decap | 14271.48 | 3.90 | 4.13 |

Against #241, the native x4 benchmark recorded a **0.160% latency increase**
with a pointwise interval of **0.032–0.398%**. The four-state source and
integrated x4 call counts match. The cause of this difference remains
undetermined. The x1 reduction against #241 had a pointwise interval of
4.409–5.231%. These observations are specific to this hosted cohort.

The ten profiles passed 180 ACVP cases and 154 SHAKE boundary combinations
each. The XMM profile and the two controls in the table each passed 1,634
four-state cases and 1,634 groups of four serial x1 tests against the
scalar oracle. All nine x1 and x4 call counts under UBSan matched #241.
The native probe admitted AVX2, BMI2, POPCNT, SSSE3, SSE4.1 and AVX-512F/VL/DQ.

Each of 31 blocks uses randomized profile order with 4,096 native calls per
permutation or 512 calls through ctypes for a complete KEM operation. Each
paired reduction is `100 * (1 - candidate / control)`. The table shows
medians. The 10th and 22nd ordered block reductions give nominal 97.055%
pointwise intervals assuming independent continuous observations. These
descriptive intervals have no adjustment for multiple comparisons or
serial dependence. The default SDK implementation remains unchanged.

## Artifact verification

Both ZIP archives retain the exact GitHub artifact bytes and SHA-256
digests. The separate baseline job used an Intel Xeon 6973P-C on CPUs
0–3. Its seven profiles and polynomial checks are verified separately
from the AVX-512 estimates. The original reports inside the ZIPs retain
the source and binary digests, compiler settings and raw timings.

From this directory, the first two commands verify the packet and
recompute the summaries offline. The third also checks all 163 compiler,
comparison and vector inputs against the repository root at the tested
source revision.

```sh
sha256sum --check SHA256SUMS
python3 summarize.py | cmp - summary.json
python3 summarize.py ../../../.. | cmp - summary.json
```
