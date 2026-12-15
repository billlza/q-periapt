# ML-KEM arithmetic qualification on 15 December 2026

[PR 248](https://github.com/billlza/q-periapt/pull/248) · [Tested revision](https://github.com/billlza/q-periapt/commit/194154cae036ed146f54ede2367b25ca138332b4) · [Native CI](https://github.com/billlza/q-periapt/actions/runs/49457769511) · [Methods](https://github.com/billlza/q-periapt/tree/194154cae036ed146f54ede2367b25ca138332b4/research/mlkem-forward-ntt/simd)

The comparisons use complete operations with identical Keccak within each pair. For each of 31 blocks, each profile performs 512 calls in shuffled profile order. Entries give the median of 100 × (1 − target time / control time) across blocks. Positive values mean lower latency. Parentheses count blocks with lower target latency. The two Linux AArch64 runs change the order seed on a single runner. All timings here use uninstrumented objects.

## Linux AArch64

The original NEON key generator took 2.886%, 3.290% and 6.005% longer than the forward-only profile at ranks two, three and four in the baseline archive. The new target uses widening accumulation of deinterleaved quadratic products, NEON reduction to canonical form and conversion to Montgomery form. The final comparisons measure the forward-only control and the previous four-hook implementation again in the same process.

| Operation | Forward only 203030 | Forward only 203031 | Previous NEON 203030 | Previous NEON 203031 |
|---|---:|---:|---:|---:|
| 512-keyGen | 8.089% (31/31) | 7.920% (31/31) | 10.195% (31/31) | 10.122% (31/31) |
| 512-encap | 16.747% (31/31) | 16.795% (31/31) | 11.739% (31/31) | 11.744% (31/31) |
| 512-decap | 16.355% (31/31) | 16.496% (31/31) | 10.033% (31/31) | 10.214% (31/31) |
| 768-keyGen | 7.362% (31/31) | 7.110% (31/31) | 10.763% (31/31) | 10.169% (31/31) |
| 768-encap | 14.762% (31/31) | 14.463% (31/31) | 11.754% (31/31) | 11.510% (31/31) |
| 768-decap | 13.533% (31/31) | 13.777% (31/31) | 9.813% (31/31) | 9.828% (31/31) |
| 1024-keyGen | 5.595% (31/31) | 5.231% (31/31) | 9.563% (31/31) | 9.406% (31/31) |
| 1024-encap | 12.055% (31/31) | 12.560% (31/31) | 10.970% (31/31) | 10.104% (31/31) |
| 1024-decap | 10.261% (31/31) | 10.437% (31/31) | 8.943% (31/31) | 8.876% (31/31) |

| Control | Range across the 18 medians | Fewest winning blocks |
|---|---:|---:|
| portable-arithmetic | 12.714% to 22.421% | 31/31 |
| wide-forward | 5.231% to 16.795% | 31/31 |
| neon-previous | 8.876% to 11.754% | 31/31 |
| neon-four | 3.652% to 8.536% | 31/31 |
| neon-cache | 8.896% to 11.645% | 31/31 |
| neon-dot | 3.420% to 7.848% | 31/31 |

The neon-four control uses the revised cache and dot with portable normalization. Comparing it with the six-hook target isolates the change to the reduction and conversion hooks as a pair. The controls neon-cache and neon-dot isolate the cache or dot change relative to the original four-hook implementation. All three parameter sets use q = 3329 and n = 256.

For ML-KEM-768, the table below gives the median microseconds per call, including the common Python boundary. Each median uses its own column of measurements. Percentages above use within-block ratios before taking the median.

| Seed | Operation | Forward only | Previous NEON | New NEON |
|---|---|---:|---:|---:|
| 203030 | keyGen | 22.029 | 22.688 | 20.334 |
| 203030 | encap | 25.973 | 25.058 | 22.130 |
| 203030 | decap | 28.164 | 27.018 | 24.345 |
| 203031 | keyGen | 21.981 | 22.813 | 20.409 |
| 203031 | encap | 25.720 | 25.038 | 22.064 |
| 203031 | decap | 28.175 | 26.979 | 24.286 |

## x86-64

The matched-codec profile and the upstream AVX2 control both use the register Keccak schedule from PR 246. The two machines use different compilers and runner environments. The differences below cannot be attributed to the CPU alone. The four local series used byte-identical timed libraries for each corresponding profile. On each Linux runner type, the timed library hashes also match before and after the public-input test correction.

| Host and compiler | Lower median latency | Range of nine medians | Fewest winning blocks |
|---|---:|---:|---:|
| AMD EPYC 9V45, GCC 14.2, local | 9/9 | 1.260% to 3.890% | 17/31 |
| Intel Xeon 6975P-C, GCC 13.3, hosted | 0/9 | -4.449% to -0.353% | 0/31 |

The AVX2 and AVX-512BW arithmetic checks run separately. Their full measurement tables, including comparisons with portable arithmetic and the forward-only profiles, are in [summary.json](summary.json). These results do not change SDK dispatch.

## Scope of the checks

Each final SIMD build checks 324 forward cases, 512 endpoint witnesses, 292 inverse cases, 108 cached products, 36 independent ring compositions and 180 complete KEM vectors. On Arm, 262144 checks cover all low words at four high words. Both normalization routines are checked on all signed 16-bit inputs. UBSan builds count the calls in each operation. The largest absolute forward output over the specified input interval is 16117. That bound applies at the output of the direct forward transform.

The checked builds compare public coordinates against an independent traversal for forward, inverse, cache and each of ranks two through four. The Arm build also checks both normalization traversals. Each of these checks now requires three distinct public inputs. The schedule evidence concerns those coordinates in the instrumented build. It does not establish timing or physical side-channel resistance of the optimized research binaries. The [provider checks](https://github.com/billlza/q-periapt/actions/runs/49457769465) exercise their own build configurations.

## Data and replay

Run the following from this directory using Python 3. The verifier reads the archives in place, validates hashes and revisions, checks build coverage and reconstructs the paired medians and win counts. The replay requires no downloads.

```sh
python3 -ISB review.py | cmp - summary.json
```

[Inventory](inventory.json) records the source revisions, Git trees, run IDs, artifact IDs, input manifests and SHA-256 digests. Hosted ZIPs retain their original bytes, including the extra non-SIMD reports. The revision file inside each ZIP identifies the GitHub test merge and its tree. The tree was compared with the corresponding PR head. The local AMD directories contain the original JSON outputs. The summary covers the SIMD and matched-codec reports named in the inventory.

| Revision | Hosted labels | Local AMD | Interpretation |
|---|---|---|---|
| f9258861 | arm, x86, bw | — | Original baseline |
| 9d13b401 | suffix -initial | amd-initial | [Arm UBSan failed](https://github.com/billlza/q-periapt/actions/runs/49455962526/job/152240913223) on signed low-word multiplication. The empty report is retained and supplies no timings. |
| 72a389c4 | suffix -new | amd | Unsigned modular multiplication and low-word checks |
| 0b76a460 | suffix -current | amd-current | Six hooks. The two new public traversal checks repeated a zero input. Only the arithmetic and performance results are used for these hooks. |
| 194154ca | suffix -final | amd-final | Separate inputs for each in-place conversion and a distinct-input assertion for every traversal |

The tables on this page use the final reports. Earlier runs are preserved separately. No Apple Silicon results were available at the time of capture.
