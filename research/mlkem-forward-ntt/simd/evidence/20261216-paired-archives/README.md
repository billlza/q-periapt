# Paired release archives on native x86 workers

[Measurement run](https://github.com/billlza/q-periapt/actions/runs/49719098897) · [Source and driver](https://github.com/billlza/q-periapt/blob/7d16703677b55e973bb2ac728e2b254635abcbf3/research/mlkem-forward-ntt/simd/matched/paired_builds.py) · [Archive input bundle](https://github.com/billlza/q-periapt/blob/7d16703677b55e973bb2ac728e2b254635abcbf3/research/mlkem-forward-ntt/simd/evidence/release-builds.tar.xz) · [Independent replay](https://github.com/billlza/q-periapt/actions/runs/49723701151)

Both locked archives were linked on each worker. The driver randomized the order of the two builds and three tiers within each block. These are C bridge times including Python call overhead. Each range covers two seeds and all nine complete operations. Reductions use the median of 31 paired batch-time ratios. Every batch contains 512 calls.

| Worker | CPU | GCC 13 chained vs AVX2 | GCC 15 chained vs AVX2 | Faster paired blocks |
|---|---|---:|---:|---:|
| ubuntu-22.04 | EPYC 9V45 | 23.97–34.30% | 23.43–34.30% | 1,111/1,116 |
| ubuntu-24.04 | Xeon 6975P-C | 16.76–27.91% | 14.83–27.95% | 1,116/1,116 |
| ubuntu-latest | Xeon 6975P-C | 21.32–34.00% | 20.22–32.16% | 1,116/1,116 |

The chained tier won 108/108 cell medians and 3,343/3,348 paired blocks. Two workers reported the same Xeon model. The lower result previously observed on 9V74 with the GCC 15 build did not recur on either model here. This experiment did not receive a 9V74 allocation and leaves its cause open.

## Where the 9V74 result differs

The improvement shrank with increasing parameter size in all six 9V74 comparisons. Its **ML-KEM-1024 key generation** saved 2.58% and 2.63% relative to AVX2, versus 11.91% and 11.31% for ML-KEM-512. The 1024 result remained faster than AVX2. The same GCC 15 archive showed the opposite direction on four other allocations.

Within each allocation, archive, operation and order seed, subtract the reduction at 512 from the reduction at 1024. These are differences in percentage points (pp). Each input is the median paired improvement for 31 blocks. Individual blocks from different parameter sizes are not paired.

| Build and subset | Allocations | Contrasts | Positive | 1024 minus 512 (pp) | Strictly decreasing across all three sizes |
|---|---:|---:|---:|---:|---:|
| GCC 15 on EPYC 9V74 | 1 | 6 | 0 | −9.33 to −5.63 | 6 |
| GCC 15 on 9V45, 6975P-C and 8573C | 4 | 24 | 24 | +2.07 to +8.91 | 0 |
| GCC 13 | 11 | 66 | 66 | +3.85 to +10.97 | 0 |
| Standalone archive | 6 | 36 | 36 | +1.35 to +11.63 | 0 |

The rows share some of the 12 total allocations. The six 9V74 contrasts share one machine, so a second 9V74 allocation should run both archives on that worker. Retain absolute AVX2 and chained times for each operation. A lower percentage gain could come from either side of the ratio. These observations do not isolate a hardware or compiler cause.

### Replay

Run `python3 -I -S levels.py.txt` after the raw block replay. It checks the SHA-256 of the three inputs, the tier labels, cell uniqueness and coverage, and regenerates [all 132 contrasts](level-contrasts.csv). The two earlier CSV inputs are unchanged copies of [release-builds.csv](https://github.com/billlza/q-periapt/blob/9477ae477a1cbefac2536bcc6d881e33cd746917/research/mlkem-forward-ntt/simd/evidence/20261216-platforms/release-builds.csv) and [x86-operations.csv](https://github.com/billlza/q-periapt/blob/9477ae477a1cbefac2536bcc6d881e33cd746917/research/mlkem-forward-ntt/simd/evidence/20261216-platforms/x86-operations.csv). The [original build identities](https://github.com/billlza/q-periapt/tree/9477ae477a1cbefac2536bcc6d881e33cd746917/research/mlkem-forward-ntt/simd/evidence/20261216-platforms/) identify the two production rows with unprefixed tier names.

## Inputs and replay

The three raw timing files in this directory match all three recorded SHA-256 digests. Run `python3 -I -S analyze.py.txt` here to regenerate `timings.csv` and `summary.csv` without downloading any artifacts.

The original ZIP and blocks.json hashes are recorded in receipts.json. Each GitHub artifact contains the raw arrays, linked images and runner metadata. To replay from the original artifacts, download each archive, check its SHA-256 against the corresponding zip field, and copy blocks.json to the filename below. The script checks both native archive hashes, verifies the raw blocks against the job receipts and writes per-cell timings and summary CSV files. Positive percentages indicate lower latency for the candidate.

- [16964402531.zip](https://github.com/billlza/q-periapt/actions/runs/49719098897/artifacts/16964402531) · [worker log](https://github.com/billlza/q-periapt/actions/runs/49719098897/job/153158016913) · `16964402531-blocks.json`
- [16963989220.zip](https://github.com/billlza/q-periapt/actions/runs/49719098897/artifacts/16963989220) · [worker log](https://github.com/billlza/q-periapt/actions/runs/49719098897/job/153158017191) · `16963989220-blocks.json`
- [16965110773.zip](https://github.com/billlza/q-periapt/actions/runs/49719098897/artifacts/16965110773) · [worker log](https://github.com/billlza/q-periapt/actions/runs/49719098897/job/153158017385) · `16965110773-blocks.json`
