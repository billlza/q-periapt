# Paired release archives on native x86 workers

[Measurement run](https://github.com/billlza/q-periapt/actions/runs/49719098897) · [Source and driver](https://github.com/billlza/q-periapt/blob/7d16703677b55e973bb2ac728e2b254635abcbf3/research/mlkem-forward-ntt/simd/matched/paired_builds.py) · [Archive input bundle](https://github.com/billlza/q-periapt/blob/7d16703677b55e973bb2ac728e2b254635abcbf3/research/mlkem-forward-ntt/simd/evidence/release-builds.tar.xz) · [Independent replay](https://github.com/billlza/q-periapt/actions/runs/49723701151)

Both locked archives were linked on each worker. The driver randomized the order of the two builds and three tiers within each block. These are C bridge times including Python call overhead. Each range covers two seeds and all nine complete operations. Reductions use the median of 31 paired batch-time ratios. Every batch contains 512 calls.

| Worker | CPU | GCC 13 chained vs AVX2 | GCC 15 chained vs AVX2 | Faster paired blocks |
|---|---|---:|---:|---:|
| ubuntu-22.04 | EPYC 9V45 | 23.97–34.30% | 23.43–34.30% | 1,111/1,116 |
| ubuntu-24.04 | Xeon 6975P-C | 16.76–27.91% | 14.83–27.95% | 1,116/1,116 |
| ubuntu-latest | Xeon 6975P-C | 21.32–34.00% | 20.22–32.16% | 1,116/1,116 |

The chained tier won 108/108 cell medians and 3,343/3,348 paired blocks. Two workers reported the same Xeon model. The lower result previously observed on 9V74 with the GCC 15 build did not recur on either model here. This experiment did not receive a 9V74 allocation and leaves its cause open.

## Inputs and replay

The three raw timing files in this directory match all three recorded SHA-256 digests. Run `python3 -I -S analyze.py.txt` here to regenerate `timings.csv` and `summary.csv` without downloading any artifacts.

The original ZIP and blocks.json hashes are recorded in receipts.json. Each GitHub artifact contains the raw arrays, linked images and runner metadata. To replay from the original artifacts, download each archive, check its SHA-256 against the corresponding zip field, and copy blocks.json to the filename below. The script checks both native archive hashes, verifies the raw blocks against the job receipts and writes per-cell timings and summary CSV files. Positive percentages indicate lower latency for the candidate.

- [16964402531.zip](https://github.com/billlza/q-periapt/actions/runs/49719098897/artifacts/16964402531) · [worker log](https://github.com/billlza/q-periapt/actions/runs/49719098897/job/153158016913) · `16964402531-blocks.json`
- [16963989220.zip](https://github.com/billlza/q-periapt/actions/runs/49719098897/artifacts/16963989220) · [worker log](https://github.com/billlza/q-periapt/actions/runs/49719098897/job/153158017191) · `16963989220-blocks.json`
- [16965110773.zip](https://github.com/billlza/q-periapt/actions/runs/49719098897/artifacts/16965110773) · [worker log](https://github.com/billlza/q-periapt/actions/runs/49719098897/job/153158017385) · `16965110773-blocks.json`
