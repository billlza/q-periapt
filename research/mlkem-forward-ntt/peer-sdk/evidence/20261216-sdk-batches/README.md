# SDK fixtures on native Linux, 16 December 2026

## PR 255

The [two Linux jobs](https://github.com/billlza/q-periapt/actions/runs/49838342003) tested 47dc63113b5e5a846f072eac0fea76dab309c3c1 on merge cb81e79b80e3bb448c36e5ce27e1cc2668ce8fae. Each runner compared ciphertexts and shared secrets for 120,064 paired operations. Each mode has two seeds and 32 blocks per workload per seed, with 16 blocks in each order. All timing rows come from the jobs' QP_ROW records in emitted order. Each environment.txt contains selected log lines followed by the uploaded artifact digest and URL. Timestamps are omitted.

| Calls per recipient | Compact x86-64 | Compact arm64 | Full x86-64 | Full arm64 |
| --- | ---: | ---: | ---: | ---: |
| 8 | 29.80–31.39% | 31.05–31.11% | −90.78 to −84.98% | −95.62 to −95.57% |
| 32 | 38.19–38.90% | 40.14–40.21% | 16.67–17.07% | 16.08–16.11% |
| 128 | 40.16–40.22% | 42.21–42.23% | 42.36–42.38% | 43.80–43.91% |

Entries are the range of two seed medians for the paired elapsed-time reduction against ordinary SDK calls on that runner. Negative entries mean increased time. The measured blocks include peer preparation, table installation, the SDK calls and dropping the peer. Both sides use deterministic public bytes, excluding operating system entropy acquisition. Full and Compact each have their own direct control. They run sequentially, so these observations do not pin an exact switch point. At eight uses Compact won every block on both hosts, while Full lost every block. Full has the lower observed median time per call in the 128- and 512-call samples.

The warm row excludes preparation. The two-call row measures simple preparation without installing any table. It cannot be used to choose between the tables. The [additional 1–8 batch experiment](https://github.com/billlza/q-periapt/actions/runs/49846047844) measures the #256 code and keeps direct and simple-preparation controls separate. These SDK results compare usage modes. For an isolated before/after measurement of just the inverse change, see the [integrated paired evidence](https://github.com/billlza/q-periapt/tree/e2347596082a16a1ab0b36e6a8301b1311233833/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-inverse-and-public).

## PR 256

[Linux arm64](https://github.com/billlza/q-periapt/actions/runs/49842383692/job/153579214696) tested e8cd1aa9130f826fe3525fee7722504d5fbd26cb against the original #255 measurement revision on merge e5d9167d2abcf878993fe4125b15b077ada4dd7b. The job passed 115 package and profile checks, the Compact row regression, release builds and 120,064 paired encapsulations. At eight uses the two Compact savings were 34.256% and 34.202% with 64/64 block wins. Both seeds measured a 64.351 µs median per call, with direct controls of 97.584 and 97.606 µs. The preceding job's corresponding medians were 67.290 and 67.291 µs. The two jobs used different runner instances, so the cross-job difference is descriptive. Each reported percentage uses the paired direct control within its own job.

The [arm64 Binary CT job](https://github.com/billlza/q-periapt/actions/runs/49842383785/job/153579217255) passed for the composition primitives and the three expanded-key decapsulation wrappers. The corresponding ct directory contains selected public job lines. This is separate from the SDK timing and conformance exercise, and does not include Compact scalar multiplication or prepared encapsulation.

## Replay

Run `sh verify.sh` from here with shasum and Python 3.11 or later. The replay script is identical to the one used by the CI jobs. Each row of the summary gives the seed, workload, batch size, median control and treatment times in microseconds per call, median paired reduction percentage, the two execution-order reductions and the win count out of 32. The last line is the number of matched operations per mode.
