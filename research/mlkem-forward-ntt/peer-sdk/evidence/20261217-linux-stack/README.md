# Compact X25519 precomputation on Linux

[Control 2b290343](https://github.com/billlza/q-periapt/commit/2b2903437ac7fdcafa3ef1ef6bdde864d504c400) and [candidate 48ff3ae3](https://github.com/billlza/q-periapt/commit/48ff3ae3207eb90dfe6f21b04e7da838f7386829) use the public prepared-peer interface. The change constructs one row at a time and moves full-table construction to its own function. The measured stack includes pthread overhead.

| Linux host | First Compact before | After | Setup time saved | Setup and eight encapsulations time saved |
| --- | ---: | ---: | ---: | ---: |
| EPYC 9V45 | 59,984 B | 9,136 B | 1.0108% | −0.0601% |
| EPYC 7763 | 59,984 B | 9,136 B | 1.8895% | −1.0954% |
| Neoverse N2 | 61,440 B | 10,592 B | 0.8132% | 0.7295% |

The first setup used 50,848 fewer observed bytes on all three machines. The on-heap table payload remains 20 KiB. The 7763 was slower for eight calls in both execution orders. The N2 was faster in both. The 9V45 had mixed directions. These are single-run observations with a fresh corpus and operating system randomness. The data do not identify a processor-level cause.

Each binary checked 32 round trips. The timing harness uses 64 blocks per workload, 64 distinct recipients per block, two observations per binary and balanced ABBA/BAAB order. Setup starts after peer preparation. The eight-use workload includes one setup per peer. Reported changes are medians of paired time reductions. Positive means faster. The 95% percentile intervals use 10,000 stratified bootstrap resamples of the timing blocks within each host.

The [first run](https://github.com/billlza/q-periapt/actions/runs/50017677312) contains the 9V45 result and an incomplete ARM calibration. The [repeat](https://github.com/billlza/q-periapt/actions/runs/50032912023) records idle, 64 KiB and 128 KiB controls. The N2 control read 8,048, 71,608 and 137,144 bytes. The first difference is 63,560 bytes, below the original lower bound. The two allocated controls differ by exactly 65,536 bytes. The new test still requires a 64,000 to 68,000 byte increment. Both patterns and four recipients are present on each side. No result was inferred for the interrupted job.

Run `python3 -ISB replay.py` here to validate every successful log and reproduce `paired.json`. Run `sha256sum -c SHA256SUMS` to verify this snapshot. The original artifact IDs, digests and run links are in `sources.json`. The text snapshots of the C and Rust helpers and workflow describe the repeat. The original compiler records, CPU reports, binary digests, source digests and individual elapsed times are retained. The corpus digest identifies one run. Replaying measurements uses the logs, while running the executable again generates new public keys.
