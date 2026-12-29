# ABI 2 writer timing and reader throughput

Run from a fresh directory on Linux or macOS with CPython 3.10+, a C11 compiler and matching Q-Periapt public headers. On Linux the shared object must use a suitable ABI 2 SONAME, normally `libq_periapt_ffi.so.2`. On macOS use a signed library with install name `@rpath/libq_periapt_ffi.2.dylib`.

```sh
python3 -IB /path/to/run.py --repo /path/to/checkout \
    --lib prior=/path/to/reference/libq_periapt_ffi.so.2 \
    --lib candidate=/path/to/candidate/libq_periapt_ffi.so.2 \
    --blocks 12 --out measurements
python3 -IB measurements/scripts/analyze.py replay
for file in measurements/*.csv; do cmp "$file" "replay/${file##*/}"; done
```

Each block launches four processes in ABBA then BAAB order on alternating blocks. The loader must report the intended dynamic library. Each process runs both 3-reader and 4-reader cases, with complementary case orders per role within each block. Each reader has its own runtime and key. It copies the public key through the public ABI and verifies the returned bytes on every read. A writer repeatedly generates then closes one key under another independent runtime. Warm-up uses 512 reads per reader and 32 writer cycles.

Two synchronized passes each run exactly 2,048 writer cycles. In the throughput pass, the reader count is divided by the time from the first reader start to the last reader finish. Writer throughput and thread CPU percentage use the writer interval. At each phase end the writer sets a stop flag. Readers check it after each 16 reads. The overlap ratio in `overlap.csv` measures the fraction of the writer window for which all readers have begun work. Both phases must overlap. An interval alone cannot establish that all threads were scheduled continuously.

During the latency pass the writer records monotonic elapsed time around two thread CPU reads and the ABI cycle. `timer.csv` reports the mean cost of the nested clock observations without the ABI cycle. Per-observation wall minus thread CPU time includes blocking, scheduling delays, clock granularity and clock-read overhead. It is not a direct measurement of contention or preemption. No per-call overhead is subtracted. Four readers plus one writer oversubscribes a four-CPU runner. Three readers plus one writer uses fewer runnable threads and may change the handle IDs and access pattern as well as scheduling.

`pooled.csv` computes nearest-rank quantiles directly from all 49,152 timed writer samples per role and case at 12 blocks. It also reports the observed peak and the paired CPU measurement at that peak. `summary.csv` uses per-process nearest-rank quantiles, the arithmetic mean of the two role values per block, and the median of 12 block means. Percent gains are medians of within-block gains. The intervals resample paired blocks 5,000 times with replacement. These per-metric intervals have no correction for multiple comparisons. Positive gain means greater throughput or lower time. Blank percentage cells signal an explanatory metric or a zero baseline. Inspect absolute counts for threshold violations. The two aggregation methods answer different questions when outliers cluster in only a few processes.

The offline replay verifies raw sample hashes, block order, per-process library identity, source hash, timings, counts and reader overlap before regenerating the CSVs. It does not run any native code.
