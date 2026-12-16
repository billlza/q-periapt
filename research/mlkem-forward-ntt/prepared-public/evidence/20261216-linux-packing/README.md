# Linux direct packing measurements

## x86-64

[Job](https://github.com/billlza/q-periapt/actions/runs/49744626318/job/153241165548) · [Source](https://github.com/billlza/q-periapt/commit/3b2b068abbc7dc9315c0d480e43d721ff8458bb2) · [Raw blocks and build evidence](https://github.com/billlza/q-periapt/actions/runs/49744626318/artifacts/16975795257) · [42 x86-64 cells](x86_64.csv) · [Rounding argument](../20261216-packing-bound/)

The Intel Xeon 6975P-C runner passed exhaustive reduction and packing, UBSan and reference-vector comparisons. With 25 expanded ML-KEM-768 keys, the original portable control measured 11.47–11.48 microseconds per call. Direct packing alone measured 10.20–10.22, direct packing with serial SHAKE 9.96–9.97 and direct packing with compiler vectors 9.69–9.71. These are medians from separately compiled executables. In the last pair of comparisons the C side took 2.65–2.81 times RustCrypto's time and won zero of 64 blocks.

The portable C objects use the target baseline. RustCrypto uses target-cpu=native and the release overflow checks are off for timing. [A follow-up](../../cpu-tuning/bench.py) repeats the control and enables host tuning on both sides. Its tuned executables are machine-specific. The SDK keeps its deployment flags.

The 42 summaries are copied from the job log. The original GitHub ZIP has SHA-256 `50c5aeebe2c88161bfe5c18017a46113336fd5131817821d4abb03e5459aa872`.

## ARM64

[Job](https://github.com/billlza/q-periapt/actions/runs/49744626318/job/153241165904) · [Raw blocks and build evidence](https://github.com/billlza/q-periapt/actions/runs/49744626318/artifacts/16974828062) · [42 ARM64 cells](arm64.csv)

On the Neoverse V3 host the two ML-KEM-768 portable control medians were 8.47 and 8.57 microseconds. Direct packing took 7.54 microseconds. Direct packing with serial SHAKE took 7.38–7.39 microseconds, 5.24–5.39% longer than CPU-tuned RustCrypto. Pairing Keccak using compiler vectors regressed to 9.20 microseconds (about 31% longer than RustCrypto). This is evidence against using one unconditional vector schedule across architectures. Both Linux hosts passed the seven builds and the full signed packing checks. The separately timed native ARM profile is independent of this experiment.

The original ARM64 ZIP has SHA-256 `9d75e4cc03a5d1c79efc5f3990bcbc1a96674ebc7127e3a67289e4497d6a73fa`. Both CSVs use RustCrypto time divided by Q-Periapt time in each paired block. See the [Apple study](../20261216-portable/) for the calculation and timing boundaries.
