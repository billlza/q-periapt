# Apple Silicon, C target selection as a control

Run [the harness](../../cpu-tuning/bench.py) with a checkout and fresh destination. The baseline uses the compiler's default CPU for C. Host adds -mcpu=native for C on Apple Silicon. Both sides use the same RustCrypto configuration with target-cpu=native and Rust release overflow checks off only in this benchmark. CPU-specific objects are for the test machine only. Use `shasum -a 256 -c SHA256SUMS` to verify these files.

For ML-KEM-768, vector pairs and direct packing with default C flags took 0.98–1.44% longer than RustCrypto across the two order seeds. With host flags this gap was 1.08–2.10%. The corresponding control in [the preceding build](../20261216-portable/) was 3.10–4.30%. The sign of the small CPU flag effect is insufficient to recommend enabling host tuning. Do not select only the best run.

The 16 block tables retain 393,216 timed pairs, plus their per-level summaries, binary digests and sanitized build log. Each summary reports RustCrypto time divided by Q-Periapt time within a paired block, as described in the preceding build. One host and two orders do not characterize fleet-wide performance. The separate [Linux x86-64 result](../20261216-linux-packing/) illustrates the dependence on processor and compilation target.
