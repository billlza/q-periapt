# Compact X25519 setup, 2026-12-16

Control 47dc63113b5e5a846f072eac0fea76dab309c3c1 and candidate e8cd1aa9130f826fe3525fee7722504d5fbd26cb differ only in the SDK source. The candidate adds a regression test and changes public table construction. The extracted multiplication body must be byte-identical. No scalar data is collected from users. The driver uses deterministic public examples and compares normalised points, including torsion components, with the reference library before timing.

The native macOS 26.7.3 arm64 run uses the exact SDK method bodies with dalek 5.1.0 and the release profile in Cargo.toml.txt. This isolates construction plus 0, 2 or 8 clamped multiplications. It excludes SDK policy, randomness, allocation of the boxed result, peer validation, ML-KEM and the rest of encapsulation. It is neither an end-to-end throughput measurement nor a timing leakage test.

For each of two fixed input sets and three reuse counts there are three discarded warm-up pairs and 32 balanced AB/BA blocks. The final two columns are control and candidate elapsed batch nanoseconds in that order, independent of execution order. Reduction is the median of blockwise 100 × (1 − candidate/control). Separate time medians are reported per table. No filtering. All 192 blocks are in raw.log.

Run `sh artifact/python-run.sh research/mlkem-forward-ntt/peer-sdk/compact-pairs/replay.py research/mlkem-forward-ntt/peer-sdk/compact-pairs/raw.log` from the repository root to reconstruct results.txt. The compact-pairs workflow records how to regenerate the binary from the two parent revisions. Input and binary SHA-256 values describe this local run. Linux results belong to separate artifacts with their own hashes. Compiler and dependency artifacts can differ between targets.
