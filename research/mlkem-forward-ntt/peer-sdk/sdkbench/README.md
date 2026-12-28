# Paired x86 SDK comparison

Run from the candidate repository with Rust 1.98.1, Python 3.10+, Git, tar and a native C compiler. Each checkout needs the workspace files, crates, models, services, ctstats and research/continuity-identity-candidate. The driver rebuilds the v0.2.1 source commit `77b2b6b62b1c6ee9657cc30ad4ab739643b0ea93` and candidate HEAD in release mode with their checked-in Cargo locks. Use a fresh output directory.

```sh
bench=research/mlkem-forward-ntt/peer-sdk/sdkbench
python3 -ISB "$bench/test_replay.py"
python3 -ISB "$bench/run.py" --baseline ../baseline --candidate . --out ../sdk --blocks 40
python3 -ISB "$bench/run.py" --replay ../sdk
```

Ten profiles from seven executables run on the same pinned logical CPU under x86-64 GNU/Linux. The driver checks the active provider and records CPU flags, compiler versions, source and executable digests. Report machines with AVX-512VL separately from ordinary AVX2 machines, even for the explicit AVX2 profile.

| Direct | Candidate features or source | With prepared-peer |
| --- | --- | --- |
| v021 | v0.2.1 source, defaults | — |
| avx2 | linux-x86_64-avx2 | avx2_compact |
| oneshot | portable-one-shot | compact |
| split | linux-x86_64-split | split_compact |

The public ContextBound API uses OS randomness. Each process warms the cases and checks agreement before measuring. Keygen includes disposal. Encap calls Direct. Decap cycles through 32 prebuilt ciphertexts. Reuse includes public-key and ciphertext encoding and decoding, encapsulation, decapsulation, secret export and comparison. Fresh also verifies a signed policy and creates and drops a runtime and recipient key. Signing takes place outside the timer.

Only `batch_N` and `cycle_N` use the selected sender. In the other five cases all four routes from the shared binary run identical code, providing an estimate of noise. The split + prepared-peer executable accepts four routes. Their SHA-256 values must match and the route is recorded for every invocation.

| Route | Setup per batch |
| --- | --- |
| split_direct | Direct with prepared-peer compiled in |
| split_prepared | Prepare ML-KEM only |
| split_compact | Prepare ML-KEM and install Compact |
| split_batch | Use the SDK batch plan, Direct for 1, ML-KEM preparation for 2, Compact from 3 |

Each sender batch includes setup, 1–8, 32 or 128 encapsulations for one recipient and disposal. Each cycle batch decodes a serialized public key once and includes setup, 1, 2, 3, 4, 8 or 32 sends plus ciphertext serialization, decoding, decapsulation, secret export and comparison for **every** message. Both report per-message time. Route diagnostics run in untimed probes, and failure to install the requested table stops the benchmark. Do not compare these cases to warm calls or extend the measured key lifetime.

A rotation spans 20 blocks. The default 40 blocks run every pair in ABBA and BAAB order 20 times each. Within a block, average the two per-operation times for each profile. The 462 rows in `summary.csv` give 22 pairs across 21 cases. Positive `median_saved_pct` means less time, calculated as the median of 100 × (1 − candidate/reference) across blocks. The two marginal medians need not give the same ratio. Replay checks the driver and fixture digests, artifact checksums, profile identities, order, case counts and byte-exact summary. Keep the harness from the measured commit with the raw results.

The split workflow builds a second set in a fresh temporary directory on the
same worker under the other C compiler. Compare the within-block ratios in
`sdk` and `sdk-other` separately. Compiler runs are sequential, so their
absolute times do not form interleaved pairs. The provider benchmark uses
only the primary compiler. Check the CPU flags on every worker.
