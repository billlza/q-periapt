# Paired x86 SDK comparison

Run from the candidate repository with Rust 1.98.1, Python 3.10+, Git, tar and a native C compiler. Each checkout needs the workspace files, crates, models, services, ctstats and research/continuity-identity-candidate. The driver rebuilds the v0.2.1 source commit `77b2b6b62b1c6ee9657cc30ad4ab739643b0ea93` and candidate HEAD in release mode with their checked-in Cargo locks. Use a fresh output directory.

```sh
bench=research/mlkem-forward-ntt/peer-sdk/sdkbench
python3 -ISB "$bench/test_replay.py"
python3 -ISB "$bench/run.py" --baseline ../baseline --candidate . --out ../sdk --blocks 42
python3 -ISB "$bench/run.py" --replay ../sdk
```

All seven executables run on the same pinned logical CPU under x86-64 GNU/Linux. The driver checks the active provider and records CPU flags, compiler versions, source and executable digests. Report machines with AVX-512VL separately from ordinary AVX2 machines, even for the explicit AVX2 profile.

| Direct | Candidate features or source | With prepared-peer |
| --- | --- | --- |
| v021 | v0.2.1 source, defaults | — |
| avx2 | linux-x86_64-avx2 | avx2_compact |
| oneshot | portable-one-shot | compact |
| split | linux-x86_64-split | split_compact |

The public ContextBound API uses OS randomness. Each process warms the cases and checks agreement before measuring. Keygen includes disposal. Encap calls Direct. Decap cycles through 32 prebuilt ciphertexts. Reuse includes public-key and ciphertext encoding and decoding, encapsulation, decapsulation, secret export and comparison. Fresh also verifies a signed policy and creates and drops a runtime and recipient key. Signing takes place outside the timer.

Only batch cases in the prepared executables use Compact. A batch includes setup, checks, 1–8, 32 or 128 calls for one recipient and disposal. Read `batch_N` for each Direct and matched Compact pair to locate the first measured saving and check whether both orders agree. Each comparison includes the feature choice. Avoid extrapolating across unmeasured reuse counts.

A rotation spans 14 blocks. The default 42 blocks run every pair in ABBA and BAAB order 21 times each. Within a block, average the two per-operation times for each profile. The 225 rows in `summary.csv` give 15 pairs across 15 cases. Positive `median_saved_pct` means less time, calculated as the median of 100 × (1 − candidate/reference) across blocks. The two marginal medians need not give the same ratio. Replay checks the driver and fixture digests, artifact checksums, profile identities, order, case counts and byte-exact summary. Keep the harness from the measured commit with the raw results.
