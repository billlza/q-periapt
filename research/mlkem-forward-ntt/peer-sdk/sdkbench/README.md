# Paired release SDK comparison

This driver rebuilds the v0.2.1 source tag and a candidate with their original Cargo lockfiles on one native machine. It measures the public Rust ContextBound API, including OS randomness wherever the SDK requests it. It does not install published binaries, open a network connection, or measure persistent storage, TLS, bindings or independent competitor SDKs.

## Running in CI

Use Python 3.10+, Git, tar, the workspace Rust toolchain (1.98.1), a native C toolchain and Cargo registry access or a populated cache. Use clean native build settings without custom target or CPU flags. Check out v0.2.1 and the candidate in separate directories. Each checkout needs the root Cargo files, rust-toolchain.toml, crates, models, services, ctstats and research/continuity-identity-candidate. The script archives these paths at the selected commits into a temporary directory and leaves the source trees untouched. The output path must be new.

```sh
python3 -ISB sdkbench/test_replay.py
python3 -ISB sdkbench/run.py \
  --baseline "$GITHUB_WORKSPACE/base" \
  --control "$GITHUB_WORKSPACE/control" --candidate "$GITHUB_WORKSPACE/candidate" \
  --out "$RUNNER_TEMP/sdk-version-results" --blocks 36
python3 -ISB sdkbench/run.py --replay "$RUNNER_TEMP/sdk-version-results"
```

In one checkout containing both Git objects, point both arguments at it and add `--baseline-ref v0.2.1`. The control checkout must point at the integrated commit 879d66e438aad4b541c0cd8225085a46e54860d1. The default revision on each side is HEAD. The driver verifies the resolved v0.2.1 commit `77b2b6b62b1c6ee9657cc30ad4ab739643b0ea93`. Set `--candidate-ref` to select any available candidate commit with both one-shot and prepared-peer support. Use 12 blocks for a smoke test or 36 for the main comparison. Retain the entire output directory as one artifact per machine.

## Build and workload

The example reuses the signed-policy fixture and public consumer approach of `research/mlkem-forward-ntt/peer-sdk/provider-comparison/release.rs.in`. Only the public test policy is pre-signed. Each binary verifies the policy, validates the two-way agreement of the shared secrets on ordinary and batch calls, checks its active ML-KEM provider and warms every case before measurement. No input key, ciphertext or secret is logged. Cargo builds the example in release mode with the original lockfile and warnings denied.

| Profile | Revision and features | Repeated recipient |
| --- | --- | --- |
| v021 | v0.2.1 default | Direct |
| default | Candidate default | Direct |
| prior_oneshot | Integration parent with portable-one-shot | Direct |
| prior_compact | Integration parent with portable-one-shot and prepared-peer | Compact per batch |
| oneshot | Candidate with portable-one-shot on x86-64 Linux GNU and ARM64 Linux musl, or aarch64-one-shot on ARM64 Linux GNU and Apple Silicon | Direct |
| compact | Same candidate one-shot feature plus prepared-peer | Prepare and install Compact once per batch |

For all profiles, keygen includes key generation and disposal. Encap includes a complete direct SDK encapsulation against an existing public key. Decap cycles through 32 valid ciphertexts generated before timing. Reuse includes public-key and ciphertext encoding, decoding, encapsulation, decapsulation, secret export, equality check and result disposal. Fresh also verifies the signed policy in a new runtime, generates a new recipient key and drops both owners. Signing the fixture stays outside the timer. The process stays running during each timed loop.

Batch cases measure 1, 8, 32 and 128 encapsulations per recipient setup. Only these rows use the Compact table in the compact executable. Setup, provider and table confirmation, calls, result disposal and table destruction are charged to the batch. The candidate selects the incremental digest for both directions on portable x86-64 GNU. The parent selects it only for direct encapsulation with prepared-peer enabled. The compact row includes this feature selection. Changes in other cases for that executable cannot be attributed to the table. The repeated-use workload assumes the application already permits key reuse.

## Interpreting the artifact

Linux workers use one allowed logical CPU for timing. macOS uses native scheduling. Each block rotates and reverses the six executable profiles so every pair follows ABBA or BAAB order. Each pass starts a separate process and samples fresh OS randomness. Each within-block profile time is the mean of two pass averages, in nanoseconds per operation or per encapsulation for batches. `summary.csv` reports marginal medians and the median of paired reductions `100 × (1 − candidate / reference)`, plus split medians by order. Positive values mean lower elapsed time. The two marginal medians do not generally reproduce the paired reduction. Counts refer to timing blocks, not independent hosts. No tail-latency estimate or performance pass threshold is inferred.

`metadata.json` records the commit and tree identities, lock and executable hashes, target and tools. `raw.jsonl` stores execution order, provider and raw elapsed nanoseconds. Replay verifies the checksums, order, case counts, selected provider and recomputed summary. It validates the recorded analysis without repeating the original hardware measurement.
