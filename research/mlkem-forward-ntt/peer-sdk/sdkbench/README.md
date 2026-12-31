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

## Isolating signed SDK startup and X25519

The experimental Linux GNU build accepts two independent Cargo features on
q-periapt-sdk. `aws-lc-policy` verifies each signed policy with the ML-DSA-65
verifier from aws-lc-rs 1.19.0. The signed message, trusted state comparisons,
revocation checks and signer stay unchanged. No verification result is cached.
`aws-lc-x25519` selects the same library for ordinary X25519 operations and
public-key derivation. Optional Compact and Full tables keep their own shared
point multiplication. The features are off by default. Each provider reports
errors directly. These experiments introduce a native dependency for the
selected Rust SDK builds. Include executable size and packaging checks in any
decision to promote them.

Run on an AVX2-capable Linux x86-64 GNU host. Use clean Git checkouts of this
branch and v0.2.1 at 77b2b6b6. Output directories must be new.

```sh
bench=research/mlkem-forward-ntt/peer-sdk/sdkbench
python3 -ISB "$bench/test_fresh.py"
CC=gcc python3 -ISB "$bench/fresh.py" --baseline ../baseline --out ../fresh-gcc
python3 -ISB "$bench/fresh.py" --replay ../fresh-gcc
```

The six profiles are v0.2.1 default, current default, current split, and
split with either or both features. Every block rotates and mirrors six
processes on a pinned logical CPU. A positive paired median is time saved.
Compare split to both for the incremental effect. The old-release comparison
includes the dispatch and dependency changes. Report the two order medians
and wins separately when the effect is small.

The standalone verifier receives the preframed signed message. Runtime includes
framing, verification, parsing, monotonic checks when supplied, suite resolution,
allocation and drop. The fixture supplies no previous state. The X25519 public
microbenchmark uses a fixed test scalar. SDK key generation and encapsulation
always use platform randomness. Reuse covers encoding, decoding, encapsulation,
decapsulation, export and agreement. Fresh constructs a new verified Runtime
and generates a key before that entire exchange. It measures warmed code in
one process and excludes process startup, signing and storage I/O.

## Package and size checks for the Linux GNU candidate

Run on a native Linux x86-64 GNU host with AVX2, BMI2, GCC, Clang, binutils,
Python 3.10 or later and qemu-user. Use a clean Git checkout.

```sh
bench=research/mlkem-forward-ntt/peer-sdk/sdkbench
cargo fetch --locked
python3 -ISB "$bench/test_footprint.py"
python3 -ISB "$bench/footprint.py" --out ../footprint --clang clang
python3 -ISB "$bench/footprint.py" --replay ../footprint
CC=gcc python3 -ISB "$bench/installed.py" --qemu qemu-x86_64 > ../installed.jsonl
```

The size experiment holds Rust release settings and the three SDK features
constant. It compares AWS_LC_SYS_SMALL=0 and 1 under both C compilers.
Each of 64 blocks runs all four stripped benchmark executables forward and
backward in rotated order, pinned to one logical CPU. A positive percentage
is a reduction in elapsed time. Use both order medians and paired wins to
interpret small changes. Keep results separate by CPU model and compiler.
Two operating system images do not imply two CPU architectures.

The install check builds seven local .crate files and patches crates.io
resolution in an external application with one direct SDK dependency.
The executable only consumes a signed policy. Its size excludes the signing
fixture used by the timing harness. Native and emulated runs cover signed
reopen, a changed signature, exchange, serialization and closure. The reported
build ID identifies the compiled dispatcher. Emulation checks functionality
only. Non-host target checks compare Cargo resolution only.

A temporary application opts into a Linux GNU x86-64 default with an optional
target-specific dependency so that disabling defaults remains testable.
On this candidate, users requesting only AVX2 or one-shot must also disable
the application's default features. Cargo combines additive feature requests.
This exercise leaves the SDK, backend and sys crate defaults untouched.
