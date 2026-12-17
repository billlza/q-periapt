# Q-Periapt 0.3.0 • X25519 table setup, 17 December 2026

[SDK change #263](https://github.com/billlza/q-periapt/pull/263) compares 48ff3ae3 with 2b290343 from #262. The Compact constructor reserves storage once and writes the public table one row at a time. The Full constructor has its own frame. Both public table payloads, the scalar routine, the eight-entry scan, and the default feature selection are unchanged. If Compact reservation fails, the caller receives ResourceLimit before replacement of any prior table.

## Observed stack use

The measurement covers one public precomputation call after preparing the peer. Each observation runs on a new guarded pthread stack. Values below include runtime and thread overhead. The two executables were independently linked from release builds. A lower number indicates a smaller touched extent.

| Apple ARM64 operation | Base bytes | Candidate bytes | Reduction |
| --- | ---: | ---: | ---: |
| First Compact setup | 55,488 | 4,624 | 91.67% |
| Repeating Compact on the same peer | 53,168 | 272 | 99.49% |
| Switching from Compact to Full | 87,760 | 65,888 | 24.92% |

Four public recipients and two fill patterns gave identical observations for each build in each of five sequences. The idle worker touched 272 bytes, and the 65,536-byte calibration touched 65,672. Repeating Compact reached the idle measurement floor. This is a high-water observation, not a worst-case bound. Untouched reserved memory and bytes equal to a pattern can be missed. The readings do not include key generation, policy initialization or the rest of the application. The helper logs counts only, unmaps each stack after joining, and is confined to the experiment.

As a separate check, the release library assembly in `darwin/*-frames.txt` shows 96 + 12 × 4096 + 3808 = 53,056 bytes for the original SDK dispatch function. The updated dispatch frame uses 432 bytes. The Compact constructor adds 96 + 3088 = 3,184 bytes. The sum of these two SDK frames is 3,616 bytes, down 93.18%. Full has a separate 30,752-byte frame. The assembly counts exclude functions they call. The linked release executables can be optimized differently.

## Public API elapsed time

The first run is separate. The next four runs alternated which release executable was launched first. Each run tested two operations, each with 64 measured blocks. The same 4,160 public keys were used throughout, of which 64 warm up each executable. Each measured block has 64 recipients and four timed batches ordered ABBA or BAAB, balanced across blocks. Each process also checked 16 round trips in each mode before timing. The setup timer starts with the prepared ML-KEM peer. The eight-use timer includes the same Compact setup followed by eight ordinary SDK encapsulations using platform randomness. Output destruction and peer destruction follow the timer.

| Apple ARM64, four balanced repeats | Median paired reduction | Base outer | Candidate outer | Faster blocks |
| --- | ---: | ---: | ---: | ---: |
| Compact setup only | 0.7754% | 0.8238% | 0.7254% | 196/256 |
| Compact setup plus eight uses | 0.1438% | 0.2659% | −0.1376% | 140/256 |

The setup improvement was small and consistent across orders. The eight-use estimate changed sign with placement. Treat its speed effect as unresolved. A paired reduction is 100 × (1 − candidate batch sum / control batch sum). The median of these percentages can differ from a ratio of separately pooled medians. Blocks reuse the same host and corpus. They are not independent machines.

## Replay and provenance

From the unpacked root run `python3 -ISB verify.py` with Python 3.11 or later. It checks the full inventory and SHA-256 hashes, the calibration interval, round trips as recorded, order, provider labels, and every summary against its raw rows. No network, private keys, compiler or untrusted input execution is required to replay the measurements. This verifies consistency of recorded data. The known calibration and test cases must be executed to observe a new host.

The raw log labels before and after denote process slots. In repeats 1 and 3 the candidate occupied the first slot. The verifier restores the actual revision order when generating `results.csv`. The corpus is referenced by digest. New runs create fresh public keys and will have different timestamps, keys, and elapsed times. `compact-stack.yml` records the [Linux paired workflow](https://github.com/billlza/q-periapt/actions/runs/50017677312) for x86-64 and ARM64. Only results with retained logs and successful replay appear in the CSV. The compiler and executable hashes for Apple are in `darwin/inputs.txt`.

The local SDK dependency graph used a source directory for fips204 0.5.1 in place of the missing registry cache. The hosted comparison uses the committed lockfile. The compared Rust SDK sources were checked against GitHub. Rust 1.98.1 passed 31 unit tests, 8 doctests and Clippy with warnings denied for prepared-peer. Rust 1.90 passed the same 31 + 8 and a further 23 + 4 in the default build. A temporary measurement example requires its C object at link time. The regular SDK tests run with the temporary example removed.

## CI repairs

- [#258](https://github.com/billlza/q-periapt/pull/258) adjusts only the attempt limit of the two roster refresh clients in the functional test. [The pinned Rust 1.90 release test](https://github.com/billlza/q-periapt/actions/runs/50014975344/job/154173710092) passed the original 32-member workload, a three-member control and two independent deadline tests. The four previous Android runtime and replay checks are identified in `ci/verified-android.json`.
- [#228](https://github.com/billlza/q-periapt/pull/228) binds the foreign retirement traffic to the checked working directory. The test programs receive the action, witness address and optional session. The path is absent from the command line. The Rust directory/argument control and 24 adapter cases each for C, Swift and Kotlin passed locally. `probe.py` is a separate local development test requiring the Apple compiler tools and the listed cached JVM dependencies. It compiles the adapters and checks the reconstructed arguments. The full local process test stopped with an OS permission error. The [Linux C run](https://github.com/billlza/q-periapt/actions/runs/50016599135) and [CodeQL run](https://github.com/billlza/q-periapt/actions/runs/50016515323) track independent verification.

The three patches were applied and compared byte-for-byte with their respective target files. See `revisions.json` for their distinct parents. The checks snapshot is time-stamped. Act on live GitHub results when deciding whether to merge.
