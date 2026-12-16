# Rust extraction quality on the macOS database

[Source and comparison code](https://github.com/billlza/q-periapt/tree/9fffd9a8cb82dc9f792b484c080b9d91210f4d30/research/codeql-performance/quality-batch) · [Jobs](https://github.com/billlza/q-periapt/actions/runs/49928066159) · [Profile driver](https://github.com/billlza/q-periapt/blob/9fffd9a8cb82dc9f792b484c080b9d91210f4d30/artifact/codeql_rust_profile.py)

The profile driver runs ExtractedPaths, Metrics and MacroCalls separately. The experiment keeps the three result sets in a single module. Both Ubuntu workers used CodeQL 2.27.7 with four threads and 14,000 MB, verified the PR 247 archive and database hashes, and unpacked a fresh database directory for each arm. The clock covers query execution, BQRS decoding and JSON parsing. Each arm excludes database transfer and unpacking.

| First arm | Separate, s | Combined, s | Saved, s | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Separate | 495.509 | 388.579 | 106.930 | 21.5798% |
| Combined | 450.874 | 411.016 | 39.857 | 8.8400% |

The worker compared complete decoded multisets including repeated rows. All 1,266 paths, 27 metrics and 44,911 macro records matched for this database. The two trials report identical row counts and SHA-256 digests. Run `python3 -ISB check.py` for the retained digest and timing checks. These files include the comparisons and digests, not the full database or decoded source rows.

This measures one quality stage. The two paired jobs do not estimate total analysis latency. The normal security queries, publication, quality gates and production workflow are unchanged. Before adoption, check a Linux extraction and verify the three JSON outputs through the existing profile and publication readers.

## Local profile adapter

The optional profile.patch targets 9ad2b931211c167aa267db7cb001106c914bd9a0. It uses the timed module only for the macOS extraction profile, keeps the existing 1,800-second Metrics budget for that query, and routes the three result sets through the existing receivers. The separate-query path for native Linux, Windows and WebAssembly stays unchanged. No security suite is altered.

The local unit run used the profile, quality, transfer, publication and target coverage modules and tests from that revision in a reconstructed checkout with the 1,269 Rust files from the #228 source manifest. The timing database above has 1,266 extracted paths. Its timing and equality claims cover that older database only. The adapter itself was tested locally with controlled inputs. No production rollout is included.

The baseline passed 172 tests. The candidate passed 175. Extra tests check source alignment, the three named results, row shapes and duplicate preservation, and the profile choices and written JSON tables. The original quality and publication readers still run. The simulated query durations in these tests are not measurements. The hosted measurements are in AB.txt and BA.txt.
