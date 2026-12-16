# Selecting a prepared recipient and measuring the Compact update

## Choosing a table

Use ordinary encapsulation for ephemeral or single-use public keys. When the protocol permits reusing a recipient, the measurements favor Compact at 8 and 32 calls per key. Full has a higher setup cost and was the fastest of the measured options at 512 calls. Both options fit their intended roles. The observed crossover varies with the host. In particular, on Apple arm64 the two choices were close at 128 calls. Treat these points as workload examples. Automatic switching would need a calibrated threshold.

Each range below spans the two seed-specific medians for elapsed-time reduction against direct SDK encapsulation. Both options include peer preparation, table installation and drop. A negative percentage means a slowdown. The table objects alone occupy 20 KiB for Compact and 30 KiB for Full, in addition to the prepared ML-KEM key. The two-call control constructs no X25519 table, so it is excluded from this comparison.

| Host | Compact ×8 | Full ×8 | Compact ×32 | Full ×32 | Compact ×512 | Full ×512 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Linux x86-64 | 28.45–28.62% | −85.24 to −84.87% | 35.61–36.15% | 15.13–15.89% | 37.89–37.92% | 47.82–47.85% |
| Linux arm64 | 34.11–34.29% | −95.45 to −95.34% | 40.94–40.98% | 16.29–16.33% | 42.91–42.94% | 51.00–51.01% |
| Apple arm64 | 26.46–26.59% | −135.44 to −134.52% | 33.73–33.76% | 1.70–1.92% | 35.99–36.08% | 44.22–44.23% |

This comparison uses the [#256 control](https://github.com/billlza/q-periapt/commit/347702886ffc8633699fdd9defa27b2b63c63ecf) with [x86-64](https://github.com/billlza/q-periapt/actions/runs/49890406851/job/153749566803) and [arm64](https://github.com/billlza/q-periapt/actions/runs/49890406851/job/153749566989) Linux jobs and a separate local Apple build. There are 120,064 paired calls per host across all nine workloads and both tables. The measurements of individual preparation stages are included in the raw files. Compare the two tables against their respective direct calls. The tables ran in separate processes.

## Candidate against its own direct calls

The [x86-64](https://github.com/billlza/q-periapt/actions/runs/49892595625/job/153757270494) and [arm64](https://github.com/billlza/q-periapt/actions/runs/49892595625/job/153757270984) jobs repeated the nine-workload test on [#259](https://github.com/billlza/q-periapt/commit/c73b3808486bb26ad0e3803d75b48661062c092f). The two workers contributed 240,128 paired samples. Each cell gives the paired median reduction for seed 203040 followed by 203041. The control in each job is the direct method on the same worker. Each row uses the same SDK revision on both sides, so these measurements isolate the benefit of reuse. The incremental effect of the new column advance is measured below.

| Linux host | Compact ×8 | Full ×8 | Compact ×512 | Full ×512 |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 29.097%, 30.384% | −83.304%, −85.579% | 39.646%, 39.591% | 48.580%, 48.633% |
| arm64 | 35.135%, 34.864% | −95.229%, −95.390% | 43.655%, 43.668% | 50.974%, 50.959% |

## Incremental change in #259

The [paired test](https://github.com/billlza/q-periapt/tree/2d4063aae575be5ec89e1f67bf4ba23da4e93651/research/mlkem-forward-ntt/peer-sdk/compact-integrated) compares the original and updated Compact column step in a single executable with two placements and two seeds. Each workload has 128 blocks with balanced timing order. Warm uses an existing table over 64 calls. All other columns include preparation and release. After timing each pair, the test compares both ciphertexts and shared secrets with direct encapsulation. Each host contributes 95,232 paired calls.

| Host | Warm | 8 | 32 | 128 | 512 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Apple arm64 | 1.0177% | 0.7954% | 0.9542% | 1.0407% | 1.0354% |
| Linux x86_64 | 1.6102% | -0.8311% | 0.3964% | -0.1835% | 1.7458% |
| Linux arm64 | 1.3213% | 1.0259% | 1.3292% | 1.2045% | 1.2593% |

Both Apple placements and both timing orders favored the updated Compact column step on all five workloads. The [Linux comparison](https://github.com/billlza/q-periapt/actions/runs/49893169658) also favors the change on arm64. The x86-64 worker showed order effects, especially at eight calls (+10.80% old first, −9.37% new first). The 512-call reduction held across both placements and both timing orders. Short-batch gains on that worker remain unresolved.

Elapsed time reductions are paired medians relative to the old Compact implementation. These numbers and the direct-call comparisons use different denominators. Both studies supply deterministic bytes to the real SDK and exclude platform entropy collection. Separate process and host effects remain. The [component experiment](https://github.com/billlza/q-periapt/tree/6f98d47a3df34c4fe17da0945797df81a8d547d7/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-compact-horner) isolates point arithmetic.

## Provenance and replay

Linux uses Rust 1.98.1 and the repository lock. The local Apple tests use the same Rust version and a separate offline workspace. The local registry lacked fips204 0.5.1. Cargo used the upstream [v0.5.1 source](https://github.com/integritychain/fips204/tree/b7d86472455be1cd6209fc4f403f8690e1c38225) via a path override. All ten library source blobs and the manifest matched the upstream tree. Only the fips204 registry source and checksum fields differ in the local lock. No dependency version changed. The uninstrumented candidate also passed all 30 SDK tests and 8 doctests on that host with warnings denied.

Files contain selected lines from the job logs or local test output, including all QP_ROW measurements. The GitHub timestamps and the Linux executable path prefix are stripped. File checksums here refer to these extracts. The separate archive digests in source.json are supplied by GitHub and matched against each upload log. From this directory run

```sh
shasum -a 256 -c SHA256SUMS
python3 -I -S -B replay.py | diff -u summary.txt -
```

The replay checks the exact row count, seed, workload, batch size, block index, timing order, table size, backend and success markers, then recomputes each reported summary. Baseline lines list seed, workload, batch size, reference and prepared microseconds per call, median paired reduction, two order-specific reductions and positive blocks out of 32. Integrated lines list workload, placement, seed, old and new microseconds per call, median paired reduction, old-first and new-first reductions, positive blocks and total blocks.
