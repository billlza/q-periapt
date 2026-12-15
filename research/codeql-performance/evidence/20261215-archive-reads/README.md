# Worktree inspection timings and Kotlin configuration replay

[PR #247](https://github.com/billlza/q-periapt/pull/247) uses [candidate e664c620](https://github.com/billlza/q-periapt/commit/e664c6206518ca456ab0fcaf1def0a69a26df491) on [main cbd9a159](https://github.com/billlza/q-periapt/commit/cbd9a1593302378f09815933f763c035d0080ae0). The source tree is `1573220269064fce6af082b3a6dbc36c698e6bff`. All eight changed blobs were read back by SHA. The code-only Git patch SHA-256 is `9140c488294b170d9cd4b3b54562b0093d87c3164ce75abb858f618e637296e1`.

## Timed scope

One complete `inspect_worktree` invocation including Git metadata, inventory and tracked byte checks. Each execution reads a generated clean repository with 1,266 short source files and 24 opaque 16 MiB files ending in .zip. The 384 MiB contents are deterministic test bytes. No decompression is involved. Each process warms both variants, then alternates AB and BA for 12 pairs on the same checkout and asserts the full clean result on every call. A loads the original module from main. B loads the candidate with the archive option enabled. Both import byte-identical evidence I/O code. No snapshot or hash is reused.

| CPU affinity and interpreter | A median | B median | Median of paired reductions | Faster pairs |
|---|---:|---:|---:|---:|
| 0–3, CPython 3.12.16 | 456.17 ms | 162.44 ms | 63.54% | 12/12 |
| 0–1, CPython 3.13.5 | 448.55 ms | 246.64 ms | 44.98% | 12/12 |

The second execution changes both CPU affinity and interpreter. It is a separate replication. This fixture does not measure checkout downloads, extraction, queries, queue delays or end-to-end workflow latency. Cache state, archive size distribution, CPU allocation and filesystem throughput affect the result.

Run from the candidate checkout with a separate main checkout at `$BASE` and the evidence directory at `$PACKET`:

```sh
taskset -c 0-3 python3 -I -B -Werror "$PACKET/measure.py.txt" "$BASE/artifact" artifact
```

## Contract tests

The [main workflow](https://github.com/billlza/q-periapt/actions/runs/49406454450) produced `codeql-rust-origin-macos-1` (artifact 16828621839, SHA-256 `66f08e01cb86f61c6e7a5400c23e6522848e0a62f86b4755fa3426a839d223f6`). Its original digest was verified before projecting the source commit and source SHA-256 map from EXTRACTION_INPUTS.json to inventory.json. The local inventory fixture uses all 1,266 path names, 74 fetched and hash-verified archived paper sources, and 1,192 empty current-source path markers. This exercises path tests. It makes no claim about compiling or extracting the current sources. The three candidate test modules ran 124 tests each time on CPython 3.12.16 and 3.13.5. They include altered bytes with restored timestamps, changed file modes, missing files, symlinks, and propagated worker exceptions.

The fixture driver expects the candidate's artifact and paper directories and ARTIFACT.md, and the recorded inventory at scratch/input.json. On a full checkout use the actual Git inventory directly instead:

```sh
(cd artifact && python3 -B -Werror -m unittest -v test_git_provenance test_evidence_io test_codeql_rust_quality test_gradle_classpath_retry)
```

## Gradle

The normalized [failure excerpt](https://github.com/billlza/q-periapt/actions/runs/49429371766/job/152150185898) removes per-line timestamps. Both recovery and exhaustion were replayed with marker commands through the actual Bash wrapper. Five additional tests check workflow wiring, first-pass success, retry limits, unrecoverable errors, cancellation and task failure. They do not run Gradle or contact Maven. Both YAML definitions matched their parent after stripping the added command prefix. No retries are requested for query failures.
