# CodeQL work and provenance memory on 9 December 2026

The 0.3.0 branch now carries the bounded checkout hashing and Rust publication
changes already qualified on the manuscript branch. `codeql.yml` also selects
pull requests into `development/0.3.0`, so the development candidate receives
the same language and target checks as a pull request into `main`.

The Rust publisher constructs one digest inventory for all four targets and
writes the same SARIF bytes it validated. Successful pull requests retain the
profile, query results, evaluator logs and consumer diagnostics. Full database
archives remain available for failures, debug reruns, main-branch pushes,
scheduled scans and manual runs. The macOS extraction transfer is retained on
every run. The official 39-query suite, source inventory, active-macro checks,
target categories and paired publication conditions are unchanged.

## Retained artifact volume

GitHub reports 2,524,870,165 bytes across 22 artifacts for successful CodeQL
[run 47995874775](https://github.com/billlza/q-periapt/actions/runs/47995874775),
before the retention change. Successful
[run 48201285096](https://github.com/billlza/q-periapt/actions/runs/48201285096)
retains 247,726,252 bytes across 21 artifacts, a 90.19% reduction.
[`artifact-retention.json`](artifact-retention.json) retains every artifact ID,
name, reported size and digest from both lists.

Both totals include the required macOS database transfer, which changed from
169,430,977 to 166,848,897 bytes. The four full post-analysis Rust diagnostics
archives accounted for 2,275,476,233 bytes in the earlier run. The source heads
are different revisions, so this comparison describes observed retained
compressed storage across two successful runs. It supplies no measured network
transfer count or elapsed-time speedup.

## Bounded memory when hashing tracked files

The previous checkout verifier first retained every input chunk, joined those
chunks into a second complete byte string, and then calculated the Git blob
identity. The verifier now hashes each chunk as the existing evidence reader
consumes it. It still uses the size of the opened file in the Git header and
checks the file identity and size before and after the read. Its input buffer
is bounded by the reader's 1 MiB chunk size.

The experiment used the same 45,157,454-byte source archive in two fresh Python
processes pinned to CPU 6. The input came from the authenticated native macOS
extraction in [run 48201285096](https://github.com/billlza/q-periapt/actions/runs/48201285096).
The source, archive and module identities are recorded in
[`provenance-memory.json`](provenance-memory.json). The receipt also preserves
the earlier observation and its original measurement-script hash; the table
below uses the final script with explicit comparison failures.

| Measurement | Complete byte string | Chunked hashing |
| --- | ---: | ---: |
| Initial process maximum RSS | 16,512 KiB | 16,512 KiB |
| Process maximum RSS | 104,888 KiB | 18,616 KiB |
| Peak traced Python allocations | 90,321,173 bytes | 2,098,474 bytes |

Peak process RSS fell by 82.25% for this input. Both implementations returned
Git blob `fdb6c1ac22f426f4eabd36cacac207d1fffd955f`; an independent
`git hash-object` invocation returned the same identity. These measurements
cover the provenance subprocess. They do not measure the CodeQL evaluator or
the complete workflow's memory or wall time.

The baseline module comes from development commit
`9708dab50abc86657f44e474d4f2c4e18a4b1101`. The candidate is the exact streaming
implementation introduced by manuscript commit
`71f16c44fdb36a63131b92c93c297a7eb6a37a66`. The 67 provenance and evidence-I/O
tests passed, including content changes that preserve size and modification
time, symlink replacement, descriptor changes, executable-bit changes, and
SHA-1/SHA-256 agreement with Git. The 46 workflow and publication checks also
passed, including changed source or SARIF, missing queries, failed latest
attempts, and mismatched platform identities.

## Reproduction

Download artifact `16238387557` from the cited run and verify its outer
SHA-256 against the receipt. Its `database.zip` can be opened with CodeQL
2.27.4 `database unbundle`; the measured input is `rust/src.zip` in that
database. Verify the input's byte length and SHA-256 before running the
measurement. GitHub's retention period controls the lifetime of that hosted
archive; the measurement accepts any locally retained copy of those exact
bytes.

Export the baseline module with
`git show 9708dab50abc86657f44e474d4f2c4e18a4b1101:artifact/git_provenance.py`
to a separate file. From the repository root, run:

```sh
taskset -c 6 python -B research/codeql-performance/20261209/measure_provenance_memory.py \
  --input /absolute/path/to/rust/src.zip \
  --artifacts artifact \
  --baseline-module /absolute/path/to/git_provenance_before.py \
  --output /absolute/path/to/provenance-memory.json
```

The script starts separate worker processes, records their peak RSS and Python
allocation peaks, compares both blob identities, and independently checks the
result with Git. The receipt retains wall times as observations; this single
pair supplies no workflow-speed claim.

For a separate scaling experiment after the historical artifact expires,
generate a deterministic input of an explicitly chosen length, e.g. 64 MiB
of the byte `0x61`, and supply it through `--input`. Repeat with other lengths
to observe the memory dependence. Such a run tests the same two hashing paths
on a different input; retain its own length, SHA-256, commands and measurements
instead of assigning it the source archive's identity.
