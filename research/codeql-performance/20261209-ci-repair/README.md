# Repair of the three Rust extraction failures in PR 228

This receipt records a source-preserving repair of the native, Wasm and macOS
failures in [CodeQL run 48288983395](https://github.com/billlza/q-periapt/actions/runs/48288983395).
The run belongs to PR head `be996e8277f242434438099980c18c01fe12c3f2`;
the four extraction receipts identify the checked-out PR merge commit as
`337ac737f610f501b27af1d38eb9c5ff436a8313`. Its parents are the development
base `9708dab50abc86657f44e474d4f2c4e18a4b1101` and that PR head. The helper
source is byte-identical in the retained hosted profiles and the reproduced
predecessor.

## Failure and repair

`research/continuity-reference-app/src/test_support/library.rs` was already
included by the real `#[cfg(test)]` and `#[path]` module entry in `src/lib.rs`.
It was also present in the native compiler-source inventory. The missing
successfully extracted path was therefore not an omitted Cargo input.

The pinned Rust extractor reported a failure to expand `$crate::format_args`
at the assertion directly carrying `#[cfg(windows)]`. Native, Wasm and macOS
each retained this exact warning. Windows did not encounter it.

| Original hosted profile | Tracked Rust sources | Successfully extracted paths | Extraction warnings |
| --- | ---: | ---: | ---: |
| native | 1,266 | 1,265 | 1 |
| wasm | 1,266 | 1,265 | 1 |
| macos | 1,266 | 1,265 | 1 |
| windows | 1,266 | 1,266 | 0 |

The source repair moves the original Windows assertion into a
`#[cfg(windows)]` block, matching the Unix assertion's existing form. The
condition, assertion, message and module entry remain the same.

The original early diagnostic check also missed the hosted warning because
ANSI SGR bytes occurred before `WARN`. `ProfileRun.command` now strips SGR
sequences from a diagnostic-only view before applying its existing checks.
The child streams written to evidence and the bytes returned to the caller
remain unchanged. The later complete source census had already rejected the
three affected profiles; the earlier behavior did not produce a false green.

## Reproduction and regression results

The minimal Cargo package retains the exact helper bytes and the same
`#[cfg(test)]`/`#[path]` module entry. Both forms pass `cargo +1.99.0 check
--tests --locked --offline` with `RUSTFLAGS=-D warnings`. The official Rust
bundle is CodeQL 2.27.4, 98,269,325 bytes, SHA-256
`1c2f867094b80e43c9a0e511090e57e0ea3bf107600b4b3763c52b9020b4ec4b`.
The compiler is `rustc 1.99.0 (b940084d7 2026-09-28)` with its matching
`rust-src`. Both database creations and census queries ran with affinity
CPUs 0–1, two threads and a 4,096 MB CodeQL budget.

| Minimal source form | Database creation exit | Extraction warnings | Successfully extracted source paths |
| --- | ---: | ---: | --- |
| Original direct macro attribute | 0 | 1 | `src/lib.rs` |
| Conditional block | 0 | 0 | `src/lib.rs`; `src/test_support/library.rs` |

The unchanged `ExtractedPaths.ql` query establishes restoration from one of
two source files to both files. Database creation's zero exit status alone
does not establish extraction quality.

The patched `test_codeql_rust_profile.py` passes all **41 tests**. The two
new test methods exercise six diagnostic cases and a colored information
case through real child processes. They check that evidence remains byte
identical. Against the predecessor `ProfileRun`, five colored severe
diagnostic cases fail because the expected rejection does not occur; the
plain warning rejection and colored information acceptance remain intact.
The raw test output is retained separately for both runs.

This receipt covers the minimal native extraction and targeted diagnostic
regressions. The full artifact suite and the subsequent hosted four-target
run have separate results. No query inventory, source census, active macro
coverage or publication gate is relaxed. The receipt records hashes of
unchanged quality, target-coverage, publication and workflow files.

## Contents and repeatability

`report.json` contains the complete before/after fixture inputs as UTF-8 text
with per-file SHA-256 identities; pinned bundle, compiler and query identities;
actual command arguments and environment; hosted artifact digests; exact
hosted warning excerpts including the ANSI bytes; source hashes; and decoded
census results. Fixture text is encoded in JSON so this evidence does not add
new tracked `.rs` paths to the repository's extraction inventory.

To recreate the fixture roots outside the repository, use a fresh directory
and materialize the `local_reproduction.inputs` entries from `report.json`.
Write each entry's `utf8` value as UTF-8 bytes at its relative path and verify
the recorded SHA-256. Materialize the three `quality_*_utf8` values as
`ExtractedPaths.ql`, `qlpack.yml` and `codeql-pack.lock.yml`. Use the verified
official bundle and Rust 1.99.0 with `rust-src`, replace the absolute scratch
paths in the recorded environment and arguments, and repeat each arm's
Cargo check, database creation, query and BQRS decode commands. The two
fixture roots, databases and Cargo target directories must remain separate.
The shared query cache is acceptable here: this is a correctness check and
contains no timing comparison.

For the Python regressions, use the repository's `artifact/python-run.sh`
entry point with Python 3.14.7 and the `patched_command` recorded in the JSON.
When importing repository modules directly for a predecessor comparison,
use `python -B` or `PYTHONDONTWRITEBYTECODE=1`: the original local comparison
omitted that flag and created bytecode caches, so its generated caches must
be removed before the independent full-suite cache-cleanliness checks.

The small retained files contain no CodeQL databases, compiler distributions
or executables. Raw extraction streams are not filtered or rewritten.
