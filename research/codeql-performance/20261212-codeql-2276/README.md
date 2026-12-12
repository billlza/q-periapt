# CodeQL 2.27.6 maintenance qualification

This packet binds the CodeQL maintenance update to the complete official
runtime and query suite. It preserves every previous query path and adds
`rust/unsafe-deserialization`. Production requires all 40 selected queries,
including full `SummaryStats`, before the existing four-target publication
gate can pass.

The implementation starts from `a0f4d3bccd960288c9c43040a3e429fe04bb6415`.
Its local code commit is `cfd8936ae2db0dacb1365b22c56706a5732a462d`; its
implementation tree is `4966e6972bda41110dd41a7fae5fd10e8839baf6`.
`implementation-inputs.json` binds each changed implementation, test and
documentation file by byte count and SHA-256. A publishing client may create
a different commit header for this same tree; the local commit is not a claim
about the remote commit identifier.

## Version and coverage contract

| Component | Selected identity |
| --- | --- |
| CodeQL CLI | 2.27.6 |
| CodeQL Action | v4.39.6, peeled commit `819595899d1cfe1cc8699600736abce75d59edb3` |
| Official Rust query pack | `codeql/rust-queries@0.1.48` |
| Rust analysis library | `codeql/rust-all@0.2.27` |
| Extractor compiler | Rust 1.99.0, `b940084d7` |
| Production security-extended suite | 40 queries: all previous 39 paths and `queries/security/CWE-502/UnsafeDeserialization.ql` |
| Private runtime outside the query pack | 2,298 files, 231,832,538 bytes |
| Complete official query pack | 1,354 files, 14,027,201 bytes |

GitHub's [2.27.6 release notes](https://codeql.github.com/docs/codeql-overview/codeql-changelog/codeql-cli-2.27.6/)
identify a bundled JDK security repair. The release uses Temurin
`jdk-25.0.5.1+2` and disables HotSpot Base64 intrinsics in its bundled-JDK
Java extractor. The authenticated Rust archive reports Java 25.0.5.1.
The [fixed extractor toolchain](https://github.com/github/codeql/blob/codeql-cli/v2.27.6/rust/extractor/src/toolchain.rs)
remains Rust 1.99.0. The compiler and source-coverage contracts therefore remain
unchanged.

This release does not establish Kotlin 2.5 compatibility. Its
[version diagnostic fixture](https://github.com/github/codeql/blob/codeql-cli/v2.27.6/java/ql/integration-tests/kotlin/all-platforms/diagnostics/kotlin-version-too-new/diagnostics.expected)
still rejects versions at or above 2.4.30. This patch keeps the existing Kotlin
selection.

## Archive and source admission

The official Rust archive is `codeql-bundle-rust-linux64.tar.zst`,
98,453,434 bytes, with SHA-256
`f414638c092843f32185745676a9f737aa7bfbb47606f7756668e94cdad30896`.
`sources.json` records the GitHub release metadata, asset identifiers, action
tag object and peeled commit, and the action's linked CLI defaults. The action
tag is unsigned; its GitHub tag-object resolution is recorded without claiming
a verified signature.

`derive.py` verifies the archive's exact bytes and streams every regular tar
member into an inventory of path, mode, byte length and SHA-256. It compares
that inventory with the extracted tree before and after official suite
resolution. It derives every selected source and QLX digest, the full query-pack
inventory and the separate runtime inventory. Both production admission
functions accept the resulting identities.

The Linux and macOS full-bundle checksum text assets also match their release
metadata digests. Their full multi-language payloads were not downloaded for
this local Rust qualification. The hosted jobs retain their explicit 2.27.6
bundle selections and exact CLI-version checks.

To reproduce the identities with the official archive and its extracted
`codeql` directory:

```sh
python3 research/codeql-performance/20261212-codeql-2276/derive.py \
  --archive /absolute/path/codeql-bundle-rust-linux64.tar.zst \
  --runtime /absolute/path/codeql \
  --previous-queries artifact/codeql-fixtures/rust-queries-2.27.4.json \
  --output /absolute/path/new-derivation
```

The output directory must be new. The regenerated query manifest and official
manifest must match their active files in `artifact/`. The derivation receipt
and compiled-query inventory must match this packet. The quality-pack lock
matches the complete 13-pack dependency closure in the authenticated bundle.

## Local validation and hosted dependency

The benign native smoke contains one Rust source with a small arithmetic
function and a `println!` call. It completes 40 query starts, 40 distinct
completions, 40 precompiled QLX loads and zero implicit query compilations.
`validation.json` retains its source bytes, result digests, exact completion
receipt and evaluator observations. The original command stderr remains in
`artifact/codeql-fixtures/rust-analyze-2.27.6-smoke.stderr`.

The smoke uses two threads and 4,000 MB. Its original stderr includes CodeQL's
query-loading cache warning for the resulting 1,800-MB heap; the warning is
retained in the fixture and receipt. This invocation verifies the new CLI,
extractor, query inventory and completion format. It is not a production
profile receipt. Production retains four threads, 14,000 MB, 9,329 MB outside
the Java heap, and its existing diagnostic rejection rule.

All four unchanged custom quality queries compile with warnings treated as
errors and execute against the smoke database. The 27-row Metrics result
reports zero extraction errors, warnings, unextracted elements, unresolved
source macros, and AST, CFG, SSA and dataflow inconsistencies. The raw compile
results, command records and decoded metrics accompany this packet.

The local regression receipt passes 498 controls with zero failures, errors or
skips. It covers all CodeQL test modules and six exact workflow-boundary tests
in a standalone checkout. Python warnings are errors.
The historical 2.27.2 and 2.27.4 stderr fixtures retain their original bytes and
their fixed 39-query contract. Production explicitly selects its pinned
40-query contract; a 39-query subset or historical denominator cannot satisfy
it. No count is inferred from an incomplete stream.

The complete current-project cohort still requires hosted native Linux, WASM,
Windows GNU and macOS-origin analyses, followed by the unchanged paired source,
macro-coverage and publication checks. The local smoke does not replace that
cohort or establish a CI speedup. Historical archives, diagnostic workflows,
memory limits and quality thresholds retain their original contracts.

## Published source

The public source is [19037fdffc9d131a9461141b65e1fd644865b5f0](https://github.com/billlza/q-periapt/commit/19037fdffc9d131a9461141b65e1fd644865b5f0). Its complete Git tree is `4966e6972bda41110dd41a7fae5fd10e8839baf6`, identical to the original local source recorded above. Use this public commit when checking out the source for reproduction. `published-source.json` records the mapping; original measurement and validation records retain their original local source identifiers.
