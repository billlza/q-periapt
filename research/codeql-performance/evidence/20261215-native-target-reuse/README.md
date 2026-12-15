# Rust extractor Cargo reuse

The candidate applies to [PR 242 at 28989a1](https://github.com/billlza/q-periapt/commit/28989a17ea2e5f73c2f5563963696987dc0c9d75). It lets CodeQL reuse compatible Cargo intermediates from the native checks that just completed in the same job. Each job still creates a new database. The candidate leaves the four Rust profiles, complete source inventory, quality checks, 40 security queries and publication logic unchanged.

## Configuration and scope

The release tag [codeql-cli/v2.27.7](https://github.com/github/codeql/tree/codeql-cli/v2.27.7) resolves to commit `ddc0325ff08acb437bfaf503904ab96360fb169a`. The tagged [Rust extractor configuration](https://github.com/github/codeql/blob/ddc0325ff08acb437bfaf503904ab96360fb169a/rust/extractor/src/config.rs#L83-L105) uses the extractor's scratch target by default and merges both environment prefixes. Its [Cargo configuration](https://github.com/github/codeql/blob/ddc0325ff08acb437bfaf503904ab96360fb169a/rust/extractor/src/config.rs#L219-L223) supplies this directory to rust-analyzer. The exact pinned CLI bundle's `rust/codeql-extractor.yml` also documents the option at lines 33–41. The candidate sets `CODEQL_EXTRACTOR_RUST_OPTION_CARGO_TARGET_DIR` only around the fresh database creation.

The existing consumer check requires a new absolute directory outside the checkout. The candidate records its device and inode, then rechecks directory identity, canonical path, Cargo target directory, compiler and native host after collecting the compiler depfiles. Both inherited extractor overrides are cleared. The cross-target Windows and WebAssembly profiles keep their independent host checks and extractor scratch targets. The option is removed even when extraction fails.

## Local experiment

All four Linux x86-64 samples used a new preflight Cargo target, CodeQL database and CLI cache. They used the same vendored dependencies and tools. The order was default, reuse, reuse, default. The six crates contain 236 exact Git blobs from PR 242. Only the fixture workspace membership and corresponding lock were reduced to those crates. All 158 external package identities and checksums occur in the original workspace lock. Each Cargo check used Rust 1.99.0 with warnings denied, four workers, incremental compilation disabled, explicit native target, all workspace targets and locked offline resolution. CodeQL used the pinned 2.27.7 binary with four threads, 4,096 MB and the standard build-mode none.

| Order | Extractor Cargo directory | LoadManifest (s) | Extractor (s) | Database creation (s) |
| --- | --- | ---: | ---: | ---: |
| 1 | Default | 4.172 | 40.285 | 55.351 |
| 2 | Reuse | 1.067 | 36.646 | 51.700 |
| 3 | Reuse | 1.108 | 37.210 | 53.065 |
| 4 | Default | 4.108 | 40.951 | 55.757 |

Mean database creation time fell from 55.554 to 52.383 seconds, a 5.71% decrease in this fixture. That interval starts after the compiler checks and ends before the quality and security queries. Two samples per arm establish a local observation only. Full-project and macOS effects require hosted results.

Every database contained the same 33 exact Rust source files. The compiler depfiles identified the same 31 active files. Both optional SLH sources remained in extraction. All 1,112 preflight file entries, including 158 depfiles, retained their inode, size and modification time. The reuse samples each added 19 files as needed. All 238 fixture input hashes remained unchanged.

The repository's unmodified `ExtractedPaths.ql`, `MacroCalls.ql` and `Metrics.ql` queries were run against the fresh databases. Macro comparison preserves entity multiplicity and compares the repository parser's semantic fields. In each sample the 1,744 source macro entities matched and zero were unresolved. The 27 quality metrics were identical in every sample. Each sample passed the repository’s extraction quality and active macro coverage checks, with 137 format arguments, zero extraction errors, zero extraction warnings and zero unextracted elements. Existing telemetry remained at 42 path-resolution and 473 type-inference inconsistencies. The extractor emitted the same two informational messages about vector files loaded through includes. The low-memory local query evaluator separately reported that stage caching was disabled at a 1,800 MB heap. These messages are included in the records.

## Integration and contract checks

A separate fixture exercised the patched extraction helper and the real bounded process runner with Cargo incremental defaults. Two consecutive checks produced the same compiler inputs. The source archive contained 107 exact files including all 74 pinned archive sources. The helper restored both displaced manifest identities and removed the extractor option. The driver used local test paths and the 4,096 MB budget. It exercised the helper independently of the hosted consumer setup.

The selective local Git index contained all 1,266 Rust sources verified against native [run 49407136478](https://github.com/billlza/q-periapt/actions/runs/49407136478), including 1,192 current files and 74 archives. The source profile belongs to merge `1621df1b61353b2e01256c25023df8d83bc4f12a` with the same tree as PR 242. CPython 3.14.7 passed 286 tests across 11 CodeQL modules through the repository's isolated runner and again with warnings treated as errors. The local experiment ran the three extraction quality queries. The hosted workflow retains the full set of 40 security queries on every profile.

## Retained raw records and offline recomputation

`raw-data.zip` contains the original macro query results, compiler outputs, source maps, preflight metadata, extraction logs and timing records. `raw-data-manifest.json` binds each of its 60 members and the complete archive. It contains no Rust sources or nested archives. Run `python3 -I -B recompute-raw.py.txt` from this directory to recompute the reported comparisons without CodeQL, network access or archive extraction. The root reviewer independently reproduced `raw-recomputed.log` byte for byte before publication.

The two exact reduced-workspace inputs are preserved as `fixture-inputs/Cargo.toml.txt` and `fixture-inputs/Cargo.lock.txt`; remove the final `.txt` when reconstructing the isolated fixture. Their identities match `identities.json` and the original input checks. The remaining fixture blobs are identified by `subset-tree.json` and `fixture-inputs.sha256` at the pinned repository commit. Preflight inode, size and modification-time equality is a metadata observation; no byte-equality claim is made for compiled outputs.
