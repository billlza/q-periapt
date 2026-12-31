# 0.3 CodeQL security upgrade qualification

This receipt binds local validation to base commit
`e6703982756a0daf65381f0b5a3c7810bcbca3be` and its tree
`2d0cff4377b8b4ffec55f88ef84278a8eff0b1f0`. The reviewed security upgrade
`110835cd33dbd8b11e82f226188fe406cf982a98` was adapted onto the existing 0.3
branch together with the already reviewed process-wait and Windows system-tool
bindings. No remote write or CI execution is represented by this local receipt.

## Exact source and branch boundary

`SOURCE.patch.gz` losslessly stores the complete 26-file tracked source change
against the base. Its decompressed SHA-256 is
`f8a7fafc4b0fc4b39a19965e57d5a95261457e42c0e2d0ae4017553ce829561c`.
`SOURCE.json` records the base, source patch size and hash, the changed paths,
and the identities of all 42 pre-existing reviewed source and evidence files.
The gzip envelope is deterministic (`mtime=0`); its separate identity appears in
`LOSSLESS_COMPRESSION.json`. This preserves significant unified-diff context
spaces without changing the patch bytes.

The 21 non-document security changes match the reviewed main patch. The sole
branch adaptation is `artifact/CODEQL_RUST_ARCHIVES.md`: the current production
version is documented above the existing historical extractor account. The
0.3 inventory remains **1,201 current + 68 archived = 1,269 Rust sources**.
The branch's operator sources, dependencies, Cargo manifests, and lock files
are unchanged. No main-only archive inventories or recipe changes were imported.

The four previously reviewed command-binding source files retain their exact
pre-port bytes. Their original validation is preserved in the sibling
`20261214-process-wait-command-admission` and `20261214-system-tool-binding`
directories. Eight process-test stdout files are stored with lossless gzip;
their original byte counts and hashes remain available in
`LOSSLESS_COMPRESSION.json`, `ORIGINAL_SHA256SUMS`, and the unchanged original
validation receipt. Empty diagnostic streams remain empty files.

## Security toolchain identities

| Component | Qualified identity |
| --- | --- |
| Production CodeQL CLI | `2.27.7` |
| CodeQL Action | `v4.39.7`, commit `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` |
| Official Rust Linux bundle | 98,470,280 bytes; SHA-256 `dd26c2b3ac35582b6001b67a55165fc335f9678ca01634bf050688d3f4ed5ed9` |
| Rust extractor toolchain | `1.99.0`, unchanged |
| Rust query pack | `0.1.48`, unchanged |
| Query source coverage | All 40 original query paths and source hashes unchanged |
| Runtime inventory | 2,298 files; SHA-256 `ad04ea90708ffb6b884a2940260e2a72bd78fc14e82b591b82522dfa8cf748fa` |
| Query-pack inventory | 1,354 files; SHA-256 `5fcb5f3a61956c62be005bd82e02c7b43fb2ece10c0e4cb43b5ae1a179670e08` |

The source releases are [CodeQL CLI v2.27.7](https://github.com/github/codeql-cli-binaries/releases/tag/v2.27.7)
and [CodeQL Action v4.39.7](https://github.com/github/codeql-action/releases/tag/v4.39.7).
This is a security update. These local results do not claim a query-performance
improvement or Kotlin 2.5 compatibility.

Production versions, bundle provenance, runtime and compiled-pack identities,
transfer identities, and their contract tests are updated together. The original
quality metrics, complete query set, target profiles, and publication gates are
preserved.

The manually invoked memory and summary diagnostic experiments keep their
fixed historical CLI versions, 2.27.1 and 2.27.2 respectively, and their exact
datasets. The memory workflow's Action installer is updated to v4.39.7. Existing
environment allowlists prevent repository credentials from entering those old
CLI children, with new regression coverage for four token variable names. The
log-recovery workflow launches no CLI. No legacy `--*-stdin=token` invocation
was added.

## Local validation

All Python runs used **Python 3.14.7 with warnings treated as errors**. Each
`*.run.json` retains the complete argument vector, time, return code, source
patch hash, and original stdout/stderr hashes.

| Check | Result |
| --- | --- |
| `unittest discover -s artifact -p 'test_codeql*.py' -v` | 493/493 passed |
| Six CodeQL tests selected from `test_proof_to_byte_release` | 6/6 passed |
| `unittest discover -s artifact -p 'test_continuity_windows_*.py' -v` | 34/34 passed |
| Official 2.27.7 archive and runtime admission using this branch's actual modules | Passed |
| Official complete 40-query pack admission using this branch's actual modules | Passed |
| Actual CLI `version --format=terse` in a credential-free controlled environment | `2.27.7` |
| Actual tracked-source census and retained archive inventory admission | 1,201 + 68 = 1,269 |

The 493-test set is this branch's complete CodeQL test discovery. Compared with
the independently qualified main patch's 499 tests, main has eight additional
archive/recipe tests and 0.3 has two existing raw colored-diagnostic tests. This
port deletes no tests.

`real-admission.json` contains the actual admitted identities. GNU tar extraction
preserved the authenticated archive's permission modes. The command checks the
archive hash and then invokes the repository's complete runtime and query-pack
admission functions; it does not create a database or run a security analysis.

`VALIDATION.json` records preservation checks and local results. `SHA256SUMS`
covers all files stored in this evidence directory except itself.

## Remaining qualification

Fresh hosted CodeQL and native Windows CI results must refer to the eventual
combined source commit. This receipt does not certify a new CodeQL scan, native
Windows execution, or removal of the 32 remaining path/command-argument alerts.
No query was disabled or suppressed. The existing process and system-tool
receipts distinguish actual Linux execution from Windows metadata typechecks.
