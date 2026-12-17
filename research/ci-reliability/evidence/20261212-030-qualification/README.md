# 0.3.0 combined source qualification

Qualified source: `6dfaad4cb748cba84347fb21b25f761a15bd3196`.

Qualified tree: `2de31a957e47d0d21a610ad139176ab581257ec7`.

The complete selected suite ran once against this source in the standalone
`q-periapt-codeql-verify` repository, with no shared Git object alternates.
It passed all **589** tests under `warnings=error`: zero failures, errors,
skips, expected failures or unexpected successes. The commit, tree and clean
working-tree status were preserved after execution. Elapsed time was
30.460 seconds; this is a qualification duration, not a
performance comparison.

## Selection and source identity

| Group before deduplication | Tests |
| --- | ---: |
| All `test_codeql*.py` modules and six workflow contracts | 498 |
| Rust retry and existing adjacent contracts | 20 |
| Android SDK and AGP adjacent modules | 72 |
| Instrumentation retention contracts | 5 |

The six repeated workflow contracts were deduplicated, giving 589 unique
test IDs. The source enumeration, complete IDs and changes relative to the
595-test main qualification are retained in `test-selection.json`. The test
runner contains no assertion forcing either 595 or 589. Compared with main,
this source omits eight measurement-archive/recipe-specific tests, adds two
colored-diagnostic preservation tests, and replaces the stale hash dependency
case with the stale migration dependency case. No test was removed by this
validation runner.

The actual source census is **1,267 = 1,199 current + 68 archived Rust files**.
All tracked Rust sources, Cargo manifests/locks, SOURCE_PINS files and the 256
proof-input mappings required by the selected tests were materialized from
the reviewed source. The four QL queries and their pack/lock match the already
compiled main bytes exactly; their individual hashes are in
`source-preflight.json`, so no duplicate QL compilation was performed.

## Retained records

`combined-tests.json` records the source, tree, selected IDs, environment and
result. The deterministic `combined-tests.log.gz` decompresses to the original
merged `combined-tests.log` bytes and its recorded SHA-256. `source.bundle`
contains the final source ref and declares its Git prerequisites.
`validation-summary.json` binds these files and the runner by SHA-256.

The earlier `ba3` source was materialized and enumerated but never ran the
complete suite. Its macOS `llvm-tools` admission mismatch was fixed before
this qualification. Its preflight and selection are retained with an explicit `ba3-` prefix
and are not passing qualification records. The final source bundle already
contains that ancestor, so the duplicate unexecuted-source bundle is omitted.

The validation runner performed no remote writes. Published commit
`bcd20b965525cfe4c2cd7c010b740c7fa290a7b2` has the identical measured tree.
`PUBLIC-SOURCE-MAP.json` preserves that mapping. This packet records local
source and contract qualification; hosted release jobs remain separate.

## Focused integration and hosted operator evidence

The independent backport map and gate review cover all 133 changed paths,
source identities, and the two CodeQL merge resolutions. The existing 0.3.0
runtime, dependency versions, API, default backend, and NTT qualification
conditions are unchanged. All 159 inputs referenced by the previous hosted
operator reports remain byte-for-byte identical; their original and combined
identities are recorded in `030-source-preservation.json`.

The native AVX-512 and portable artifacts from successful run 49012690868
are retained separately in
`research/mlkem-backend-comparison/evidence/20261212-hosted-native/`.
They qualify the original operator source and record a single Intel Xeon
Platinum 8573C / GCC 13.3 observation. The earlier AMD / GCC 14.2 data remains
a separate dataset. Fresh hosted CI must qualify this updated branch.

## Metric-count clarification

The retained maintenance packet's original `smoke-Metrics.json` contains
26 rows. Its older README's statement of 27 rows is a description error.
The complete six-category query introduced by this repair has 27 metrics.
Original measurements and their source identities have not been rewritten.
These CI records remain engineering evidence; the manuscript is unchanged.
