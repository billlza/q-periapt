# 0.3.0 focused release backport review

Source: `6dfaad4cb748cba84347fb21b25f761a15bd3196`
Tree: `2de31a957e47d0d21a610ad139176ab581257ec7`
Canonical source: `bcd20b965525cfe4c2cd7c010b740c7fa290a7b2` (same tree, mapping supplied by the release coordinator)
Baseline: `c558e7e3466716343b345cf7cbf71b4d0a1caba1`
Selected main qualification: `bfd43d15f2a8b1983661aa3f3616a713ad7166c2`

The uncommitted full-main merge was aborted. This source keeps the 0.3 runtime,
API, dependency manifests and locks, default backend, and NTT adoption conditions.
All 159 compiler and harness inputs in the retained native/portable reports
match the baseline and combined source byte for byte. The tracked Rust census
is 1,267 files: 1,199 current sources and 68 authenticated bootstrap snapshots.

The selected chain brings the exact CodeQL 2.27.6/40-query plan, same-run native
consumer reuse, complete six-category type census, fixed-origin toolchain and
pre-task Maven retry handling, bounded failure diagnostics, and their original
source-bound evidence. The hosted native/portable CI ZIPs are retained unchanged.
The historical main evidence is not qualification of this new 0.3 source.

## Resolved integration issue

The unpublished intermediate source `ba3a2a8564de7407fcae543ab09d7b35cbb097c1` omitted the existing 0.3
macOS request `1.98.1/llvm-tools/` from the main-derived wrapper's allowlist.
The final commit admits only that additional exact request, retains the caller's
original component expression, updates all three pre-invocation byte hashes, and
adds precise positive/negative regressions. Direct execution of the admission
script rejects this request on the intermediate source and accepts it on the
final source. The final wrapper SHA256 is `c036fbd446f19ee83c62489ed704f11d3c4cb57d564caeb8aaf0ff58a255a672`. The remaining wrapper
bytes, retry limit, official origins and blocking terminal gate are unchanged.

## Review records

- `030-backport-map.json`: the complete local/source commit mapping, two cherry-pick conflict resolutions, and all 133 changed paths grouped by purpose.
- `030-source-preservation.json`: both artifact identities, all 159 input paths with baseline/combined Git blobs and SHA256 values, unchanged runtime/manifests, and the source census.
- `030-gate-review.json`: fixed versions/hashes, unchanged validation functions and zero-metric requirements, the recorded admission regression, and the scope of this review.

The independent combined-source validation in `validation-summary.json` reports
589 tests passed with zero failures, errors, or skips, in a separate Git
repository at the final source and tree above. The main qualification
publication is PR #240; its source identity remains separate from this branch.
No new benchmark was run. This review leaves the local source HEAD unchanged.
