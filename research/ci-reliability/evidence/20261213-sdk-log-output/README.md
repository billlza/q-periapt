# SDK command-log output qualification — 2026-12-13

The SDK command runner admits a private output directory before launching a command, retains the directory descriptor, and creates fixed log leaves without replacement. Existing leaves, links, noncanonical stems and output paths outside the repository target directory are rejected. The original retry conditions, 900-second total deadline and cumulative output bounds are retained.

## Results

The final maintenance and 0.3.0 candidates each passed all 151 adjacent SDK/AGP and publication-receipt tests with warnings treated as errors. After integrating main at 6451218, the maintenance source passed the same 151 tests again. Only Cargo.lock changed in that integration; all 1,045 Python inputs remain byte-identical to the scanned candidate. The 0.3.0 candidate retains all 159 operator inputs unchanged.

Both complete Python security-extended scans ran all 52 queries with the local threat model. The original two SDK retry-log write findings are absent and there are no primary findings on changed Python lines. The complete SARIF files retain 1,409 and 1,408 all-scope records respectively. Four existing helper flows intersect moved SDK call lines; the independent review identifies them explicitly. The hosted diff-informed verdict remains a separate check.

## Records

`validation/` retains the original final test receipts, lossless raw logs, source bundles, full scan outputs, query inventories and checksums. `main-integration/` binds the later Cargo.lock integration to its exact tree, Python-equivalence inventory and new test receipt. `publication.json` maps measured local commits to published commits with identical trees. The evidence-only child commits contain no additional executable Python source.

The 0.3.0 native benchmark and hosted Windows/Android receipts are retained separately under `research/mlkem-backend-comparison/evidence/20261213-hosted-native/` and `research/ci-reliability/evidence/20261213-hosted-platforms/`. CPU populations and source revisions remain separate.
