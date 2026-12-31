# Android SDK output validation — 13 December 2026

Both selected source trees pass the existing adjacent contracts with Python warnings treated as errors. Each lane ran 151 distinct tests: 76 Android SDK/AGP contracts and 75 publication-receipt I/O contracts. Both runs completed with zero failures, errors, skips, expected failures or unexpected successes. The validation used a standalone `.git` checkout without shared object alternates; the commit, tree and clean worktree were checked after each run.

| Lane | Measured commit | Measured tree | Tests | Seconds |
| --- | --- | --- | --- | --- |
| Maintenance | `5e94a6dad1c54a77d5c330cda75e95db3b91d046` | `2e1512150b39c793b2ca7e89836bc0eaa8fa5317` | 151 | 12.204 |
| 0.3.0 | `d9e1e709c0917c88045ceaf4f382d1a0388f3d6e` | `4a6eb283c2fc867dccaf4a45d191861791e2abe8` | 151 | 12.609 |

The JSON records retain every selected test ID, the interpreter and compiler versions, source identities, elapsed time and result. The gzip files preserve the original output bytes; `MANIFEST.json` records their decompressed SHA-256 values. `validation-harness.py.txt` preserves the exact harness as non-executable text under its recorded SHA-256. Python 3.12.16, Cargo 1.98.1 and javac 25.0.5.1 were used for these local contracts. The hosted Android packaging lane still enforces its own JDK 21 selection.

## Output and retry contracts

The original fresh-output admission remains in place. The explicit output-boundary guard accepts the fresh repository `target` directory and descendants with a path separator, and rejects sibling prefixes, escapes, aliases, and existing outputs. Tests verify both allowed boundary cases reach the unchanged pin check without creating an output, and rejected cases stop before package inspection or tool execution. The log writer holds a private directory descriptor and uses exclusive fixed-leaf writes; existing files and links remain intact.

The final AST comparison confirms the Maven retry classifier, command admission, 900-second total deadline, 16 MiB stdout and 8 MiB stderr cumulative limits, three-attempt maximum, 10/20-second backoff, return-code checks, and APK/Maven/bundle verification remain unchanged. The SDK source, tests and shared helpers are byte-identical between the two measured lanes. All 159 recorded operator inputs and the 0.3.0 runtime/dependency files remain unchanged.

## Source restoration and scope

The bundles retain the measured local commits and their trees. `main-source.bundle` requires maintenance base `c3ee37bfed36190e171bcf9d57a420e120d626ce`; `030-source.bundle` requires development base `86b0282f0a6cdd93d2b4f01152d4ba8fe4524a3b`. Bundle verification output is retained. Published commits can have different IDs when authored through the repository API; compare complete tree IDs and the published mapping before attributing these results.

This packet contains local adjacent-contract validation. It does not certify final hosted CodeQL results, the remaining platform jobs, or a release. Static-analysis records are retained under `codeql/`.

## Existing CI observations

`queue-cleanup.json` records cancellation of five superseded runs after their source commits were included in the current maintenance branch, plus the failed-job-only redb retry. Completed artifacts were retained. These actions do not convert cancelled checks into successful checks.

The reference-continuation job exhausted its observed execution window, and its final artifact upload did not complete. The original metadata audit and the upload-scope review are retained. Both Cargo build directories are outside the uploaded path; the selected source copier retains source files and final executables. There is no evidence here that an unnecessary Cargo cache caused the failed upload, and no timeout or workflow change is inferred from that hypothesis.

## Full Python CodeQL analysis

Both final trees completed CodeQL 2.27.6, `codeql/python-queries@1.9.2`, with all 52 queries in `python-security-extended.qls` and the `local` threat model. All 1,045 tracked Python files in maintenance and all 1,007 in 0.3.0 matched the committed source and extracted CodeQL source archive. The 0.3.0 extraction includes both newly retained performance-recomputation scripts. Database creation and analysis returned zero; the scans reported no tool warning/error notifications.

The original two retry-log write findings are absent from both final scans. No primary result location intersects changed Python lines, and no SDK flow remains into the publication-receipt helpers. Four dataflow paths still intersect moved or modified SDK call lines: three pass through the existing `fresh_output_directory(args.output)` admission and one through the existing `capture_output(args)` call. Their helper sinks and original call behavior already exist in the comparison bases. These four intersections are retained explicitly. The separate environment-derived `JAVA_HOME.resolve()` finding is unchanged.

The full maintenance scan retains 1,409 SARIF result records and the full 0.3.0 scan retains 1,408. These totals include existing findings and negative-test fixtures. They have not been recategorized as newly introduced vulnerabilities or silently removed. The complete original SARIF, complete result JSON, original stdout/stderr and source inventories are preserved losslessly with gzip. The raw SHA-256 identities are recorded in `codeql/FINAL-EVIDENCE-MANIFEST.json` and the compressed-to-original mapping in `codeql/RETENTION-MANIFEST.json`. Query inventories, all 52 query-output hashes, extraction coverage, exact commands, configuration and the independent review are retained alongside them. The original scan drivers are preserved as `.py.txt` documents.

This local changed-line and dataflow review does not implement GitHub's diff-informed execution or substitute for its code-scanning verdict. The hosted verdict for the published final sources remains pending. Regenerable database/BQRS/source-archive binaries are omitted from this packet; their hashes, exact source bundles and scan inputs are retained.
