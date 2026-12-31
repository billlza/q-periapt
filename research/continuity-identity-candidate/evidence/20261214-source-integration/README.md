# 0.3 source integration — 2026-12-14

This source combines the reviewed CodeQL security/tooling and executable-binding patch with the independent retained-log-handle repair. All 29 changed source files are bound in `PROVENANCE.json`. The 26 security/tooling files and three log I/O files are disjoint; each integrated file has exactly its reviewed bytes. The original 0.3 dependency manifests, lockfiles and non-evidence operator inputs remain unchanged. The extraction census remains 1,201 current plus 68 archived Rust sources.

The adjacent security packet records 493 CodeQL, six release/workflow and 34 Windows Python contracts, all passing under Python 3.14.7 with warnings treated as errors, plus real official CodeQL 2.27.7 admission. The log packet records the complete source typecheck under the original 0.3 lock, the exact bounded reader's behavior with real private files and child output, the overflow guard and Windows metadata compilation. These source-specific local results do not claim a new full CodeQL or native-platform run.

The six command-argument findings have complete receiver and model evidence supporting false-positive classification. Their GitHub disposition remains pending; no query or alert was disabled, no SARIF was changed for upload, and the other path findings retain their separate review status.

The original successful hosted benchmark ZIPs and independent paired-statistic recomputation are included through parent `e6703982756a0daf65381f0b5a3c7810bcbca3be`. They remain bound to their original 13 December source, host and compiler identities; no new timing experiment is claimed by this integration.

The new GitHub CI will assess the final combined tree. Current branch protection, query inventory, timeout and retry budgets stay in force.
