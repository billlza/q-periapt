# Reviewed PR cohort: local integration handoff

## Immutable source

- Checkout: `/workspace/scratch/b667f0d3d636/q-periapt-integration`
- Branch: `work/pr240-reviewed-cohort`
- Commit: `4ae999b19674415ac5dd92eaf686bcc55803b1b4`
- Tree: `10a9373d4a37788cf3f47438501ade5fc149dde5`
- All seven input heads in `INPUTS.json` are ancestors. Six local two-parent merges preserve original PR ancestry. No remote mutation was performed. PRs 236, 224 and 228 were not merged.
- No pending merge or uncommitted tracked changes at handoff. Parent may apply subsequent Windows and CodeQL upstream patches after this snapshot.

| Merge | Local commit |
|---|---|
| 01-main | `85f6be8f71f5907e30ba9de57155814cc5f21e1a` |
| 02-pr220 | `0633f95a53d45bcf12c23d759236ab50a2d27e56` |
| 03-pr230 | `19ab74e7bd0adb5e6f4f9c34b23e4dd65af36239` |
| 04-pr231 | `16673f00d042fa2b17e101c14ee9b9e0f4a3f4b5` |
| 05-pr232 | `f75a0aef048efff00c5ff8ae4463365d49aecd3f` |
| 06-pr235 | `4ae999b19674415ac5dd92eaf686bcc55803b1b4` |

## Resolution decisions

1. Main merged without conflicts and added exactly the reviewed 15 forward-NTT research files.
2. PR220 had no textual conflict, but automatic merge duplicated an identical 53-line `peer_result`. Both copies were proved byte-identical; one copy was retained, leaving that source identical to pre-merge PR240. All SBOM changes were retained.
3. PR230 added exactly 58 manuscript files, all matching original PR230 Git blobs. Seven Android/Swift files were already present in PR240.
4. PR231 and PR232 merged without text conflicts. Reviewed cc 1.13.0/find-msvc-tools 0.1.17 and redb 5.0.1 changes were preserved. Legacy redb 2.6.4 remains. Workflow apt acquisition changes retain PR240 toolchain retry behavior. Historical C bootstrap diagnostics keep original errors and deadlines.
5. PR235 had four text conflicts: `artifact/CODEQL_RUST_ARCHIVES.md`, `artifact/test_codeql_rust_quality.py`, C `tests/c_owner.rs`, and Continuity `tests/owned_connection.rs`. The C fixture retains PR240's unified helper and PR232 diagnostics rather than a second local copy. Existing replacement/retirement call labels and process wait budgets remain byte-identical to PR240. Tests retain the union of current CodeQL checks and PR235's ring provider omission test.
6. Combined census is exactly 1,266 Rust files = 1,192 current + 74 archived. PR240 has `process_observation.rs` absent in PR235, and PR235 adds `ring_base.rs` absent in PR240. Gate, tests and current documentation now reflect their union. Full path-set extraction and frozen archive identities are unchanged.

## Tree evidence

`FINAL-TREE-AUDIT.json` checks all ancestry, file modes and Git blob identities. There are 170 expected changed paths relative to PR240, no removed or unexpected paths, 4,246 unchanged existing evidence blobs, 58 unchanged PR230 manuscript blobs, and an exact PR235 ring provider blob. All 74 baseline non-research CodeQL paths were examined; the executable quality gate differs only in its current-source count, with test and inventory documentation updates. Main CodeQL workflow and other implementation/query files are unchanged from PR240. Registry lock version changes are limited to the already reviewed cc, find-msvc-tools, redb and rustls updates.

Complete paths and object identities are in `changed-paths-from-pr240.json`; main-relative paths are in `changed-paths-from-main.txt`.

## Validation

- `git diff --check` passed after every merge and all conflicts were cleared.
- Focused Python suite with warnings as errors: 146 tests attempted, 134 passed, 12 APT signature-fixture setup errors. All 12 failed before the acquisition/signature assertions because this executor could not start `/usr/bin/gpg-agent`; isolated fixture creation reproduced `No agent running`. No tests were skipped or weakened. Raw output and exact cases are retained under `validation/python-focused*` and `validation/gpg-environment.json`. Independent follow-up isolated the host EPERM rejection of AF_UNIX socket creation; short 0700 paths and working binaries/libraries do not resolve it. The twelve tests remain unverified and will run unchanged in GitHub CI. See `gpg-environment-repair/ROOT-CAUSE.md`; no repeat or bypass was attempted.
- Rust 1.98.1: standalone Continuity `owned_connection` and `process_wait` test targets built and linked with `--locked --all-features --no-run`, exit 0, 101.97 seconds. The initial offline failure due to empty registry cache is retained separately; online retrieval used the existing lock unchanged.
- C `c_owner` test target built and linked with `--locked --offline --no-run`, exit 0, 38.75 seconds. External staging contains 321 byte-identical tracked files in the existing package layout, with the standard ten source patches. Its seeded lock adds/upgrades no registry packages; only unneeded socket2 is removed. This is local-source compilation, not installed-archive runtime qualification. Staging source map and lock comparison are retained.
- No runtime or performance result is claimed by these no-run builds. Current-source CI remains the next qualification step after parent patches.

## Excluded pending work

Parent applies Windows process-wait remediation/evidence and the CodeQL 2.27.7/action 4.39.7 coherent update after this handoff. Their patches are not part of the commit identified above. CodeQL runtime SystemRoot changes discussed for PR228 are also not imported by this cohort.
