# Release integration qualification — 2026-12-14

The release repair branch integrates the reviewed heads of main and PRs #220, #230, #231, #232 and #235. Each input head is retained as a parent ancestor; #221 has already entered main. The intermediate source tree is `10a9373d4a37788cf3f47438501ade5fc149dde5`. Its remote merge commit is `0c1ea5c1a1726481b9c33744c98315e1a278e1a8`; the local sequential merges in `initial-cohort/` have the same final tree. Their local commit identifiers are review records, not claimed remote branch heads.

The additional source fixes bind the process-wait fixture executable to its compiler-selected output and upgrade current production CodeQL to CLI 2.27.7 / Action v4.39.7. The branch keeps all 40 official queries and the actual complete source census of 1,192 current plus 74 archived Rust files. The 58 paper files and 4,246 existing evidence blobs examined during integration retain their original bytes. The separate 0.3 SystemRoot test-helper repair is not part of this main tree.

## Results

The combined source passed 539 Python contract tests under Python 3.14.7 with warnings treated as errors: 499 CodeQL tests, 34 Windows contracts and six CodeQL release/workflow contracts. All three process-wait tests passed with Rust 1.98.1 and the reviewed dependency lock, including the original 25-second timeout and cleanup contract. Commands, complete raw outputs and source-file SHA-256 bindings are retained in `combined-source/`.

Before these additional fixes, the integrated dependency/source combination compiled and linked the `owned_connection`, `process_wait` and staged C `c_owner` test targets. The initial 146 Python tests yielded 134 passes and 12 fixture-environment errors. The 12 APT signature tests could not initialize signing keys because this execution host rejects AF_UNIX socket creation with EPERM. Independent short-path socket and gpg-agent probes establish this host limitation; no test, package signature rule or host isolation was bypassed. The original APT tests remain enabled for GitHub CI.

The CodeQL archive admission record and separate independently recomputed archive review establish the new fixed tool identity. Actual full query execution and Windows/Android package execution on this combined source still require the new CI run. Earlier green Windows runs and failed Android attempts retain their own source identities in the adjacent qualification packets; they are not relabelled as tests of this new tree.

`SOURCE_BINDING.json` binds all changed tracked files at local verification. `PROVENANCE.json` binds the original PR heads and test scope. Larger retained records use deterministic gzip only; `LOSSLESS_COMPRESSION.json` records both byte identities and sizes. `SHA256SUMS` covers the committed representation, while `initial-cohort/ORIGINAL_SHA256SUMS` preserves the original handoff inventory. No APK, SDK archive, private signing key or build cache is included.

Raw command outputs that end with blank lines are retained as deterministic gzip files. `LOSSLESS_COMPRESSION.json` binds each original byte stream to its retained representation; decompression is byte-exact. The original output has not been trimmed to satisfy source whitespace checks.
