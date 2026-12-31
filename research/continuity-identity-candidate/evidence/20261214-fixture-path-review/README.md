# Review of the 21 fixture path annotations on PR 228

[GitHub check 152017166826](https://github.com/billlza/q-periapt/pull/228/checks?check_run_id=152017166826) reported 21 high-severity path alerts on head `95b6b870017c982462bb3e949cae7274c4adf258`. [Run 49387228715](https://github.com/billlza/q-periapt/actions/runs/49387228715) analyzed merge `19fee5a243004055846806bdd08664c0d67df61e` with tree `a5b4635fe51f71a9ac5041bfcd5c3f3d2662843f`.

The original annotations, check links and Rust profile records identify 21 distinct locations. Nineteen occur on native Linux, macOS and Windows. Two occur on Linux and macOS. These 61 matching results refer to the same 21 original annotations. The GitHub check links are correlated in display order with the annotation records. Pairs of operands on a shared source line share the same review. The API omits numeric alert IDs and the rendered link text omits column numbers.

## Changes at 13 reported locations

| Original alert IDs | Behavior under test | Change |
| --- | --- | --- |
| 3553, 988, 989 | Stored observations and committed markers | Open fixed leaves through the authenticated private directory. Bound the original observation to eight bytes and a marker to one byte. |
| 894, 893 | Peer readiness and failure diagnostics | Verify committed readiness records at up to 128 bytes. Inspect a separate authenticated log reader matching the live writer, bounded at 65,536 bytes. |
| 895, 896 | Temporary role reversal and restoration | Open an existing private file and verify its original value and one-byte length before each write. Refuse missing or unexpected state. |
| 2216, 2217 | Foreign successor signer and journal comparisons | Retain each bounded output from the original completed child handle by operation label and compare those exact bytes after the identity becomes available. |
| 2225 | Live foreign traffic output | Retain the writer handles. Poll with a separate authenticated reader whose device and inode on Unix or volume and file index on Windows agree with the original writer. After wait, read the original handles. Preserve the 8,192-byte bound and empty stderr. |
| 2085, 2086 | Retired signer readback and public terminal record | Require the exact eight-byte terminal marker through a private reader. Re-read and verify it again before export. |
| 3515 | Reference test files | Reserve new files through the existing private-file API on both Unix and Windows. The operator harness creates each parent with mode 0700 in `tests/witness_root_operator.py`. The root registry fixture creates each private subdirectory before saving its fixed leaf names. |

## Eight retained test operations

- **986, 987** observe the actual publication boundary before and after writing an unpublished marker. The original direct reads of the fixed marker name must return the operating system's `NotFound`. Treating a generic admission error as absence would weaken this test.
- **1102, 1111, 1094, 1103, 1112** refer to two operands of each of two renames and a metadata query. The test moves only `enrollment.redb` to `enrollment-retained.redb` within one fresh fixture, checks that opening a missing enrollment does not recreate it, then restores the original file. Both these and the marker controls use the newly created initiator in `setup_devices_for`. An explicit evidence destination requires an absolute path, a private parent and successful creation of a new directory. Windows temporary fixtures require a private parent and a fresh randomized subdirectory.
- **3516** creates a fresh directory with a single nonrecursive mode-0700 operation. The registry producer in `.github/workflows/reference-account.yml` uses explicit workspace outputs `root-registry-inputs` and `root-client-inputs`. The directory CLI producer in `.github/workflows/independent-continuity.yml` selects `directory-cli-public`. Those are operator-selected test exports with fixed names in the CI jobs. The helper rejects existing destinations. The surrounding workspace output parents are not required to be private.

The retained operations depend on the test harness controlling the environment and workspace. These facts support review in that context only. No alert state, query, source census or uploaded SARIF was changed in this evidence packet.

## Verification

The candidate used Linux x86-64 Rust 1.98.1 with `RUSTFLAGS=-D warnings`. Selected source bytes were checked against the Git tree. Rust source identities in the mapping were additionally checked against all four original profile inventories. The two original Cargo lockfiles and checksums were retained. The accompanying logs cover the following checks.

- The engine's `cargo check --locked --offline --test owned_connection --all-features` and corresponding `cargo test` passed in an isolated Cargo target. All three original tests passed, including real native TLS, replacement, retirement and restart. The owned-services test now calls both live-log and role-transition controls unconditionally before replacement. This preserves the exact name and count contracts in the package, Windows and Android consumers. The foreign client path was type-checked. Execution with foreign clients and native Windows and macOS validation require their own runs.
- A separate local debug build of the same patch passed the unmodified `artifact/continuity_package.py` execution verifier with `QPERIAPT_PUBLIC_SERVICE_EVIDENCE` set and all five expected evidence directories. The binary and patch digests appear in `owned-execution-verify.log`. This checks a debug executable built from the source fixture. The installed distribution has a separate job.
- Three focused reference library tests passed. Both export producers ran with their output environment variables set. The generated records comprised 27 nonempty parseable JSON files with mode 0600. The root registry directory had mode 0700. The existing missing/corrupt-state regression passed.
- Forward and reverse patch checks and Rust formatting passed. The mapping records candidate Git blob identities for the four changed files. The test logs identify local temporary build directories.

The original hosted check predates the changes. Only a fresh hosted run can establish their effect on GitHub's reported alerts.
