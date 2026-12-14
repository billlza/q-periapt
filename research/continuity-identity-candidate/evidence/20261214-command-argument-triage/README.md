# Six command-argument alert dispositions

**Status: classified false positives pending GitHub alert disposition.**

This package reviews six specific `rust/command-line-injection` findings from
PR #228. It records the evidence supporting that classification. No source
change, query suppression, GitHub dismissal, fresh CodeQL scan, or CI success is
represented here. Other path findings remain outside this classification.

## Findings and their identities

The original retained native and Windows profiles were produced by run
[49129469534](https://github.com/billlza/q-periapt/actions/runs/49129469534),
attempt 1, on commit `562b5de6a113d5482180f58c71a139cb8ff76b1e`, with CodeQL
2.27.6 and Rust query pack 0.1.48. The annotations point at commit
`5fbc4fccdb3b0b10c23b5e117338a10c3d13d02f`. The five relevant source/flow files
are byte-identical between those two commits and reviewed commit
`fd9427682b66dc12b92eb5c43592ac0994d23ae6`; their SHA-256 values also match both
original profiles' compiled-source inventories.

The line numbers below are **original scan locations**, not line numbers
invented for a later patch. Function and argument roles remain the stable
identities if surrounding I/O code moves.

| ID | Original location under `tests/owned_connection/` | Stable call | Path role | Native / Windows flows |
| --- | --- | --- | --- | --- |
| 01 | `publication.rs:108` | `publication::invoke` | Value consumed by `--enrollment-parent` | 3 / 4 |
| 02 | `publication.rs:111` | `publication::invoke` | Publication command directory operand | 3 / 4 |
| 03 | `replacement.rs:26` | `replacement::foreign_enrollment` | Enrollment command directory operand | 4 / 4 |
| 04 | `retirement.rs:49` | `retirement::traffic` | Value consumed by `--enrollment-parent` | 2 / 4 |
| 05 | `retirement.rs:57` | `retirement::traffic` | `serve` directory operand | 2 / 4 |
| 06 | `retirement.rs:360` | `retirement::stage` | `retired` directory operand | 4 / 4 |

`TRIAGE.json` maps each original annotation array index to the full retained
native and Windows SARIF result, every source/sink flow, stable call identity,
and the C, Kotlin, and Swift receiver function with its precise source URL.
The native flow source is `QPERIAPT_PUBLIC_SERVICE_EVIDENCE`. Windows also
includes `QPERIAPT_PRIVATE_FIXTURE_ROOT`.

## Why these six are false positives

Each reported expression is `.arg(path)`: a single fixture-directory argument.
None is the executable selection, an interpolated shell command, or a string
subsequently split into more arguments. The receiver implementations consume
these slots as data:

- C consumes `argv[2]` as the directory, including the fixed value following
  `--enrollment-parent`; it advances past that complete option/value/role group.
  Publication additionally requires the operand to equal the selected parent.
- Kotlin's `run` consumes the parent path and role before dropping that three
  argument group. `enrollment`, `publicationCommand`, `ordinary`, and
  `retirementCommand` access the directory at fixed list indices.
- Swift's `Client.run` consumes the parent option's fixed three arguments.
  Its enrollment, publication, serve, and retirement paths are separate operands
  consumed by their respective APIs.

Operation names and retirement/traffic modes come from the fixture's closed
call sites. They are separate from the directory value. Adding a generic `--`
token is not an applicable fix: these clients implement their own fixed
argument grammar, and their directory operands are already unambiguous.

The reviewed C and Swift clients are native executables. Windows' collector
builds `owner-client.exe`; `consumer_entry.h` receives the CRT `wmain` argument
array and converts each individual argument to UTF-8 without reparsing it.
The Kotlin launcher uses a fixed `shlex.join`-encoded Java invocation followed
by quoted `"$@"`; it does not use `eval` or interpolate a directory into shell
source. Its JVM options precede the fixed main class, so the fixture directory
is an application argument. These conclusions concern the reviewed clients,
not arbitrary executables selected outside this qualification contract.

Rust documents that `Command::arg` passes arguments literally without shell
interpretation, subject to the different Windows parsing rules of the invoked
program. Its separate warning about `cmd.exe` and batch files is relevant to
the boundary: the reviewed Windows client is a CRT executable, not a batch
wrapper. See the official [Command documentation](https://doc.rust-lang.org/std/process/struct.Command.html#method.arg)
and [Windows argument-splitting documentation](https://doc.rust-lang.org/std/process/#windows-argument-splitting).

## What the directory admission establishes

The evidence override must be absolute. Its parent is admitted by
`OwnedPrivateDirectory::open`, a new private fixture directory is created, and
the resulting path is canonicalized. Child names such as `responder` and
`replacement` are fixed by the harness. The Windows temporary-root branch
also admits its parent before creating a private randomly named child.

Unix admission walks absolute components with descriptor-relative
`O_NOFOLLOW` and validates ownership, exact 0700 mode, and the supported ACL
conditions. Windows admission requires drive-rooted local NTFS traversal,
rejects reparse traversal, and validates the private owner/DACL. These checks
establish the fixture directory's required storage boundary at admission.
They do not make arbitrary text safe for an arbitrary shell, nor do they
classify every later filesystem reopening as safe. The argument finding is
resolved by the additional actual receiver semantics described above.

This distinction preserves the remaining path-admission review. In particular,
the independent original-log-handle repair is a real storage-I/O improvement
and is not a mechanism for hiding these argument flows.

## Exact official model behind the findings

The [official process model](https://github.com/github/codeql/blob/ddc0325ff08acb437bfaf503904ab96360fb169a/rust/ql/lib/codeql/rust/frameworks/stdlib/process.model.json)
unconditionally treats every `Command::arg` and `Command::args` argument as a
`command-injection` sink. It does not distinguish the fixed positional path
grammar of these clients from a shell command or an option-parsing sink.

The [official command-injection guards](https://github.com/github/codeql/blob/ddc0325ff08acb437bfaf503904ab96360fb169a/rust/ql/lib/codeql/rust/security/CommandInjectionExtensions.qll)
include generic numeric, boolean, fieldless-enum, and allowlist checks. They do
not model absolute-path checks, this repository's private-directory capability,
or the cross-language receiver parsers. The [query](https://github.com/github/codeql/blob/ddc0325ff08acb437bfaf503904ab96360fb169a/rust/ql/src/queries/security/CWE-078/CommandInjection.ql)
assigns security severity 9.8 to this rule; that fixed metadata is not an
independent confirmation of execution control at each reported call site.

The two retained 2.27.6 `ANALYSIS_RUNTIME.json` inventories contain exactly the
same process-model and guard SHA-256 values as the immutable official source
and the authenticated 2.27.7 runtime. `OFFICIAL_IDENTITIES.json` and `INPUTS.json`
record that comparison, the original launcher/runtime/bundle identities, and
the original workflow's pinned Action. The security toolchain upgrade did not
change this model or the six underlying argument paths.

No artificial equality, self-prefix, single-value allowlist, environment
transport, or typed-wrapper conversion was inserted to make a taint trace
disappear. A type wrapper alone would not change the existing safe receiver
semantics or address the unconditional sink model.

## Follow-up I/O patch and current status

The independently reviewed three-file patch
`b003f4e44bde8ce778b10f6528b36bc579701143` changes original log-handle retention
and bounded reads in the surrounding functions. Its preimages match the
reviewed `fd942768...` source. No `Command::new`, `.arg`, or `.args` line is added
or removed. `FOLLOWUP_BOUNDARY.json` records the exact pre/post source hashes.
Some physical lines move; the original SARIF line identities above remain
unchanged. No new scan of that follow-up patch is claimed here.

The six classifications are ready for precise GitHub alert review/disposition.
They have not been remotely dismissed. CI and the complete query gate retain
their existing behavior. This package does not mark CI green or resolve the
other path findings.

## Package contents and verification

- `ORIGINAL_ANNOTATIONS.json` retains the original annotation input byte-for-byte.
- `SELECTED_RESULTS_*.sarif.gz` retain all six original results and every related
  flow. Original rules and artifact indices remain intact. Other results and
  invocation notifications are omitted only from these local review projections;
  no scan artifact was modified or uploaded.
- `PROFILE_*.json.gz` and `ANALYSIS_PLAN_*.json` retain original source/tool
  receipts. `INPUTS.json` pins the source ZIPs and each original member hash.
- `SOURCE_IDENTITIES.json` and `SOURCE_SNAPSHOTS.json.gz` retain 25 reviewed source
  files with exact hashes and immutable links; differing original-scan versions
  are retained separately where relevant.
- `OFFICIAL_*` retain the three exact official model/query sources, identities,
  and immutable upstream links.
- `LOSSLESS_COMPRESSION.json` records uncompressed/compressed sizes and SHA-256
  values. All gzip streams use `mtime=0`. `VALIDATION.json` states the completed
  checks and the unperformed scan/disposition actions.
- `SHA256SUMS` covers all stored files except itself.

## Upstream copyright and license

The retained official `OFFICIAL_process.model.json`,
`OFFICIAL_CommandInjectionExtensions.qll`, and `OFFICIAL_CommandInjection.ql`
are from `github/codeql` commit
`ddc0325ff08acb437bfaf503904ab96360fb169a`. Copyright (c) 2006-2025 GitHub, Inc.
They are distributed under the MIT License, preserved verbatim in
`OFFICIAL_CODEQL_LICENSE.txt` from the
[immutable upstream LICENSE](https://github.com/github/codeql/blob/ddc0325ff08acb437bfaf503904ab96360fb169a/LICENSE).
No CodeQL CLI binaries are included. Repository-owned source snapshots retain
their original copyright/license headers. This package is classification
evidence and introduces no analysis gate.
