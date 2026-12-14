# Retained child-output handles: scoped qualification

Source commit: `b003f4e44bde8ce778b10f6528b36bc579701143`.
Source tree: `b0154ecf899437525b7f9efa97bb346ec4be5085`.
Base: `e6703982756a0daf65381f0b5a3c7810bcbca3be`.
The three pre-patch blobs are also identical at the integrated 0.3 head
`fd9427682b66dc12b92eb5c43592ac0994d23ae6`.

## Change and reason

The replacement and publication fixture subprocesses now write into clones of
private file handles retained by the parent. After the existing `wait` returns
an exit status, the parent reads those same authenticated files with a bound.
It no longer reopens the output names or separates a pathname metadata check
from an unbounded pathname read. These are test-fixture changes; the production
library API and cryptographic protocol are unchanged.

The existing `open_private_file(path, true)` admission creates a fresh private,
read-write file and permits its initial empty state. No new filesystem API is
introduced. The reader checks that `maximum + 1` fits in `u64` before rewinding,
reads at most that many bytes, and rejects an output exceeding `maximum`.
Both affected call sites retain their original 8192-byte limits. Empty stderr
remains valid; publication stdout retains its explicit nonempty requirement.

The shared file cursor is rewound only after the child has exited. This helper
must not be used for a still-running child's readiness or traffic-log polling.
No `NotFound` polling behavior, timeout, retry count, test count, failure-injection
operation, query, source census, or dependency lockfile changes are included.
Three existing Rust files change; no Rust source file is added.

## Validation

| Evidence | Result and scope |
| --- | --- |
| `CARGO_CHECK_FINAL.json` | Final complete 0.3 source passed `cargo check --locked --test owned_connection --features connection-tls` with `RUSTFLAGS=-D warnings`. This is a typecheck, not execution of the network lifecycle. |
| `CAPTURED_LOG_CONTRACT.json` | The exact helper body was compiled against the real host-store library and exercised with a real child process and private file handles. Empty output, 8192 acceptance, 8193 rejection, unchanged original file size, and retained-handle readback after the original pathname changed all passed. On the 64-bit host, `usize::MAX` returns an error before changing the file cursor. |
| `WINDOWS_READER_TYPECHECK.json` | The final helper body passed Windows GNU standard-library metadata compilation. This is not a native Windows run or a full Windows dependency build. |
| `RUSTFMT_CHECK.json`, `DIFF_CHECK.json` | Final source passed Rust formatting and whitespace checks. |
| `SOURCE_BINDING.json` | Git blobs and SHA-256 hashes bind the source; lockfiles are unchanged and the three preimages match the integrated head. |

The behavioral harness uses the existing integration-cache host-store rlib,
whose hash is recorded. The separate complete 0.3 typecheck uses this clone's
actual sources and locked dependency resolution in its own target directory.
The exact harness and Windows probe are archived as `.txt` to preserve them
without adding Rust source files to the repository's extraction census.

The initial offline compile attempt could not fetch the uncached locked
`cc v1.12.0` package. Its original failure streams remain in `cargo-check.*`.
The normal TLS-verified fetch and full source check then passed in 65.55 seconds;
that pre-overflow-guard check is `CARGO_CHECK_ONLINE.json`. The final cached
source check after the guard was added passed in 0.84 seconds. No lockfile was
rewritten and no offline dependency failure is reported as a source failure.

## Limits of the result

This packet establishes the retained-file and bounded-read behavior and final
source compilation. It does not establish that a new CodeQL run has cleared any
particular annotation. No full network lifecycle or native Windows execution
of this final patch was performed locally. Existing green Windows CI belongs
to its own earlier source head and is not reused as proof for this patch.

`REMAINING_ALERTS.md` records the bounded 34-annotation review and identifies
why live polling and intentional missing-file controls need separate treatment.
`SHA256SUMS` covers every other file in this packet.
