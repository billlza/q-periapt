# Native peer timeout diagnostics

The installed Windows failures previously returned the parent transport error
while child stdout/stderr remained in temporary fixtures that cleanup removed.
The changed archive-shipped workload now captures the original error, operation
label, elapsed time, child status and at most 65,536 bytes from each selected
peer log before that cleanup. Diagnostic read failures are reported separately;
the original error object and finite retry count are returned unchanged.

The six instrumented calls cover original and successor bootstrap in device
replacement and retirement, together with each successor application exchange.
The peer deadlines, transport retries, process ownership and success assertions
are unchanged. The foreign retirement path retains the actual C child's stdout
and stderr; the native path retains its combined peer log and readiness address.

## Observed Windows failures

The original artifact ZIPs were independently downloaded and verified against
the recorded byte lengths and SHA-256 digests in `SOURCES.json`. Their relevant
command receipts, stdout and stderr are retained verbatim here. Output streams
use gzip storage; decompression preserves every original byte, including final
blank lines.

- PR #220 / Windows 2025 release: Rust `owned_connection` reports two passing
  tests and one failure, ending with `RetryExhausted { attempts: 8, ... }` and
  `TCP connection deadline expired`. No device-replacement completion marker
  appears, so the failure is within the first replacement workload.
- PR #229 / Windows 2025 debug: the installed C owner workload reaches
  `PUBLIC_RETIREMENT_STAGE replacement_active`, then returns
  `Connection(Timeout)`. This is a distinct stage and error from the release
  failure; the existing records do not establish a common root cause.

The patch repairs lost diagnostics. It does not establish that either Windows
transport timeout is fixed. The unchanged Windows qualification must execute
this source and supply its result.

## Local verification

The baseline and modified source both execute the original real-process
`owned_connection` release workload with all three TLS features enabled under
Rust 1.98.1. Each passes all three tests; compilation warnings are errors.
The modified source also passes Clippy for that test with warnings denied.
These Linux executions validate the changed workload and have not reproduced
the recorded Windows failures. Their durations are test receipts, not a
performance comparison.

The exact implementation commit is `17015aa96dda4b633d0485ebff8bc4de111f5a20`;
its complete tree is `164b6cf1264a79f29362f7dcaedbe7bdb7935721`. The command arrays,
return codes and original output are in the retained validation records.
A publishing client can map this local commit to an identical public Git tree
without rewriting these original identities.
