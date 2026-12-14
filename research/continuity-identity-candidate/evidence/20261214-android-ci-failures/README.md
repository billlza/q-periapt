# Android first-failure evidence, 2026-12-13 CI

This packet preserves the failures reviewed during the December 14 release continuation. It records no product patch, no relaxed gate, and no successful rerun.

| PR | Original job | Finding | Disposition |
| --- | --- | --- | --- |
| #240 | `151243678831`, minimum API23 | Maven Central HTTP 429 during Gradle classpath configuration, all three attempts | Fresh CI with the separate supported source change; an exact-job retry is also justified when allowed |
| #230 | `151215741394`, API35/16K | Same download-stage classification, all three attempts | One exact-job retry when its workflow completes |
| #220 | `151245370945`, API35/16K | Android `system_server` native crash during APK installation, followed by package-service broken pipe | One isolated cold-emulator retry when its workflow completes; retain the crash evidence |

## Confirmed observations

The two download failures contain only HTTP 429 among the printed download status codes. Each attempt prints 15 affected POM requests and reports 37 additional failures with identical causes. No `> Task` output appears. The original three-attempt policy and 900-second total budget remain unchanged; individual attempt receipts retain 899, 878 and 851 seconds. This is dependency availability failure, not a failed crypto workload.

For #220 the SDK, AAR, AGP full-release APK build, signing, KVM check, runtime identity and framework-readiness checks had passed. The owned guest was API35, x86_64, with 16,384-byte pages. Four consecutive framework-readiness samples kept the same system-server identity. The subsequent install failed with `cmd: Failure calling service package: Broken pipe (32)`, not its 120-second deadline.

The original native trace records `SIGSEGV` at address `0x10` in the `PackageManager` thread of `system_server`. The top ART frame is `art::mirror::Class::FindClassMethod`; the framework stack passes through install-time backup restoration and `TransportManager`. The smoke app and instrumentation had not been launched. Concurrent low-memory-killer messages are retained, but they do not establish the cause of the null dereference. A package observed during cleanup was removed and its absence reconfirmed; it was not treated as a successful install.

The #240 API35/16K comparator, job `151243678828`, passed both full and minimal SDK consumers and completed its staging operation. Its original decoded job log is included. This is evidence that the runtime profile can pass, not evidence that the failed guest image or runtime state was byte-for-byte identical. The exact `android-device-smoke.sh` blob matches between #220 and #240; the scope is that file only.

## Scope and follow-up

At the recorded review, the #220 and #230 workflows still had six unfinished jobs each and no final conclusion. This agent did not request reruns. The prior GitHub rejection of rerunning an unfinished workflow should not be met with repeated requests. A single targeted retry can run after the workflow permits it.

No manifest, GC, memory, timeout, retry-count, install-success or cleanup change is supported by this packet. In particular, AOSP Android 15 still enters install-time backup restoration before the relevant policy checks, so adding `allowBackup=false` cannot be claimed to fix the observed native stack. The framework/ART failure location is established; its underlying trigger remains unresolved.

`PROVENANCE.json` binds the PR heads, tested merge commits, original artifact IDs and ZIP digests, selected member hashes and decoded-job-log hashes. Artifact-member gzip files decompress to exact original member bytes. Job logs retain the exact UTF-8 encoding returned by the connector, without claiming identity to the pre-decoding HTTP transport. `FINDINGS.json` carries the structured observations and review disposition. `SHA256SUMS` covers every retained packet file except itself. ZIP timestamps have two-second precision and no encoded timezone; no timing conclusion is based on them.

The complete original ZIPs remain outside the repository evidence packet. No installation bundle, APK, AAR, private key or database is included here. GitHub's already-masked authorization header remains masked in the public job logs.
