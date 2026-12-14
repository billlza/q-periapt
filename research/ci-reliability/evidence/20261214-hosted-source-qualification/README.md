# Hosted qualification evidence — 2026-12-14

This packet preserves eight completed GitHub Actions artifact sets for two fixed PR heads. It is a qualification snapshot, not a claim that either PR's entire CI cohort is green or that either PR has merged.

## Source identities

- **PR #240 release-integration head:** `6aec95da7cd60236b869e738ec2137d0471cbeb5`; tree `f844fad22f7c597701b8fcd7393578d32d074171`. Its GitHub synthetic merge checkout is `698d5e3e8724f0d489ea17042a77296d3c2c01bc`, with the **same tree**. At this observation, main remained `76519b35dcc960c4266d757939a327fed090562f`. PR #240's head was not merged into main.
- **PR #228 development-0.3 candidate:** `95b6b870017c982462bb3e949cae7274c4adf258`; tree `a5b4635fe51f71a9ac5041bfcd5c3f3d2662843f`. Its GitHub synthetic merge checkout is `19fee5a243004055846806bdd08664c0d67df61e`, also with the **same tree**. PR #228 remained Draft.
- Every ZIP stays byte-for-byte identical to its original hosted artifact. The public GitHub metadata records each artifact ID/digest, workflow run, job, execution attempt, head, checkout identity, and creation/completion times. See `HOSTED-EVIDENCE-METADATA.json`; `FILE_ORIGINS.json` maps original inputs to packet files.

## Completed evidence in this packet

All times below are UTC on 2026-12-14. Job completion does not by itself establish workflow-wide success.

| Source / completed job | Execution attempt | Original artifact | Completed UTC | Established result |
|---|---:|---:|---|---|
| [#240 artifact tooling](https://github.com/billlza/q-periapt/actions/runs/49383006591/job/151986452665) | 1 | 16804509987 | 20:43:30 | Unittest reports **Ran 4152 tests in 556.540s; OK (skipped=8)**. All **12 real APT acquisition cases executed and passed**. |
| [#240 CodeQL Rust native](https://github.com/billlza/q-periapt/actions/runs/49383006527/job/151986441675) | 1 | 16807327150 | 20:46:12 | CLI 2.27.7, Rust extractor/compiler 1.99.0, queries 0.1.48; 1,266 successfully extracted sources and all 40 selected official queries completed. |
| [#240 CodeQL Rust wasm](https://github.com/billlza/q-periapt/actions/runs/49383006527/job/151986441742) | 1 | 16807313636 | 20:46:31 | Same fixed source, complete 1,266-source extraction and 40-query inventory. |
| [#240 CodeQL Rust Windows](https://github.com/billlza/q-periapt/actions/runs/49383006527/job/151986442193) | 1 | 16806879556 | 20:44:06 | Same fixed source, complete 1,266-source extraction and 40-query inventory. |
| [#240 CodeQL Java/Kotlin](https://github.com/billlza/q-periapt/actions/runs/49383006527/job/151986441844) | 1 | 16806185334 | 20:21:29 | CLI 2.27.7 successfully analyzed the Kotlin binding whose project plugin is **2.4.21**. Gradle test succeeded; SARIF reports successful execution and zero results for this language job. |
| [#228 NTT comparison](https://github.com/billlza/q-periapt/actions/runs/49387228687/job/152001454394) | 1 | 16805949467 | 20:46:16 | Original paired timings, UBSan record and exact revisions retained for the portable/candidate/AVX2/SSE2 comparison job. This is separate from the native AVX-512 lane. |
| [#228 native AVX-512 admission](https://github.com/billlza/q-periapt/actions/runs/49387228687/job/152001454830) | 1 | 16808665734 | 20:48:13 | **Hardware admission rejected.** Allocated AMD EPYC 7763 lacked AVX512F/VL/DQ; qualification benchmarks did not execute. |
| [#228 native AVX-512 admission](https://github.com/billlza/q-periapt/actions/runs/49387228687/job/152012596119) | 2 | 16808948277 | 21:08:32 | The one requested retry allocated another AMD EPYC 7763 lacking the same required features. **Hardware admission rejected again; no native qualification measurements.** |

The original NTT comparison ran from 20:43:46 to 20:46:16 in attempt 1. GitHub's latest-attempt API also lists carried-forward comparison job `152012601347` in attempt 2 with those same execution times. It is **not a second timing experiment**. Both native admission failures remain archived independently under their original attempt-scoped artifact names; no failed evidence was overwritten.

## What the results support

The APT result closes the earlier local-host limitation for these exact tests and this exact #240 tree: all five mirror cases and all seven primary-only cases actually ran on GitHub and passed. They were not skipped or loosened to obtain the result. The artifact log's eight other skips are preserved explicitly.

For the three Rust profiles, `ANALYSIS.json` records completion and every `PROFILE.json` records active-target quality passing. Extraction errors/warnings and the recorded zero-valued consistency gates remain zero. Per-profile evidence still records `paired_target_quality_passed=false` and does not itself stand for final cross-profile aggregation or SARIF publication. Original raw SARIF results remain in the ZIPs, including existing diagnostics/findings; this is not a zero-findings assertion.

Java/Kotlin compatibility is established for the project's pinned **Kotlin JVM plugin 2.4.21**, as identified by the bound `bindings/kotlin/build.gradle.kts` and the successful Gradle/CodeQL job. The job's `Kotlin: 2.4.10` Gradle banner describes Gradle's embedded Kotlin and is not the project plugin version. This packet provides **no Kotlin 2.5 compatibility result**.

The #228 comparison artifact preserves original timing samples and UBSan evidence for seven backend variants, 324 polynomial cases, 180 ACVP cases per backend, and 8,323,072 exhaustive twiddle products. Its input manifest is the same in the timing and UBSan records. These results must not be substituted for the separately blocked native AVX-512 qualification. Both native attempts stopped before the qualification stage; they are **not KEM execution failures**.

## Operational receipts

`receipts/` preserves the original local operation receipts separately from hosted test artifacts:

- Publication receipts bind the two reviewed heads and exact trees.
- Six superseded CI queues were cancelled on older source heads after consolidation into the current #240 candidate. Their cancellations are **not regressions of either current head**, and no old logs or artifacts were deleted.
- The native rerun receipt records the single requested retry. Both original and retry results are retained; packet assembly requested no rerun.
- Six exact command-argument alerts were dismissed through GitHub UI as false positives, with per-alert reason and confirmation. Their supporting source/receiver-flow evidence is published at the fixed #228 head. The dispositions did not alter queries, SARIF results, policies or source heads; they do not dispose of unrelated alerts.
- The runner-settings receipt records that this repository had **no configured self-hosted runner** when inspected. It makes no claim about the availability or pricing of other GitHub-hosted products. No runner was registered and no permission or setting was changed.

## Verification and retention

`SHA256SUMS` covers every other file in this packet. The eight original ZIP digests are independently recomputed and matched to GitHub artifact metadata; `ARCHIVE_VALIDATION.json` records successful ZIP CRC checks and member byte hashes. `QUALIFICATION_SUMMARY.json` is a derived inspection summary; authoritative artifacts and source/job metadata are retained alongside it.

The complete Java/Kotlin job log is stored as deterministic gzip with mtime 0. `LOSSLESS_COMPRESSION.json` preserves its original path, byte length and SHA-256, plus the gzip path/length/hash; decompression reproduces the exact original bytes. Other raw logs needed here are already inside original ZIPs.

No caches, partial-running-job logs, compiled repository checkout, CodeQL tool binary, credentials or signed download URLs are included. Public stable GitHub artifact API URLs are retained for provenance. Source paths and snapshots inside original archives were not rewritten. There are **no loose .rs files**, so copying this packet into a research evidence directory does not add extracted Rust source files.

At the recorded metadata observation, #240 macOS preparation/Swift analysis and remaining broader cohort gates were not qualified by this packet. Any later completion or merge decision requires its own source-bound result. This packet is independent evidence material and does not require restarting CI for either fixed head.
