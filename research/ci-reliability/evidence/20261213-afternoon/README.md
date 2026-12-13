# Release qualification — 13 December 2026, afternoon

This packet preserves the completed hosted CodeQL profiles, Windows and Android receipts, two targeted CI recoveries, seven superseded PR closures, and the source-bound fixes qualified during the afternoon release work. It also records the independent recomputation of the new native operator measurements. The packet is based on evidence commit `9a6043704ef07d5bbbf3d824c18813b62578ce38`; it changes no runtime, workflow, release condition or manuscript.

## Completed scope

| Item | Established result | Source and retained record |
| --- | --- | --- |
| SDK retry-log CodeQL findings | Both new log-output findings are absent from both hosted Python analyses | #240 / #228; `codeql-hosted.tar.zst` |
| Rust CodeQL census | Native, wasm and Windows profiles pass on both heads, with the complete 27-metric census and unchanged quality gates | Six profiles; original SARIF remains in eight unmodified ZIPs |
| Windows lifecycle | Four native Debug/Release profiles on Windows 2022/2025 and both independent public readbacks pass | #240 run [49054359955](https://github.com/billlza/q-periapt/actions/runs/49054359955) |
| Android installed SDK runtime | API 23 / 4 KiB and API 35 / 16 KiB receipts pass for both qualified heads, retaining full and minimal release consumers | Runs [49054359973](https://github.com/billlza/q-periapt/actions/runs/49054359973) and [49054362382](https://github.com/billlza/q-periapt/actions/runs/49054362382) |
| Native AVX-512 qualification | Targeted retry passes CPU admission, arithmetic checks, complete-KEM comparison and UBSan | #228 run [49054362368](https://github.com/billlza/q-periapt/actions/runs/49054362368), attempt 2, job [151101984239](https://github.com/billlza/q-periapt/actions/runs/49054362368/job/151101984239) |
| Root continuation | Targeted Ubuntu job passes; all ten reference-account/root cohort jobs are successful | #221 run [49026197162](https://github.com/billlza/q-periapt/actions/runs/49026197162), attempt 2 |
| Offline SDK admission | Identical fix passes all 154 adjacent tests on each of the two isolated source candidates | `sdk-offline.tar.zst`; exact commits and trees below |
| Superseded PRs | #206, #207, #208, #229, #237, #238 and #239 are closed with complete source coverage in #240 | `CLOSED-SUPERSEDED-PRS.json` and `supersession-source-proof.json` |

These completed results retain their exact source identities. Later integrated heads require their own existing CI gates. The published refs, their full-tree correspondence and the first new-head CI snapshot are retained below.

## Hosted source identities

| PR | Head | Actual hosted checkout | Identical full Git tree |
| --- | --- | --- | --- |
| #240 | `a0a5c2edd2880be4b41ba4457cda24ebe02a0f16` | `7c8a89d6db62dcd60f3cf4412e2f2e9cc5a78d6f` | `38943f003353ca81138bf90464b23bee01089824` |
| #228 | `a6f03e8ca10eb19a0abb9d99905366c4e117872c` | `9cc92e3ef2917a4658260654da91a08bc0dc5cb3` | `085c262c3bbb96341f5fe50db28b0025b2e2b8e9` |
| #221 reference retry | `846f915399df78ad7a2772a8542a70ae064911fa` | `846f915399df78ad7a2772a8542a70ae064911fa` | `9161e32fd4ee2624146f69a84bf39fb57928b01b` |

The two head/merge-tree equalities were checked directly against Git objects. `SOURCE-STATUS.json` binds these identities to the runs and the local SDK candidates. Platform ZIP metadata, receipt bytes and source fields remain unchanged.

## CodeQL

The Python analysis on #240 is diff-informed and retains 53 SARIF results, with no primary SDK finding. The #228 analysis covers the full source and retains 1,408 results, including the pre-existing `JAVA_HOME.resolve()` path-expression result. The two new retry-log sinks are absent from both analyses. The independent Advanced Security check on #228 is successful. These observations do not relabel the full-source results as zero alerts.

All six available Rust profiles pass their existing target-quality gates under CodeQL 2.27.6. Extraction errors/warnings, SSA, unextracted elements, AST/CFG/dataflow inconsistencies and the two format-argument coverage failures are zero. The six admitted type-consistency categories and their nonzero totals are retained in `codeql/STATUS.json` and `codeql/HOSTED-CLOSURE-SUMMARY.json` inside the archive.

At the retained 14:22 UTC snapshot, macOS preparation, Swift and paired Rust publication remain pending. Successful completed profiles and pending publication are separate states. The old native AVX-512 admission failure was outside CodeQL and is superseded by the successful targeted retry recorded here.

The upstream version/support check at 14:35 UTC identifies CLI and bundle **2.27.6** as the current release. The [official support table](https://codeql.github.com/docs/codeql-overview/supported-languages-and-frameworks/) covers Kotlin **1.8.0 through 2.4.2x**. Kotlin **2.5** support is therefore not closed by this packet. The release identifiers, dates and official URLs are retained in `upstream-codeql-support.json` inside `integration-publication.tar.zst`.

## Independent native observation

Artifact [16679226540](https://github.com/billlza/q-periapt/actions/runs/49054362368/artifacts/16679226540) is a new observation on **AMD EPYC 9V45 / GCC 13.3.0**, with CPU affinity `[0]`. All seven native profiles complete 180 pinned ACVP cases and 154 SHAKE boundary cases; the retained four-state comparisons complete 1,634 reference cases. UBSan completes with recovery disabled. Complete-KEM measurements use 31 paired blocks of 512 calls; the four-state permutation uses 31 blocks of 4,096 calls.

The candidate is `research-transpose-inplace`. Each ratio is the reference time divided by the candidate time in the same paired block. The original paired-percentile method is unchanged: 20,000 resamples, seed 20261212. The new observation is kept separate from the earlier AMD and Intel observations, including the earlier run on the same 9V45 model.

### ML-KEM-768 paired medians

| Reference | Key generation | Encapsulation | Decapsulation |
| --- | ---: | ---: | ---: |
| Existing AVX2 | 1.136042 | 1.122129 | 1.101360 |
| Research transpose schedule | 1.008696 | 1.003798 | 1.005279 |
| Upstream x4 | 1.013543 | 1.008931 | 1.008918 |
| Upstream x1+x4 | 1.019297 | 1.019756 | 1.017885 |

Against upstream x1+x4:

| Operation | Paired median 95% interval | Candidate wins / 31 |
| --- | --- | ---: |
| Key generation | [1.016151, 1.020750] | 31 |
| Encapsulation | [1.016747, 1.022772] | 29 |
| Decapsulation | [1.015539, 1.019139] | 30 |

All three within-run intervals are above one. For the four-state permutation, the median ratio against upstream x4 is **1.119457**, interval **[1.116142, 1.120923]**, with **31/31** candidate wins. The complete nine KEM operation groups and permutation comparisons remain in `native-retry/native-independent-recomputation.json`.

Independent recomputation matches all **60** original paired medians and win counts. All **159** unique source-input hashes match the actual checkout. The archive's SHA-256 is `8dc9dc7a3d67efbf9fe74d961db7f144746311d635785d168f40fbb111d41405`; every ZIP member passes CRC. The original admission failure on the AMD EPYC 7763 runner remains in `platform-hosted.tar.zst`: that CPU lacked the required AVX-512 features, so no native arithmetic or UBSan claim was made for that attempt. The portable qualification remains a separate successful job.

To recompute this cohort, use a repository containing the recorded Git objects:

```sh
python3 -B -W error /absolute/path/to/20261213-afternoon/native-retry/analyze-hosted.py /absolute/path/to/q-periapt
```

This is offline reanalysis of the original hosted samples; no new benchmark execution is implied.

## Root continuation recovery

The retried Ubuntu job [151100924684](https://github.com/billlza/q-periapt/actions/runs/49026197162/job/151100924684) succeeds at the original #221 head. The latest attempt retains success for all ten Linux/macOS reference-account and root cohorts. The original decoded job log and API run/job/artifact metadata are retained in `root-continuation-retry.tar.zst`.

The upload reports **176,668 files** and **697,373,631 bytes**. Its published artifact digest is `da2564ad5f07a6d3595c52869ae0470b6302afb32ffd35025ae3e856fa0ce524`. The 697 MB artifact itself was not downloaded, so this packet makes no archive-member census or independently verified ZIP-integrity claim for it. The previous timeout is closed for the tested original head. The protected merge requires renewed required checks on the subsequent current-main integration; no protection bypass is part of this result.

Main `64512185129f566ad81101b4a3ece18686e76fec` is subsequently integrated as public commit `027bed5f29bcd8eb74a9f54d67a33b45d34eac84`, tree `4bd2e0e97487a17ebe31f4e5d4a38512b555e140`. Only `Cargo.lock` changes relative to the original #221 head; the forward-NTT research tree remains `225eb934445e620d655e1d8be67189d2d58e4c3b`. The integrated source passes **8,323,072 exhaustive twiddle products**, **324 polynomial cases** and **180 ACVP cases per backend** across portable/candidate/upstream-AVX2 with UBSan recovery disabled. The original output and clean before/after identity receipt are in `integration-publication.tar.zst`. This local arithmetic check contributes no timing samples to the separate 9V45 cohort.

## Offline SDK admission

The production fix selects `retry_classpath_download=not args.offline`. Offline commands retain Gradle's `--offline` option and a single attempt. Online commands retain the existing bounded classpath HTTP-429 retry. The admission guard, timeout, output limits and log containment remain unchanged.

| Candidate | Qualified local commit | Tree | Tests |
| --- | --- | --- | ---: |
| #240 | `60a3072b97d6dd1bc34a772db379940a9a661bc5` | `2ab785ed846f1dc43436cbe89fe6165c72d56683` | 154 / 154 |
| #228 | `fc266a5d64a86b6b5e1f24a94eb7b81b1d987573` | `0577de773e489ec33c9c96edd78d4385416a6c84` | 154 / 154 |

Both selections comprise the original 151 adjacent tests plus three command regressions, with warnings treated as errors and zero failures, errors or skipped tests. These regressions use the actual command-construction and runner-admission code with fixture package/command output. Device runtime observations remain the separate hosted receipts above. Exact source bundles, identical diffs, original regression outputs and official toolchain checksum records are preserved in `sdk-offline.tar.zst`.

The final combined SDK/Windows sources pass **73/73** selected tests each: 70 Windows/package tests plus the three SDK command regressions. #240 is qualified at local commit `bcca128d88983c9ff2863fa696bb2c380bdfa5ae`, tree `82a3c764db9c51c3b3fa98a5ffd2704f1ad31755`; #228 at `7a3ba80f4fbe374ef1ba4b4143fb47c097136a67`, tree `70dcf7249a42eb61f6b783ea4656a7184f98a439`. Both sources remain unchanged through their runs. Each of the two SDK files and seven Windows files matches its earlier qualified implementation/test bytes. The raw outputs, full test selection and per-file proof are retained under `integration-validation/` in `integration-publication.tar.zst`; the earlier 154-test receipts retain their original identities.

## Windows timeout diagnosis

The original #235 Windows2025 Debug artifact is preserved unchanged in `windows-failure.tar.zst`. Nine of ten owner tests pass; `c_account_owner_requires_all_devices_and_reconciles_original_members` reports the original 25-second child-wait error. The failed independent readback is a consequence of the missing successful Debug receipt.

The inspected C and Rust peer outputs are regular files, excluding an output-pipe-fill mechanism on this path. The account test and both relevant implementation trees are identical between #235 and the qualified #240 sources. The static review records two concrete harness-budget candidates: two independently bounded 20-second establishes inside one 25-second process wait, and the first peer's 20-second accept budget running while the second peer is still starting. The original artifact does not identify the timed-out command, so neither candidate is asserted as the observed root cause. No CPU-load attribution or timeout increase is inferred.

The bounded diagnostic correction and its independent validation are retained in the final Windows qualification archive. Its exact final source and test receipts identify the implementation that reports the command, PID, elapsed time and original bounded child output while retaining the original failure. The original 25-second wait, ownership cleanup and qualification conditions remain in force.

The three isolated Windows/package sources pass **70/70** adjacent tests each. The actual shared Rust timeout contract runs **3/3** tests on Linux, including a real **25.01-second** wait, with no skipped test. Independent Clippy compilation passes the existing deny/forbid lints with zero output, and the review verifies that the original wait and cleanup bodies are byte-identical. The same contract module/test source hashes occur on all three candidates. Windows execution of the new guard and the original lifecycle outcome still await the renewed native hosted jobs.

| Candidate | Final diagnostic local commit | Tree |
| --- | --- | --- |
| #240 | `27fb9687cd15e78139ddb11e1bfb09c8c8530a97` | `8273af628d15607af662269588ce4201704aaf35` |
| #235 | `b3cc04b74f92abaa203c2cce84be0fb65b831516` | `15e621278f36de0b3a15996aecb06609273d74b8` |
| #228 | `9b7122e0a0d6af711cafc8d4ecb1201e49ae91cf` | `adeb8e5919005f21bc2e8e12aaeef694b23889d4` |

## Superseded PR closure and queue state

The seven closed PRs are superseded by #240, with their branches and existing evidence retained. This is a review-entry closure, not a merge record. The exact heads of #229/#237/#238/#239 are ancestors of #240 with zero uncovered commits. The complete original patches for #206/#207/#208 reverse-check successfully against the exact #240 files, covering all 1/8/36 action-pin substitutions respectively. The review snapshot contains no uncarried change request; historical CodeQL threads are resolved/outdated.

At 14:31 UTC, all **40** runs across those exact seven heads are already completed. There are no active or queued runs in that closed-head scope and no further cancellation candidate. Current #240/#228 runs were not cancelled by this audit.

## Published source and new CI

All four updated source refs were read back and verified at **14:42:06 UTC**. Public #240 and #228 exactly match the full trees qualified by their 73-test combined suites; public #235 exactly matches its 70-test Windows/package candidate. The SDK offline P2 review thread is resolved after this source verification. The complete remote responses are retained in `SOURCE-REF-READBACK.json`.

| PR | Published head | Verified full tree | Main CI run |
| --- | --- | --- | --- |
| #240 | `cd4539128174ea9bd372891880ed6bb0104e11c5` | `82a3c764db9c51c3b3fa98a5ffd2704f1ad31755` | [49123021738](https://github.com/billlza/q-periapt/actions/runs/49123021738) |
| #228 | `dd28449a48000f06914c5caa2b7a22741b7cf1ae` | `70dcf7249a42eb61f6b783ea4656a7184f98a439` | [49123022461](https://github.com/billlza/q-periapt/actions/runs/49123022461) |
| #235 | `f2f599bdda0cd091516ef7a7995be6638b7c4290` | `15e621278f36de0b3a15996aecb06609273d74b8` | [49122897150](https://github.com/billlza/q-periapt/actions/runs/49122897150) |
| #221 | `027bed5f29bcd8eb74a9f54d67a33b45d34eac84` | `4bd2e0e97487a17ebe31f4e5d4a38512b555e140` | [49122637425](https://github.com/billlza/q-periapt/actions/runs/49122637425) |

The **14:42:20 UTC** initial snapshot has zero failures and no successful check result yet: #221 has 62 queued, three running and one neutral check; #228/#235/#240 have 82/80/82 queued checks respectively. These are pending qualification states. Complete check/run responses, the original initial summary and its digest record remain in `new-source-ci.tar.zst` under `audit/new-source-ci/`. The follow-up readback at **14:45:13–14:46:12 UTC** records successful Python, Java/Kotlin and Actions CodeQL analyses on #221; the other three published heads still have all checks queued and no failures. Each of the four main CI runs has 56 queued jobs with no assigned runner or executed step; the inspected #235/#240 Windows SDK producer jobs are also unassigned. The follow-up raw responses and summary are retained in the same archive. Later CI outcomes can be retained as a separate dated readback without rewriting these observations.

## Packet layout and integrity

`MANIFEST.json` maps every retained original to its readable file or tar member, records original sizes and SHA-256 values, and records both compressed and uncompressed archive digests. Tar metadata and compression parameters are fixed. Every generated archive was reopened and every member compared byte-for-byte with its original. `SHA256SUMS` covers every retained file except itself. `verify-packet.py` rechecks the packet, every archived member and every original retained ZIP without extracting files.

The CodeQL and platform archives contain the original downloaded ZIPs plus their API metadata, selected original receipts and verification records. Duplicate uncompressed SARIF, generated executables and toolchain installation directories are omitted; complete SARIF and receipt data remain in the original archives. Native CPU, compiler, source, timing and UBSan members remain byte-for-byte in the native ZIP. Successful and failed observations keep their original timestamps and `release_claim_eligible` fields.

```sh
python3 -B -W error /absolute/path/to/20261213-afternoon/verify-packet.py
```
