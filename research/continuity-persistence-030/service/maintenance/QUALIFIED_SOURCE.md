# Witness deadlines and confirmed service on the qualified 0.2.1 source

On 4 December 2026, the integrated 0.3.0 research candidate completed both rekeys within the original 30-second deadline on macOS. Against the source selected for 0.2.1, witnessed offer-to-confirmation latency fell from 161.02 to 137.14 ms, and four-pair witnessed throughput rose from 10.36 to 11.34 confirmed deliveries/s. None of the four service cells met its registered performance target.

## Source and measurement

The control was the qualified 0.2.1 source `189463d2eb15cb536f8760231a7c60b075f5da29`. The integrated candidate was `e30340ed6edcd78f43b9e57e278ce1227af5ce44`. It carries request-scoped roster verification, mixed independent Witness commands and the P-256 provider's fixed-base table. Both builds include the formal Witness volume-lifetime fix. The actual service and application binaries were built in separate target directories with rustc 1.98.1. All measurements used a Mac16,5 on macOS 26.7.3, native APFS and AC power. The archive contains source inventories, observer sources for both arms, binary digests and both end-of-window environment observations. [Inputs](evidence/20261204-qualified-mac/DESIGN.json)

The standalone test used the signed TCP Witness, native processes and the independent application CLI. Each execution started with fresh identities. It checked the original session through a forced Witness process kill, recovered the lost acknowledgement, rekeyed in both directions and reopened the application's receiver state. Elapsed times below are seconds.

| Execution order | CLI rekey | Native rekey | Reverse delivery |
| --- | ---: | ---: | ---: |
| 0.2.1 A | 11.257 | 10.717 | 6.110 |
| Integrated A | 11.278 | 10.599 | 5.791 |
| Integrated B | 10.860 | 10.071 | 5.861 |
| 0.2.1 B | 11.285 | 10.232 | 6.778 |

Each execution returned 449 responses to 449 accepted requests with zero operation errors. Both original keys survived, the session reached epoch two and all three message files matched their expected bytes. Process sampling observed zero `diskutil` children during the twelve listed intervals. On the previous research build `460d24d2`, the same CLI rekey exhausted its deadline at 31.564 s. It had 182 observed `diskutil` children. That run retains its two completed message readbacks and the original timeout. [Five runs, clocks, original transcripts, executable identities and two-commit source bundle](evidence/20261204-qualified-mac/deadlines.zip)

## Service results

The application comparison used eight counterbalanced paired blocks in each profile. The latency workload timed an epoch-one 1 KiB offer through durable confirmation. The throughput workload kept four independently enrolled pairs active, sent 24 messages per lane, and performed one rekey per lane. The signed workload dispatcher handled the concurrent Witness requests. The application workload, compiler flags, observer lock, timers and receiver-effect checks were shared. The observer source difference was its signed Witness dispatcher. All 3,840 receiver effects were checked from persisted bytes. [Workload protocol](../PROTOCOL.md) · [Recorded source differences](evidence/20261204-qualified-mac/DESIGN.json)

| Endpoint | 0.2.1 | Integrated 0.3.0 | Candidate/control | Blocks at target |
| --- | ---: | ---: | ---: | ---: |
| Local offer p50, ms | 88.964 | 87.673 | 0.985 | 0/8 |
| Witness offer p50, ms | 161.016 | 137.139 | 0.852 | 1/8 |
| Local throughput, confirmations/s | 15.689 | 15.303 | 0.975 | 0/8 |
| Witness throughput, confirmations/s | 10.360 | 11.337 | 1.094 | 0/8 |

The latency criterion requires a pooled ratio at most 0.70 and at least seven qualifying paired blocks. Throughput requires a pooled ratio at least 2.00 and at least seven qualifying blocks. Each raw block and the receiver bytes are available for analysis of run order and variability. This comparison is specific to this Mac and these two source builds. [Latency observations](evidence/20261204-qualified-mac/pair/offered.zip) · [Throughput observations](evidence/20261204-qualified-mac/pair/throughput.zip)

## Time in the signed Witness handler

The main four-pair candidate windows contained 16,736 original signed requests for 768 witnessed confirmations. They spent 57.79 ms per confirmation in the serialized handler, corresponding to a ceiling of 17.30 confirmations/s at that cost. Twice the control rate is 20.72/s. Even with perfect overlap elsewhere, reaching that rate requires the serialized handler to shed at least 16.49% of its measured time. The candidate shared 1,487 durable selections for 2,239 changed heads in the recorded command groups, saving 752 individual selections. [Handler clocks](evidence/20261204-qualified-mac/pair/handler.json) · [Group counts](evidence/20261204-qualified-mac/pair/throughput.json)

A separately compiled diagnostic kept the original application and storage work and added clocks around four dispatcher stages. Its lane schedule was one, four, four and one. All 240 receiver effects were verified. In the two four-pair windows, persistence accounted for 36.30 ms per confirmation (65.54% of handler time), reply signing 10.32 ms (18.63%), request authentication 6.45 ms (11.65%) and reading the authenticated image 2.27 ms (4.09%). These intervals include both CPU and I/O within each bracket. The following experiment measures the individual persistent operations. [Counter locations](evidence/20261204-qualified-mac/phases/PLAN.json) · [Original phase observations](evidence/20261204-qualified-mac/phases/PHASES.json)

## Persistence on the verified APFS volume

A second diagnostic instrumented only the thread executing an ordinary signed Witness write. It timed the original calls that begin the redb transaction, prepare the table update, commit the transaction and complete the final media operation. Additional counters measured the ordering calls inside redb and the caller's file push and native full flush inside the final media operation. These nested clocks are reported separately from their parents. The application received all 240 original effects across the one, four, four and one-pair windows. [Counter source and compiler identity](evidence/20261204-witness-storage/SOURCES.json) · [Measurement record](evidence/20261204-witness-storage/STORAGE.json)

In the two four-pair windows, 192 confirmations required 890 Witness selections. Persistence averaged 39.21 ms per confirmation. The redb commit took 25.64 ms, including 25.38 ms in 1,780 ordering calls. Final media completion took 13.03 ms, including 11.69 ms in 885 native full syncs issued by the Witness caller. Starting the transaction and preparing the checked table update together took 0.13 ms. Another 0.41 ms fell outside the four top-level brackets. Other owners can issue a shared full sync, so the caller's native count and its elapsed completion time describe different observations. [Exact source changes](evidence/20261204-witness-storage/source-changes.zip) · [Independent replay](qualified_storage_replay.py)

On this workload the time outside begin, prepare, redb commit and final media completion is too small to cover the 9.53 ms per confirmation required by the earlier handler bound. This limits the potential of changing only image encoding at the same call sites. The diagnostic ran the original validation, ordering and full-completion calls. The counters aggregate their results within each window. The storage experiment measured elapsed time on this device. Power-loss recovery relies on the storage contract and its separately exercised recovery boundaries.

## Does one extra poll collect enough concurrent requests?

On the same integrated engine, we compared immediate dispatch with a single extra listener poll requesting at most 1 ms. A poll was eligible only when two complete frames were already available, at least one hinted at an ordinary advance, and no partial stream was held. Each group admitted at most four frames and kept the earliest original deadline. The signed workload dispatcher differed by one constant between the two builds. Both used the same per-request authentication, persistence calls and independent receiver checks. The eight paired blocks in each profile verified 3,840 fresh application effects. [Registered design](evidence/20261204-dispatch-collection/DESIGN.json) · [Dispatcher sources](evidence/20261204-dispatch-collection/dispatcher-sources.zip)

| Endpoint | Immediate | Extra poll | Extra poll / immediate | Blocks at target |
| --- | ---: | ---: | ---: | ---: |
| Local offer p50, ms | 94.332 | 92.004 | 0.975 | 0/8 |
| Witness offer p50, ms | 153.549 | 156.237 | 1.018 | 0/8 |
| Local throughput, confirmations/s | 15.593 | 15.613 | 1.001 | 0/8 |
| Witness throughput, confirmations/s | 11.255 | 10.923 | 0.970 | 0/8 |

The single-pair workload never entered the extra poll. In the four-pair Witness workload, 1,533 polls spent 1.718 s and collected 25 additional frames. Groups sharing durable writes saved 755 selections in the extra-poll windows and 791 in the immediate windows. The witnessed throughput ratio ranged from 0.860 to 0.937 in the four blocks with immediate dispatch first and from 1.024 to 1.077 in the four blocks with the extra poll first. The direction depended on run order, and neither order approached the registered doubling criterion. The integrated candidate retains immediate dispatch. [Receiver effects and paired observations](evidence/20261204-dispatch-collection/pair/throughput.zip) · [Queue counts](evidence/20261204-dispatch-collection/COLLECTION.json)

Before this measurement, the integrated source passed all 1,471 native engine library tests with its three TLS features enabled, and all 15 Witness tests in the reference application on this Mac. The reference test filter selected those 15 of 134 tests. [Commands and identities](evidence/20261204-dispatch-collection/native-regressions.json) · [Original Cargo transcripts](evidence/20261204-dispatch-collection/native-regressions.zip)

## Native test coverage

The same integrated source passed all 1,471 registered engine tests on macOS arm64 and all 1,471 on an Ubuntu 24.04 arm64 guest using Rust 1.98.1. Both runs enabled the connection, control and anchor TLS features. The Linux guest also executed the two named cases for concurrent hybrid signing with reserved randomness and canonical encoding of both signature components. The reference application's full `--all-targets` run on macOS passed 183 tests across 13 Cargo targets, including 134 library tests and 24 native-device integration tests. All three complete suites reported zero failures, ignored tests and filtered tests. The Linux guest exercised functional behavior on its ext4 virtual disk. The registered service timings above were collected on macOS. [Original logs, executable registrations and build inputs](evidence/20261204-native-qualification/observations.zip) · [Native qualification reader](native_qualification_replay.py)

The first Linux transcript counter omitted two passing cases marked `- should panic` by Rust. Cargo returned success and printed `ok` for each one. The reader matches the original output against every name from the compiled executable's `--list` output, including both marked cases. The archive retains the initial count and the correction. [Evidence inventory](evidence/20261204-native-qualification/NATIVE.json)

## Replay

From the research checkout run `python3 -B -S research/continuity-persistence-030/service/maintenance/qualified_source_replay.py`. The reader verifies both service archives, the clocked windows, the prior timeout and the four fresh deadline trials. It recomputes the paired criteria and the serialized-handler bound. The standalone archive includes the native test and Clippy receipts. [Replay program](qualified_source_replay.py) · [File inventory](evidence/20261204-qualified-mac/INVENTORY.json)

Run `qualified_storage_replay.py` in the same directory to verify the storage counters and reconstruct the clocked source changes. `collection_window_replay.py` reproduces the extra-poll comparison, and `native_qualification_replay.py` checks the Linux and macOS test executions by name. [Storage reader](qualified_storage_replay.py) · [Dispatcher reader](collection_window_replay.py) · [Native reader](native_qualification_replay.py)

The subsequent standalone Witness shutdown comparison is retained with its own source commit and operator timings. [Standalone shutdown study](FORMAL_WITNESS_CLOSE.md)

The final research source was subsequently rebuilt against the published maintenance baseline and qualified on both native engines. [Final service and native results](FINAL_SERVICE_030.md)
