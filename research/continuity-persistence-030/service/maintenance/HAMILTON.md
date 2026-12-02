# Native Linux service comparison on Hamilton

The dependency-corrected release candidate `2a6fab479d1e21a94b4c02453370bdd8e2e9cb9a` ran against published 0.2.0 on cn120 in Slurm job 19644035. Both arms used the same workload on the same exclusive 128-core node and node-local XFS. The ordinary Linux storage path and one shared signed TCP Witness were selected. The Linux verifier and an independent replay on the Mac checked 3,840 reopened application effects and the altered-record controls. [Inputs, eight paired blocks and decisions](evidence/20261202-hamilton-2a6fab47/INDEPENDENT_READBACK.json)

| Endpoint | 0.2.0 | Candidate 2a6fab47 | Change | Blocks at target |
| --- | ---: | ---: | ---: | ---: |
| Local offer to durable confirmation (ms) | 43.716 | 29.854 | −31.71% | 8/8 |
| Witness offer to durable confirmation (ms) | 183.624 | 103.865 | −43.44% | 8/8 |
| Local confirmed messages/s, four pairs | 85.113 | 120.254 | 1.4129× | 0/8 |
| Witness confirmed messages/s, four pairs | 11.901 | 20.738 | 1.7425× | 0/8 |

At the measured 0.2.0 rates the 2× targets are 170.225 confirmations/s locally and 23.803 with Witness. For the same number of confirmations those targets would require 29.36% and 12.88% less elapsed time, respectively, than the current candidate. Both offered-latency cells pass the 30% rule in all eight pairs. The source and workload used in the Apple collection-window experiment are identified separately.

### Installed Linux CLI

On the same school cluster, the published 0.2.0 CLI and the exact 0.2.1 candidate executable ran against seven matching cases in Ubuntu 24.04 userspace. In 0.2.0, changing only the spaces around the TOML equals sign dropped the package from the SBOM. Missing and malformed fields returned success and replaced the prior report. An incomplete text scan printed a clean summary. A constrained output write also damaged the prior contents. Version 0.2.1 returned the correct component for all three valid spellings, rejected both invalid inputs with the prior bytes intact, reported incomplete scan coverage, and preserved the prior regular file, symlink and mode through the failed write and successful retry. [Two executable hashes and all seven paired results](evidence/20261202-selected-linux-cli/MATCHED_BINARIES.json)

Both x86-64 policy-maintenance binaries require glibc symbol versions through 2.34. Hamilton's default glibc 2.28 could not start either binary. On the same native glibc 2.28 environment, Slurm job 19644072 successfully installed the exact 0.2.1 CLI crate and its selected SDK dependencies with Rust 1.98.1. The resulting executable handled a compact lockfile and preserved the existing report after an invalid one. This gives older Linux users a tested source-build path. [Native source install and SBOM readback](evidence/20261202-selected-linux-cli/SOURCE_INSTALL.json)

## Previous maintenance qualification

The preceding 0.2.1 release candidate, `bff9257f1bc1a93044516aa1e021dade22524311`, was compared with published 0.2.0 on the same 128-core node, cn120. Slurm job 19641949 used the scheduler-provisioned node-local XFS volume. The original workload, eight alternating pairs of blocks, file-backed application, signed loopback Witness, and decision thresholds were identical in each arm. Both the Linux reader and an independent replay on the Mac reopened all 3,840 original application effects. [Raw service records, source identities and individual block ratios](evidence/20261202-hamilton-bff9257f/INDEPENDENT_READBACK.json)

| Endpoint | 0.2.0 | Candidate bff9257f | Change | Blocks at target |
| --- | ---: | ---: | ---: | ---: |
| Local, one pair, 1 KiB offer to durable confirmation | 43.441 ms | 29.847 ms | −31.29% | 8/8 |
| Witness, one pair, 1 KiB offer to durable confirmation | 181.828 ms | 105.822 ms | −41.80% | 8/8 |
| Local, four independently enrolled pairs | 85.356 confirmations/s | 121.878 confirmations/s | 1.4279× | 0/8 |
| Witness, four independently enrolled pairs | 11.892 confirmations/s | 20.653 confirmations/s | 1.7367× | 0/8 |

An earlier attempt at this source exhausted the compute node’s 2 GiB system temporary volume while compiling, before the first timed block. The rerun placed build and application files under the allocated job scratch directory and verified its native block device before measurement. The ext4 cohort below uses a different source revision and retains its own results. Both evaluations used the conservative Linux storage backend.

## Earlier maintenance candidate

The registered maintenance comparison ran on one exclusive Durham Hamilton node with two 64-core AMD EPYC 7702 CPUs, one hardware thread per core, and a node-local ext4 volume. Slurm job 19641747 allocated all 128 cores to each arm in turn. The clients, shared signed TCP Witness, and durable file-backed application callbacks ran on that node. The candidate used the conservative Linux storage path. The baseline was the released 0.2.0 product. The candidate’s source was `e092a079e9ff3732efe84f7a67fc53768cf97029`.

| Endpoint | 0.2.0 | Maintenance | Change | Blocks at target |
| --- | ---: | ---: | ---: | ---: |
| Local, one pair, 1 KiB offer to durable confirmation | 43.893 ms | 30.022 ms | −31.60% | 8/8 |
| Witness, one pair, 1 KiB offer to durable confirmation | 182.274 ms | 105.639 ms | −42.04% | 8/8 |
| Local, four independently enrolled pairs | 83.345 confirmations/s | 118.209 confirmations/s | 1.4183× | 0/8 |
| Witness, four independently enrolled pairs | 11.889 confirmations/s | 20.743 confirmations/s | 1.7446× | 0/8 |

Both arms used Rust 1.98.1 and freshly compiled x86-64 Linux executables in separate build directories. Their application workload source was byte-identical. The instrumentation on the historical host-store package measures I/O, and the historical fixture delivers the measured public application records. The package and observer inventories identify every differing file. At four pairs each arm completed 96 original messages and four rekeys per block. The eight blocks alternated run order. A target requires the pooled result and at least seven qualifying blocks. The native Linux replay and a second replay on the Mac checked 3,840 reopened application effects against the original identifiers. The checks include changed-record controls on every profile and arm. The separate 32-core precheck in job 19641746 exercised one block per cell and contributes zero samples to this table. [Raw comparisons and build inputs](evidence/20261202-hamilton-e092a079/INDEPENDENT_READBACK.json)

The account-delivery qualification uses an independent three-installation, two-recipient mutual-TLS trace. With the same C client and recording Witness, the published native library made 315 authenticated requests and the maintenance library made 306 in each account layout. The unknown-outcome phase saved two read-only queries. The first and second member deliveries saved three and four. All 40 successful Advances were present in both traces. The earlier reader still expected the original 315. The repaired reader selects the package version explicitly, checks each phase independently, and checks the successful operation classes from the native TLS fixture. Both original recipient application records were reopened in each layout. [Observed operations and original artifact digests](evidence/20261202-account-delivery/READBACK.json)

A separate installed owner test sends one message, revokes policy and recovers the original closure. The original reader rejected the maintenance trace because it required 146 exchanges and observed 141. A fresh comparison on the school node ran the same C caller against the original published 0.2.0 library and the candidate library, once through the native mutual-TLS Witness and once through an independent OpenSSL 3.5.9 carrier. The published Linux ELF required a newer glibc than Hamilton's default 2.28. Both libraries ran in the same pinned Ubuntu 24.04 userspace. In the delivery phase read-only Queries fell from 24 to 19. Bootstrap, next-message selection, revocation and cleanup counts were identical. Both versions processed 23 Advances, including all five for delivery, and reopened the original receiver application bytes. An independent parser checked command, attempt, subject and fresh challenge for all 574 exchanges. [Signed frames and per-phase results](evidence/20261202-owner-witness-tls/READBACK.json) · [Offline reader](owner_tls_trace.py)

The updated release fixture exported and reopened 36 public files for the native carrier and 31 for OpenSSL. Both original 0.2.0 receipts passed with their explicit historical profile. Both current receipts failed on the original 146-exchange reader and passed on the updated reader. The independent OpenSSL client completed its two signed operations, and all four negative TLS cases were rejected before store access. [Fresh original and updated reader results](evidence/20261202-owner-witness-tls/REPAIRED_READERS.json)

### Where the remaining four-pair time is spent

In each recorded 96-confirmation window, every lane reports the time spent inside its 24 durable application callbacks and its separate rekey. We subtracted these measured intervals from each lane and retained the longest remaining lane in each block. Holding all other work and contention fixed, even assigning zero time to both activities would reach only 1.619× the 0.2.0 rate locally on Hamilton and 1.909× with Witness. All eight blocks in both profiles would still exceed half the corresponding baseline window. The same calculation on the Mac yields 1.636× locally; for Witness the pooled estimate is 2.021×, with four of eight blocks still above the required time. Changes in scheduling or contention can affect these estimates. The measured rates remain those in the original service records. [Linux calculation](evidence/20261202-hamilton-2a6fab47/LANE_BUDGET.json) · [Mac calculation](evidence/20261202-release-2a6fab47/LANE_BUDGET.json) · [Reader](lane_budget.py)

### Publication source with the checked account frame lengths

Hamilton job 19644189 on the exclusive 128-CPU XFS node cn120 compared publication source `20f80a00` with the original public 0.2.0 workload. Local one-pair p50 went from 43.373 to 29.665 ms (31.61% lower); required Witness went from 182.407 to 106.117 ms (41.82% lower). All eight blocks met the latency target in both configurations. Local four-pair throughput went from 84.599 to 120.966 confirmations/s (1.430×), and Witness from 11.899 to 20.741 (1.743×). Neither configuration had a block at 2×. All 3,840 original effects were reopened and independently replayed on the Mac. [Original records and every paired ratio](evidence/20261202-hamilton-20f80a00/INDEPENDENT_READBACK.json) · [Timing archives and source inventory](evidence/20261202-hamilton-20f80a00)

The input check verified all thirteen release archives. The service Cargo graph used ten of them; the CLI, C ABI and WebAssembly packages have separate qualification. The first preparation correctly produced the Continuity archive and then stopped when the reader expected all thirteen to appear in the executable graph. The corrected preparation verified both the full distribution and the exact ten-package graph. It produced the same engine archive digest as the first preparation. Both arms retained their original service inputs, cohort size and confirmation boundaries. [Exact archive and member comparison](evidence/20261202-hamilton-20f80a00/ARCHIVE_MATERIALIZATION.json)

The selected 0.2.1 and published 0.2.0 prebuilt x86-64 CLI binaries require glibc symbols through 2.34. On Hamilton's Ubuntu 24.04 userspace the current binary passed the seven matched input, scan and output-file cases. The current CLI crate also installed and ran directly on the node's glibc 2.28. The original report survived rejected malformed input. [Matched binaries](evidence/20261202-selected-linux-cli/20f80a00/MATCHED_BINARIES.json) · [Native source installation](evidence/20261202-selected-linux-cli/20f80a00/SOURCE_INSTALL.json)

### CPU time inside the original four-pair service window

Slurm job 19644701 ran the registered diagnostic on cn120 with 128 reserved cores and node-local XFS. The original four client threads, four server threads and optional single Witness registered their POSIX CPU clocks before readiness. The coordinator took the clock snapshots immediately outside the unchanged service timer. Independent replay matched every sample to its original 96 durable confirmations, covering 3,072 effects in 32 four-pair windows. [Original clocks and all eight blocks](evidence/20261202-hamilton-cpu-20f80a00/CPU_READBACK.json) · [Registration and native executable identities](evidence/20261202-hamilton-cpu-20f80a00/INDEPENDENT_READBACK.json)

| Configuration | Process CPU seconds per elapsed second | Four clients | Four receivers | Shared Witness |
| --- | ---: | ---: | ---: | ---: |
| Local 0.2.0 | 3.489 | 1.916 | 1.574 | 0 |
| Local 0.2.1 candidate | 3.253 | 1.851 | 1.403 | 0 |
| Witness 0.2.0 | 2.327 | 0.753 | 0.599 | 0.976 |
| Witness 0.2.1 candidate | 2.352 | 0.819 | 0.573 | 0.961 |

The selected Witness consumed 46.327 ms of one thread’s CPU time per confirmed application message. At that work per message, continuously occupying one core would yield 21.586 confirmations/s. The uninstrumented release comparison requires 23.798 confirmations/s to double its released control. More cores were available throughout the run. Reaching that rate requires reducing work on the serialized thread or safely executing part of it concurrently. The local column measures the sum over the running service. Its remaining wall time includes the four clients’ dependencies and storage waits, whose individual contributions require separate measurements. [Clock reader](linux_cpu_clocks.rs) · [Diagnostic and independent replay](linux_cpu_diagnostic.py)

### Native instruction samples

The per-thread clocks locate the serialized work but do not identify the functions consuming that time. Register a separate user-mode instruction-sampling run on the original selected 0.2.1 binaries' source corpus. Four actual four-pair windows run local, Witness, Witness and local. The diagnostic labels the four client threads, four receiver threads and the Witness. It records monotonic timestamps immediately outside the unchanged service timer. Collect only this process's user cycles at 199 Hz and retain samples inside that interval. Keep unresolved samples when calculating percentages and independently reopen all 384 effects. A sampling frequency and a function's share of instruction samples do not predict the wall-clock speedup of replacing it. [Sampling driver](linux_cpu_samples.py)

The instruction-sampling run completed on cn120. Independent replay checked all 5,530 samples inside their original four elapsed windows and all 384 application effects. Both local roles spent substantial measured work in Keccak and P-256 arithmetic. The Witness spent 765 of its 1,781 samples directly inside named FIPS 204 functions. The stored symbol table reports all remaining samples, including unresolved ones. [Independent sample totals](evidence/20261202-hamilton-samples-20f80a00/READBACK.json) · [Follow-up on canonical point decoding](PREPARED_POINT.md)

### Linux native C library compatibility

The current 0.2.1 Linux Rust and C package completed Debug and Release on both GitHub and the independent 128-core Hamilton node. On Hamilton each profile ran 61 C owner scenarios, reopened two original Rust application results and reconciled uncertain delivery. The GitHub-produced and Hamilton-produced native archives had 355 members each. The header, ABI snapshot and 351 other members matched byte for byte. The shared library and its contents manifest differed. Both libraries exported the same 158 names and symbol types. The product archives and exact source revision were the same. [Independent installed-owner result](evidence/20261202-managed-dependencies/20f80a00/SELECTED_NATIVE_INSTALLED.json) · [ELF and archive comparison](evidence/20261202-managed-dependencies/20f80a00/NATIVE_LINUX_PAIR.json)

The prebuilt x86-64 Continuity C library requires symbol versions through glibc 2.38. On Hamilton's glibc 2.28 the loader failed and reported its first missing requirement, GLIBC_2.30. The complete ELF version table also contains GLIBC_2.38. The library from the native Hamilton build requires symbols through 2.28. It loaded and passed the original compiled C test of the actual mapped library and typed argument refusal. For the separately distributed policy-maintenance CLI the maximum prebuilt requirement is 2.34. [Actual loader and relocated C execution](evidence/20261202-managed-dependencies/20f80a00/NATIVE_GLIBC_READBACK.json)

### Timing the Linux file-sync calls

The four earlier instruction-sampling windows contained 2,116 recorded backend sync operations per local window. Their summed durations do not show when different files were waiting at the same time. Register a separate Linux system-call trace of the existing role-labelled executable on cn120. It records fsync, fdatasync and syncfs on the process and its threads. Use the original four-pair local, Witness, Witness, local schedule. Reopen all 384 application effects again. Compute elapsed time during which any file was inside a sync call, and elapsed time with sync calls outstanding on at least two different kernel-resolved paths. Record summed call durations and the original counts separately. Each interval is clipped to the original monotonic service window with a checked realtime offset. Tracing can lengthen these operations. Use the untraced eight-block comparisons for performance claims. [Trace reader and original service invocation](linux_sync_windows.py)
