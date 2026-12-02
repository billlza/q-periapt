# Native Linux service comparison on Hamilton

The current 0.2.1 release candidate, `bff9257f1bc1a93044516aa1e021dade22524311`, was compared with published 0.2.0 on the same 128-core node, cn120. Slurm job 19641949 used the scheduler-provisioned node-local XFS volume. The original workload, eight alternating pairs of blocks, file-backed application, signed loopback Witness, and decision thresholds were identical in each arm. Both the Linux reader and an independent replay on the Mac reopened all 3,840 original application effects. [Raw service records, source identities and individual block ratios](evidence/20261202-hamilton-bff9257f/INDEPENDENT_READBACK.json)

| Endpoint | 0.2.0 | Current 0.2.1 candidate | Change | Blocks at target |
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
