# Read-only Witness configuration and storage recovery

The macOS standalone Witness at `abe282e9169b4371bc2638d6b285730d380bac5e` reads the configured identity twice from the original locked host file. A clean database remains byte-for-byte identical after the request. An interrupted two-phase writer recovers through the same admitted file. A failed writable host shutdown withholds the response. The independent anchor performs its original signed operation and durable commits.

The first complete Linux engine run at `56fa910e299e201633f8abebf347b4527046605e` passed 1,464 of 1,471 tests. The same seven cases failed on macOS. An isolated diagnostic restored only the old initial allocation size in redb 4.6.0. All seven original cases passed in that diagnostic. Tracing the stock provider showed 20 commit synchronizations plus two due to file growth in the responder path. In two other cases the original test scheduled a third sync failure, while the actual operation performed two syncs. The unused fault counter still held one. The revised tests use the real call sequence and confirm that each selected failure occurred. They exercise both ordinary and compacted original journals.

The successor used the original published redb 4.6.0 archive. The complete native runs passed all 1,471 engine tests on each host, 96 host-store tests on macOS and 74 on Linux ext4. Both hosts passed all 183 reference-application tests. Strict engine Clippy and the Rust 1.90 minimum check passed.

## Standalone exchange

The paired comparison used source `56fa910e299e201633f8abebf347b4527046605e` and its writable-host control at the same provider version. Each run recovered after a killed process and a lost acknowledgement, retained its original keys, reached epoch two, and reopened three receiver files. The restarted server returned 449 replies to 449 accepted requests.

| Order | CLI rekey (s) | Native rekey (s) | Reverse delivery (s) |
| --- | ---: | ---: | ---: |
| control-A | 9.742 | 8.774 | 5.076 |
| candidate-A | 7.816 | 7.590 | 4.435 |
| candidate-B | 7.815 | 7.497 | 4.174 |
| control-B | 9.509 | 8.406 | 4.977 |

The independently built successor recorded 7.662 s, 7.433 s, 4.315 s in that order. Two further real exchanges replaced the published 0.2.1 program with the successor and then verified the reverse direction on separately enrolled state. Both directions recovered the original data, confirmed epoch two, and met the original 30-second deadlines.

## Four application service endpoints

The Mac ran the original paired service workload against published source `189463d2`. Its control resolved redb 4.3.0 and the candidate resolved redb 4.6.0. The remaining registry package records matched. The single-pair endpoint measured p50 offer latency in milliseconds. The four-pair endpoint measured durable confirmations per second. Across 64 cohorts, the evidence reader reopened 3,840 receiver effects.

| Profile | Published 0.2.1 | Candidate | Ratio | Blocks at threshold |
| --- | ---: | ---: | ---: | ---: |
| local-C1 | 92.512 | 89.327 | 0.966 | 0/8 |
| witness-C1 | 161.842 | 155.214 | 0.959 | 1/8 |
| local-C4 | 14.817 | 14.712 | 0.993 | 0/8 |
| witness-C4 | 9.626 | 10.422 | 1.083 | 0/8 |

The latency threshold was 0.70 and the throughput threshold was 2.00. Each cell also required seven of eight paired blocks at its threshold. 0 of four cells met both requirements.

At the recorded four-pair schedule, the measured serialized Witness handler requires a uniform reduction of at least 19.58% to make the pooled throughput target and seven paired blocks feasible under complete overlap of the remaining work. This is a necessary condition for that fixed schedule. The per-block inputs and assumptions are in the replay result.

Each four-pair profile completed 768 deliveries per arm. The following counts use the original backend and macOS volume counters across its eight windows. Order barriers completed before media selection. The order counter covers the barriers inside owned redb transactions. A subsequent diagnostic also measured the order operation on each new receiver-file lease and the elapsed time of the shared volume flush. [Native volume timing](VOLUME_COMPLETION_TIME.md) A shared volume drain can serve several callers that have each pushed their file. The archive contains the per-block byte counts, write calls and successful backend syncs. Times accumulated by concurrent owners can overlap.

| Profile | 0.2.1 order barriers per delivery | Candidate order barriers per delivery | 0.2.1 volume drains per delivery | Candidate volume drains per delivery |
| --- | ---: | ---: | ---: | ---: |
| Local | 21.83 | 21.83 | 12.98 | 12.98 |
| Witness | 32.75 | 30.62 | 18.64 | 17.78 |

The separate independent Python peer experiment at `a5625a898fa2725370ac9ce6cc914e5f9cb35fd6` exercised cryptography 51.0.1 and OpenSSL 4.1.1 on Mac arm64, including a built and installed reference wheel. The subsequent x86_64 Ubuntu study verified the installed modules and original public-directory receipts for both provider versions. [Reference-provider qualification](REFERENCE_PROVIDER_030.md)

The archive includes the original failures, positive case logs, receiver files, native test registrations, service data and a Git bundle. Python 3.11 and 3.14 reproduced the offline results, and the latter reconstructed both local source branches from the official public release. The archive SHA-256 is `c59be71f8213a8ac1c3eaebbfd96303aa1274b2afaef0004c7375eebff7d166b`. [Study archive](evidence/20261205-readonly-witness-recovery/STUDY.zip) · [Replay result](evidence/20261205-readonly-witness-recovery/RESULT.json)

The subsequent native Linux and macOS runs qualified the same per-request lifecycle across both systems. [Portable Witness recovery](PORTABLE_WITNESS_RECOVERY.md)
