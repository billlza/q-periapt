# Full-service synchronization and Witness experiments

The reference binary runs the original installed-service workload and was
built from the 0.2.0 release archives after verifying their digests. The
portable candidate is `a48e3240c82e1b21ae738bbf35e5c591c3fbdde4`.
Two experimental builds also modify the storage backend on the measured
internal Apple SSD. All three comparisons use fresh, alternating release
controls on the same host. Each profile has eight independent paired blocks.
[Registered protocol](PROTOCOL.md) · [Verified host and volume](evidence/coalescing-environment.json)
· [Source and executable identities](dependencies/coalescing-sources.json)

The same-device grouped build met the 30% application-latency gate locally
and with required Witness. Its four-pair throughput reached 1.393× and
1.568× respectively, with zero of eight pairs reaching 2× in either profile.
None of the three candidates reached both goals. The portable product
includes the Witness and publication changes. The storage results require
the explicit single-device implementation and the documented Apple contract.

## Matched outcomes

Merged is the portable product, Ordered adds a single-file ordering barrier, and Grouped adds same-device full-sync sharing. A gate requires the pooled result and at least seven of eight paired blocks to reach the threshold in each profile. The timer starts at application submission and stops after the original peer receipt and sender status read. Latency uses epoch-one 1 KiB messages. Throughput counts confirmed deliveries over the entire four-pair window, including rekey. Each entry gives the released control, candidate and paired blocks meeting the threshold.

| Candidate | Profile | Submission p50, ms | Reduction | Blocks ≥30% | Four-pair confirmations/s | Ratio | Blocks ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Merged | local | 161.66 → 152.41 | 5.73% | 0/8 | 13.062 → 12.655 | 0.969× | 0/8 |
| Merged | witness | 285.25 → 259.78 | 8.93% | 0/8 | 5.577 → 5.987 | 1.074× | 0/8 |
| Ordered | local | 158.84 → 107.47 | 32.34% | 3/8 | 13.161 → 17.046 | 1.295× | 0/8 |
| Ordered | witness | 285.68 → 181.42 | 36.50% | 8/8 | 5.393 → 8.274 | 1.534× | 0/8 |
| Grouped | local | 162.26 → 110.55 | 31.87% | 7/8 | 13.033 → 18.154 | 1.393× | 0/8 |
| Grouped | witness | 290.38 → 180.85 | 37.72% | 8/8 | 5.407 → 8.476 | 1.568× | 0/8 |

| Candidate | Profile | Existing-ID p50, ms | Ratio | Blocks ≤0.70× | Four callers sharing one session, confirmations/s | Ratio | Blocks ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Merged | local | 159.38 → 158.68 | 0.996× | 0/8 | 5.977 → 6.125 | 1.025× | 0/8 |
| Merged | witness | 281.23 → 256.82 | 0.913× | 0/8 | 3.183 → 3.509 | 1.102× | 0/8 |
| Ordered | local | 160.38 → 112.76 | 0.703× | 4/8 | 5.577 → 8.437 | 1.513× | 0/8 |
| Ordered | witness | 273.42 → 175.27 | 0.641× | 8/8 | 3.134 → 4.902 | 1.564× | 0/8 |
| Grouped | local | 157.45 → 105.29 | 0.669× | 7/8 | 5.883 → 9.027 | 1.534× | 0/8 |
| Grouped | witness | 282.20 → 179.60 | 0.636× | 7/8 | 3.256 → 5.116 | 1.571× | 0/8 |

The three families each verified 6,176 original application effects in 128 cohorts. The public archives contain executable identities, signed-exchange counts and the receiver’s persisted application bytes. The paired gates use each treatment’s own released control.
[Joint gates](evidence/coalescing-gates.json) · [Merged primary](evidence/merged-primary.json) · [Ordered primary](evidence/ordered-primary.json) · [Grouped primary](evidence/grouped-primary.json)

## Observed I/O and signed exchanges

Each C4 window contained 96 confirmed messages. The figures are medians over the eight windows for the named profile. A full media drain counts an invocation of Darwin’s full-sync operation. File-backend sync duration summed over threads includes concurrent waiting.

| Profile | Released → merged signed requests | Ordered ordering / full backend calls | Grouped eligible file completions / actual full-sync calls | Full-sync calls avoided through sharing |
| --- | ---: | ---: | ---: | ---: |
| local | 0 → 0 | 1048 / 1072 | 1264 / 1052 | 212 |
| witness | 2572 → 2092 | 1572 / 1596 | 1788 / 1718.5 | 69.5 |

The service also times each journal backend synchronization and the application callback. The following entries sum those durations over all callers and divide by durable confirmations. Calls on concurrent lanes overlap in wall time. The two columns cannot be added or subtracted from submission p50.

| Candidate | Profile | Backend sync ms/confirmation, release → candidate | Application callback ms/confirmation, release → candidate |
| --- | --- | ---: | ---: |
| Merged | local | 202.46 → 213.30 | 72.25 → 76.06 |
| Merged | witness | 246.77 → 253.60 | 63.94 → 74.35 |
| Ordered | local | 201.33 → 139.86 | 71.81 → 67.96 |
| Ordered | witness | 258.06 → 157.50 | 65.57 → 63.41 |
| Grouped | local | 201.11 → 142.12 | 74.14 → 56.91 |
| Grouped | witness | 248.99 → 154.12 | 65.24 → 52.65 |


Relative to the grouped candidate’s own control, 2× would require 26.07
local and 10.81 witnessed confirmations/s. In this run each 96-message
window avoided a median 212 of 1,264 eligible full-sync calls locally and
69.5 of 1,788 with Witness. An owner that arrives after the round starts
must wait for a later drain. The figures measure how much useful overlap
the workload actually provided. The remaining signed transitions and
separate application-effect, consumption and ACK boundaries stay on the
confirmation path.

## Which boundaries can share work

| Boundary | Implementation and recovery reason |
| --- | --- |
| Post-commit head and session authority | The terminal send, receive, consumption and ACK-retirement paths use the final signed observation of the exact new head. Continued policy still requires the signed authority outcome for that head. On a local policy denial the owner confirms the committed head before serving historical status. A failed Witness exchange suspends the owner. |
| Inbound delivery classification | The exclusive owner uses one admitted image for route, consumption and cryptographic processing. The application receives plaintext only after inbox persistence and a fresh release check. A previously consumed ID takes the existing historical branch. |
| Unix publication cleanup | After the no-replace rename, the published inode and both rename parents are checked and synced. The final parent sync covers successful removal of the empty control directory. The independently held lease spans that sync. |
| Inactive redb slot and primary selector | The ordered experiment sends a device ordering barrier before updating the selector of an existing two-phase primary. The transaction waits for a full media sync afterward. Growth, conversion from another commit mode and multi-process publication use their original full sync. Recovery still selects the old complete primary or the new complete primary. |
| Full media syncs on distinct files | Under the explicit single-device experiment, a contended file completes its own `fsync` before joining a batch. One successful later `F_FULLFSYNC` covers that frozen set. Failed pushes stay out, and a failed full sync reaches every enrolled caller. The leader never waits to fill a batch. |
| Publication control lease and record | The grouped build orders the original lease on the selected volume before creating the payload and writing the control record. Full completion of the record certifies both before the caller can write application bytes. The file and directory format stays compatible with the original reader. |
| Exact intent, Witness Advance and target installation | These retain distinct durable transactions. After a committed but lost Witness reply, the original intent supplies the exact prior, ciphertext, nonce and target digest for reconciliation. A matching current revision alone cannot determine the command outcome. |
| Authority across an application callback, a restart or another writer | A signed head records one observation. Another authorized writer can advance it, or the current policy can close, before the next externally visible action. That action obtains the fresh observation required by its contract. |
| Inbox, application effect, consumption and outgoing ACK | The application can fail after publishing its effect. The receiver retains the original inbox at that point and the sender lacks a consumption confirmation. An exact retry uses the original ID at both ends. |

Each ordinary 1 KiB witnessed send uses 17 signed exchanges, down from 22.
All five Advances remain, in their original order. Four post-commit queries
now also serve the final authority check, and the incoming operation shares
one admitted read with classification. The reader checks the order of every
signed query and Advance in the serial window. The concurrent workload
includes 24 messages per lane and one rekey. The receipt count is divided by the entire timed wall interval.
Each lane reopens both endpoint stores and checks the persisted application
bytes by their original message ID. The four lanes use independently enrolled
pairs and share a Witness in the protected profile. The four-caller
shared-session workload retains a separate denominator.

The Darwin SDK specifies that a successful full sync covers previously
fsynced data on the same device. The experiment checks for local APFS, a
single physical store and the internal Apple SSD before admitting a grouped
run. The redb counters cover the database files. The grouped completion
counter includes redb's full syncs plus the selected publication records
and payloads. Directory syncs and filesystem-initiated writeback have
separate boundaries. A captured full-sync count is a system call count.
Physical power loss and drive firmware are outside this
experiment. [Apple's `fcntl(2)` specification](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fcntl.2)
· [Enumerated crash states and negative controls](evidence/ordering-model.json)

## Recovery results

Each candidate passed three original-owner mixed-version cases and 19
targeted persistence and authority checks. The two upgrade pairings used
different peer versions. The third pairing downgraded the writer. In each
case the independently started reader reopened the original journal,
recovered the exact outgoing bytes, reconciled an unknown commit and read
the application effect twice. A fresh bootstrap could not claim the session.
[Portable](evidence/merged-recovery.json) · [Ordered](evidence/ordered-recovery.json)
· [Grouped](evidence/grouped-recovery.json)

In each Apple storage build, a child process exited at four different points
of a real two-phase commit. Reopening recovered the complete old value both
before and after the ordering barrier. It recovered the complete new value
both immediately before and after the final full sync in these executions.
An unacknowledged commit may already have installed the new version. The
grouped build also recovered two independently pushed files after one shared
full sync and immediate process exit. Its concurrency controls cover late
joiners, a failed push or full sync, queue overflow and an unwinding driver.

At 8 KiB of available application space, the released control exposed a
zero-length effect and could not confirm the same ID after space returned.
The portable candidate exposed no partial effect and then confirmed that ID.
At zero available space both recovered. These capacity tests used a mounted
HFS+ image. The fixture filled it until the operating system returned ENOSPC
and then released the prescribed number of bytes before the application ran.
[8 KiB](evidence/merged-disk-8192.json) · [Zero available](evidence/merged-disk-0.json)

The portable product passed all 1,461 optimized native Continuity tests,
712 workspace tests and 179 reference-application tests. Each test suite
had zero failures, ignored cases and filtered cases. All 1,461 native
outcomes matched the executable's test inventory by name. Host and engine
Clippy passed with warnings denied. Rust 1.90, Windows GNU host-store Clippy
and wasm32 type checking passed. The grouped host implementation also passed
Clippy and Rust 1.90 in its isolated build. The first Wasm command supplied a
rustup version selector to the toolchain's direct Cargo executable. Invoking
that Cargo 1.98.1 directly completed the same target check.
[Current validation and development controls](evidence/coalescing-validation.json)
· [Native test names](evidence/native-passed.txt)

## Development observations

In the portable comparison local four-pair throughput fell in every block,
from a pooled 13.062 to 12.655 confirmations/s. Both local arms made zero
Witness calls. Journal synchronizations per 96 confirmations were 2,116
in the control and 2,120 in the candidate. Summed time inside them rose
from 202.46 to 213.30 ms per confirmation, including overlapping work on
the four lanes. The application callback also rose from 72.25 to 76.06 ms.
The updated dependencies and the publication changes occurred together in
this comparison, so these measurements locate the extra wait without
isolating a single responsible change. In the ordered comparison the same
sync-time measure fell from 201.33 to 139.86 ms and local throughput rose
in all eight pairs. [Portable observations](evidence/merged-primary.json)
· [Ordered observations](evidence/ordered-primary.json)

The earlier compact-intent diagnostic cut bytes per ordinary local send from
846,080 to 538,880 and from 972,160 to 664,960 with Witness. The same sends
still had 20 and 30 durable backend synchronizations respectively, while
encoding the authenticated splice added work. The three-arm diagnostic
recorded mixed local differences and a shorter witnessed median in five of
six blocks when changing only the persisted size after computation.
[Original timings and attribution](README.md#why-smaller-writes-can-take-longer)

A first implementation closed the journal when the session policy closed
during the final outbox Advance. The corrected implementation withholds
dispatch and permits an authenticated historical query on the original
owner. The regression closes the live policy after the Witness has processed
the Advance, then checks the committed message ID on that same journal.

The first instrumented storage build recorded zero ordering barriers. Its
bounded backend selected the conservative full-sync default. The measured
build forwards the typed call through both wrappers and preserves their
before/after fault hooks. The reader rejects a purported ordered workload
with zero exercised barriers. The developmental runs were excluded from all
performance gates. [Original-owner regression](../../../research/continuity-identity-candidate/src/durable/anchoring/tests.rs)

The first grouped JSON summaries put the number of media completion requests
in the signed Witness request column. The reader had checked both raw counters
correctly and then reused one variable while constructing its output. All
three summaries were regenerated from the original archives. A field-by-field
comparison found only the signed request arrays changed. The independent
replay now checks zero local requests and the exact protected count for
every block, arm and topology as well as verifying the raw signed trace.

## Reproduction

For an independent run, use a new output directory for each registered
design. The locked redb 5.0.0 archive must be in the Cargo cache for the
two Apple storage treatments. The original 0.2.0 assets and observer hashes
are checked before building either arm.

```sh
study=research/continuity-persistence-030/service
sh artifact/python-run.sh "$study/run.py" merged-offered "$ASSETS" target/repeat-merged-offered
sh artifact/python-run.sh "$study/run.py" ordered-primary "$ASSETS" target/repeat-ordered-primary
sh artifact/python-run.sh "$study/run.py" grouped-primary "$ASSETS" target/repeat-grouped-primary
```
