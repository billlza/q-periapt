# Full-service performance and recovery

The release engineering question is whether a send can reach its confirmed
application effect 30% sooner and whether four concurrent pairs can complete
twice as many such deliveries per second. Both profiles must meet the targets
under the existing authority, persistent state and restart contracts.
The reference uses the verified 0.2.0 distribution. The candidate keeps the
original full encrypted image and intent encoding. The new synchronization
study compares terminal Witness checks, ordered commit slots and same-device
grouped media drains against the released workload. Its report includes the
paired gates and recovery controls. [Synchronization experiments](COALESCING.md)
[Experiment design](PROTOCOL.md)
· [Host, toolchain and release inputs](environment.json) · [Compiled source and executable identities](evidence/primary-source-lineage.json)

The integrated candidate at `460d24d2` passed the mixed-version recovery workload with the original published 0.2.0 consumer. Enabling P-256 fixed-generator tables cut the classical signing time in a singleton Witness reply from 251 to 76 μs on Hamilton. Four-pair confirmed throughput was 0.9993× and 0.9990× that of the preceding candidate in two exclusive allocations. ML-DSA ran concurrently and still occupied about one millisecond per signature. A real Mac CLI comparison reached the default 30-second first-rekey deadline with both candidates. The original session and both rekeys recovered on subsequent default-budget invocations. [Fixed-base results, source patches and recovery](maintenance/BASEPOINT.md)

The preceding December 3 mixed-command candidate lets the Witness commit independent advances together and sign each original receipt. Four-pair Witness throughput increased 9.8% and 9.1% over the roster candidate in two exclusive Hamilton allocations. The pooled Mac gain was 8.1%, with gains confined to the four candidate-first blocks. On Hamilton the comparison with maintenance 0.2.1 reached 1.30–1.31× witnessed throughput. Fresh reply signing occupied 53.6% of the candidate's four-pair Witness handler time in a separate diagnostic build. [Mixed-command results, recovery and replay](maintenance/MIXED_WITNESS.md)

The preceding December 3 request-scoped roster experiment met both targets against published 0.2.0 in two independent Hamilton allocations. In that experiment the Mac met the witnessed latency criterion, and its four-pair throughput remained below 2× in both profiles. The study includes the separate comparison with 0.2.1, all paired decisions and an offline replay. [Request-scoped roster results](maintenance/TRANSPORT_ROSTERS.md)

## December 1 comparison before synchronization changes

The December 1 performance comparison uses the exclusive-writer recovery check and
the pinned product at `7705db47f31df65b2b856a00b9d88a2849eea331`. Both arms ran
the same original application workloads on the same volume. Each comparison
has eight independently provisioned paired blocks per protection profile.

| Application boundary | Released 0.2.0 | Final product | Change | Blocks reaching target |
| --- | ---: | ---: | ---: | ---: |
| Application submission to confirmation, local | 153.07 ms | 152.65 ms | −0.28% | 0 / 8 |
| Application submission to confirmation, required Witness | 293.56 ms | 277.74 ms | −5.39% | 0 / 8 |
| Four independently installed pairs, local | 13.201/s | 12.984/s | 0.984× | 0 / 8 |
| Four independently installed pairs, required Witness | 6.074/s | 6.322/s | 1.041× | 0 / 8 |
| Four callers sharing one session, local | 5.882/s | 5.912/s | 1.005× | 0 / 8 |
| Four callers sharing one session, required Witness | 3.265/s | 3.473/s | 1.063× | 0 / 8 |
| Send with an existing ID, local | 140.63 ms | 140.83 ms | +0.14% | 0 / 8 |
| Send with an existing ID, required Witness | 250.16 ms | 230.19 ms | −7.99% | 0 / 8 |

An independent reader verified 6,176 persisted effects across the 128
final cohorts. Latencies are medians for 1 KiB in epoch one. Throughput counts
authenticated confirmations and includes the mid-window rekey. Each endpoint
reopened its original store. The 30% and 2× gates use the pooled ratio and
require seven of eight paired blocks to reach the target in each profile.
All specified gates were missed in this final run.
Local four-pair throughput rose 7.43% in the first dependency-updated run
and fell 1.64% in the final run. Each had its own counterbalanced release
control. This does not isolate the header check or the dependency update as
the cause of the difference between runs. The data support describing the
observed throughput per run and leave a repeatable local speedup unestablished.

[Final primary data](evidence/final-primary.json) · [Raw primary observations](evidence/final-primary.zip)
· [Final application-submission data](evidence/final-offered.json) · [Raw submissions](evidence/final-offered.zip)
· [Final shared-owner data](evidence/final-shared.json) · [Raw shared-owner observations](evidence/final-shared.zip)

## First comparison after the dependency update

The two arms ran sequentially in alternating order across eight matched
blocks per profile. Both carried the same service workload, including real
hybrid TLS, durable application effects and acknowledgements. The observer
reopened the stores and verified the delivered bytes. Required-Witness
owners shared one signed TCP Witness. The measured candidate revision is
`c88b13fcd39efcbf716953c2614eaf411f7ee26d`.
[Candidate revision](dependencies/source.json) · [Observer lock](dependencies/observer.lock)

| Boundary | 0.2.0 | Selected candidate | Change | Blocks reaching target |
| --- | ---: | ---: | ---: | ---: |
| Application submission to confirmation, local | 144.71 ms | 139.63 ms | −3.51% | 0 / 8 |
| Application submission to confirmation, Witness | 255.96 ms | 230.65 ms | −9.89% | 0 / 8 |
| Four independent pairs, local | 13.664/s | 14.680/s | 1.074× | 0 / 8 |
| Four independent pairs, Witness | 6.121/s | 6.683/s | 1.092× | 0 / 8 |
| Four callers sharing one session, local | 6.393/s | 6.469/s | 1.012× | 0 / 8 |
| Four callers sharing one session, Witness | 3.353/s | 3.711/s | 1.107× | 0 / 8 |
| Send with ID already allocated, local | 126.10 ms | 131.13 ms | +3.99% | 0 / 8 |
| Send with ID already allocated, Witness | 242.70 ms | 218.34 ms | −10.04% | 1 / 8 |

The two low-load measurements use their own controls. The application timer
includes payload preparation, original ID allocation and the sender's durable
status read. Both latency rows use epoch-one 1 KiB messages and report
medians. Each four-pair cell contains 768 confirmed deliveries including
mid-window rekeys. A local four-pair window used 2,116 redb syncs on the
release and 2,120 on the candidate. Required-Witness counts were 3,164 and
3,168. The upgraded implementation still waits for durable synchronization
on its ordinary delivery path.
[Primary readback](evidence/latest-primary.json) · [Raw primary observations](evidence/latest-primary.zip)
· [Application-submission readback](evidence/latest-offered.json) · [Raw application observations](evidence/latest-offered.zip)

With four callers sharing one session, candidate requests waited a median
451 ms locally and 805 ms with Witness before the owner started their work.
The three updated comparisons together verified 6,176 persisted application
effects across 128 cohorts. [Shared-owner readback](evidence/latest-shared.json)
· [Raw shared-owner observations](evidence/latest-shared.zip)

## Why smaller writes can take longer

One ordinary 1 KiB send in epoch one advances five journal revisions.
Each revision reserves its exact target and applies it in separate immediate
two-phase transactions. In the required-Witness profile the original signed
advance sits between these transactions. The table gives per-send medians
over the four paired diagnostic blocks at the redb file-backend boundary.

| Median per confirmation | Local full → compact | Required Witness full → compact |
| --- | ---: | ---: |
| Bytes handed to redb's file backend | 846,080 → 538,880 | 972,160 → 664,960 |
| Write calls | 75 → 75 | 110 → 110 |
| Durable synchronization calls | 20 → 20 | 30 → 30 |
| Time inside those calls | 83.26 → 84.54 ms | 121.74 → 126.24 ms |
| Signed Witness requests | 0 → 0 | 22 → 22 |
| Confirmed send | 153.16 → 159.74 ms | 267.44 → 281.12 ms |

The compact writer reads the authenticated predecessor, decrypts the old and
new images, finds the common prefix and suffix, then authenticates and encrypts
the splice. Five compact calls cost a median 1.84 ms per local send and 1.38 ms
per witnessed send. Normal delivery made zero calls to the recovery decoder.
The synchronous application callback and Witness response time varied between
blocks. Nested timers overlap and differences between pooled medians cannot
be added to recover an exact cause for each millisecond in a past run.
The byte counts measure successful operating-system writes by redb. The
file-backed application publishes its effects separately.
[Diagnostic measurements](evidence/diagnosis.json) · [Raw observations](evidence/diagnosis.zip)
· [Historical compact-intent comparison](../delta/README.md)

Replaying the earlier four local blocks gives full/compact medians of
150.97/150.64, 152.39/153.26, 160.40/154.78 and 127.49/165.33 ms.
The last pair contributes a disproportionate shift. The earlier Witness
blocks also change direction. These distributions explain why a change in the
pooled median alone cannot quantify the encoder's cost. [Earlier raw intervals](../delta/evidence/RESULTS.json)

Six additional blocks per profile ran all six orders of three treatments.
The shadow arm computed the splice and its authenticated ciphertext, then
persisted the original full-length intent. The median local send was 151.91 ms
with the original writer, 149.89 ms with shadow, and 152.19 ms with compact
storage. The corresponding Witness values were 274.50, 276.45 and 266.15 ms.
Keeping the computation and changing the persisted size produced mixed local
paired differences and a shorter witnessed median in five of six blocks.
Normal compaction incurs measurable work. The data do not support attributing
the entire earlier slowdown to this work, or expecting consistent latency
improvements from saving these bytes. [Three-arm readback](evidence/attribution.json)
· [Raw observations](evidence/attribution.zip)

## Combined candidate on the released dependency graph

The first candidate reuses verification of a byte-identical signed public
roster inside one bounded native transport invocation. The cache is cleared
on return or unwind. It contains historical public inputs. Current time,
membership, release authorization, authenticated journal bytes and original
Witness head checks still run. The signing owner keeps the ML-DSA-65 provider's
zeroizing private representation obtained from the original seed. Callers
provide fresh or persistently reserved signing coins. The untrusted
expanded-key and signature decoding paths retain their existing checks.

The roster lookup compares the entire encoded input, including the pin and
signed wire. A hit returns a result previously produced by the same verifier
on those bytes. A miss runs that verifier before insertion. A full cache
continues to verify misses, and a poisoned lock returns an error. No persisted
object includes the memo. The signer equivalence test compares both public
keys and every signature byte for the same seed, context, message and coins.
The candidate preserves both durable commits and the signed head checks on
their existing sides of each externally visible effect.
[Measured roster verifier revision and source hashes](evidence/primary-source-lineage.json)
· [Prepared signer and equivalence test](../../../crates/q-periapt-backends/src/mldsa.rs)
· [Storage and recovery contract](../../../docs/continuity/STORAGE_RECOVERY_V1.md)

The concurrent workload gives every lane separately enrolled owners, real
hybrid TLS, 24 deliveries, a mid-window rekey and one active request at a
time. In the witnessed runs the lanes use one signed TCP Witness and its
single durable database. A delivery finishes after the application commits,
the recipient authenticates its consumption and the sender checks durable
acknowledgement. Both owners reopen, and an independent reader checks every
original ID, session and byte of the persisted receiver effect. The eight
paired primary blocks alternate arm order. Release and candidate were never
timed concurrently. [Concurrent workload](concurrent.rs) · [Evidence reader](readback.py)

| Primary outcome | Released control | Candidate | Candidate / control | Blocks meeting target |
| --- | ---: | ---: | ---: | ---: |
| Local single confirmed send | 157.63 ms | 146.15 ms | 0.927 | 0 / 8 |
| Required Witness single confirmed send | 280.50 ms | 264.28 ms | 0.942 | 0 / 8 |
| Local four-pair confirmed deliveries/s | 13.01 | 12.24 | 0.941 | 0 / 8 |
| Required Witness four-pair confirmed deliveries/s | 5.92 | 5.99 | 1.011 | 0 / 8 |

The pre-identified send latency has 64 epoch-one, 1 KiB samples per arm
and profile. The four-lane primary comparison has 768 complete deliveries
per arm and profile. The throughput denominator is the sum of complete
wall-clock windows including rekey. The primary data reject promotion of the
combined candidate for either target. Local four-lane throughput was lower
in all eight paired blocks. [Primary readback](evidence/primary.json)
· [Raw service observations](evidence/primary.zip)

An additional eight-block comparison started the low-load timer before the
application prepared its input and looked up the original message ID. It
stopped after both the peer receipt and the sender's durable status read.
Across 32 epoch-one 1 KiB samples per arm and profile, this longer boundary
fell from 161.39 to 151.65 ms locally (6.04%) and from 288.53 to 281.78 ms
with required Witness (2.34%). None of the eight pairs in either profile met
the 30% criterion. [Application-offer results](evidence/offered.json)
· [Raw observations](evidence/offered.zip)

At four local pairs both executables used exactly 2,116 redb syncs and
75,037,696 redb bytes per 96 confirmations, including rekey. The sum of
synchronization time across threads per confirmation rose from 203.36 to
222.58 ms. The corresponding average application callback rose from 74.27 to
81.94 ms. At low load the median process CPU time fell from 36.43 to 24.57 ms.
The measurements establish concurrent I/O waiting alongside the low-load CPU
gain. They cannot identify the operating system's scheduling decision for an
individual flush.

At eight pairs the four-block sensitivity comparison yielded 19.94 to
18.56 confirmed deliveries/s locally and 6.01 to 6.30 with the shared
Witness. The eight-lane reader checked 3,072 committed application effects.
The eight-lane cohort used the same binaries as the primary cohorts.
[Eight-lane results](evidence/eight-lanes.json) · [Raw observations](evidence/eight-lanes.zip)

Four concurrent application callers also shared one installed sender, one
recipient and one session. Each caller waited for its own durable confirmation
before offering its next message. Local throughput rose from 6.087 to 6.274
deliveries/s and required-Witness throughput from 3.161 to 3.291. Neither
profile reached 2× in any of its eight paired blocks. For epoch-one 1 KiB
messages, median offer-to-caller confirmation fell from 646.09 to 628.28 ms
locally and from 1,260.08 to 1,186.94 ms with Witness. The candidate spent a
median 476.01 and 903.69 ms, respectively, waiting for the shared owner.
Queueing therefore accounted for most of the caller-visible latency in
this specific four-caller workload. [Shared-owner results](evidence/shared-owner.json)
· [Raw observations](evidence/shared-owner.zip)

A separate local experiment previously grouped already authenticated
acknowledgements for distinct sessions on one owner. It obtained 1.97× at
that single stage. Extending the idea to the service would require real
queue admission, per-member authority checks, exact replay after a lost
reply and separate measurement of wait time before a batch fills. The
required-Witness path would additionally need an authenticated atomic
transition with the same rollback and recovery behavior. This construction
has no full-service performance or security result here.
[Acknowledgement experiment and scope](../group/README.md)

## Application store and I/O sensitivity

Using the native reference application's durable Mailbox on both arms,
four paired blocks gave local confirmed-send medians of 122.59 and 110.55 ms,
and Witness medians of 244.99 and 230.25 ms. Four-pair throughput changed
from 15.387 to 14.712 deliveries/s locally and from 5.878 to 6.089 with
the shared Witness. All 2,320 effect records were read back from reopened
databases. The callback took about 8 ms at low load. Thus the application
effect store materially affects absolute latency, while the local four-pair
regression persisted with this store. Each comparison uses its own matched
control. [Mailbox measurements](evidence/mailbox.json) · [Raw observations](evidence/mailbox.zip)

The two-block macOS file-cache-hint pilot used the full candidate as its
control. Disabling file data caching for each protected redb descriptor
raised local median latency by 12.91% and lowered local four-pair throughput
by 12.35%. The corresponding Witness ratios were 0.984 for latency and
0.986 for throughput. All durable sync calls still ran. The ordinary build
keeps the system's cache policy. [I/O hint pilot](evidence/advice.json)
· [Raw observations](evidence/advice.zip)

## Selecting the implementation for the dependency update

Four local blocks crossed all four combinations of prepared signing and roster
verification reuse. With the released dependencies the prepared signer alone
had the highest pooled four-pair throughput. Extending roster reuse across the
transport request reduced four-pair throughput in every block, even though
it shortened low-load sends. The active candidate retains the prepared signer
and uses the original per-image scope for roster verification.
[Four-arm screen](evidence/components.json) · [Raw observations](evidence/components.zip)

The released signing owner already held the expanded secret for its lifetime.
The selected owner holds the same provider's signing-key representation derived
from that seed. It zeroizes on drop and signs each operation with the supplied
coins. Both representations grant signing capability on full owner compromise.
The equivalence test checks every signature byte with fixed seed, context,
message and coins. A model of selective leakage from individual memory
locations would need to account for the changed representation.
[Signer and equivalence test](../../../crates/q-periapt-backends/src/mldsa.rs)

| Local workload | Released | Signer | Request-scoped roster | Both |
| --- | ---: | ---: | ---: | ---: |
| Single confirmed send, ms | 166.23 | 154.05 | 150.27 | 146.17 |
| Four independent pairs, confirmations/s | 12.942 | 13.111 | 12.460 | 12.196 |

The upgrade checked 50 direct registry packages across the workspace,
Continuity and the reference app against non-yanked stable releases. The
active database uses redb 5.0.0. The CLI keeps redb 2.6.4 to read legacy
databases. The optional SLH-DSA provider uses its required rand_core 0.6.4
trait. The independent ML-KEM differential test uses ml-kem 0.2.3 to compare
expanded decapsulation keys byte for byte. Version 0.3.4 deprecates that
encoding interface. The native provider uses mlkem-native 2.1.0. All 145
vendored files matched the upstream source inventory. The audit records the
upstream commit, archive digest and lockfile selections by consumer.
[Dependency audit](dependencies/versions.json) · [Upstream ML-KEM release](https://github.com/pq-code-package/mlkem-native/releases/tag/v2.1.0)

Cargo checked the workspace, Continuity with its native TLS features, and the
reference app on the declared minimum Rust 1.90.0. RustSec reported zero known
vulnerabilities across the four checked lockfiles at advisory database commit
`8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`. It reported one maintenance
advisory for chrono 0.4.45 in the reference-app lockfile through serde_with.
Cargo's normal and build dependency trees for that app did not select chrono,
including with all target platforms and app features enabled.
[RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)

## Preservation of existing state

Three real-TLS process comparisons reopened the original owners. Release-written
state resumed under the candidate with both release and candidate peers.
Candidate-written state also resumed under the release with a release peer.
Each comparison matched the original outbox byte for byte, reconciled an
unknown commit, refused fresh bootstrapping and checked the host effect twice.
Eighteen native regressions covered, among other conditions, expiry within
a warm request, unwinding and clearing that request, a committed but lost
Witness response, a restored database behind its original Witness, process
exits around inbox/effect/ACK, and synchronization faults across fanout and
the last send-budget slot. [Recovery evidence](evidence/recovery.json)

At `e8861b5e`, with the selected signer and upgraded dependencies, three further mixed-version
runs passed the same outbox, session, unknown-result and double-readback
checks. The 18 controls included installed-roster expiry and renewal in the
released cache scope. The native tests used separate local
processes and real TLS. The storage migration tests also exercised the new
redb file-growth sync before commit and the original ambiguous commit boundary.
[Dependency-updated recovery](evidence/latest-recovery.json)

After the exclusive-writer recovery guard was tightened, the three
mixed-version exchanges and all 18 controls passed again. A separate mounted
32 MiB volume produced a real ENOSPC error in the application. With 8 KiB
available the 0.2.0 example left a zero-length effect and failed to confirm
the original delivery on retry. The candidate left the failed effect absent
and confirmed it once after capacity was restored. With no free space, both
arms recovered. Both arm64 iPad workloads compiled. Signing did not produce
an installable development profile, so the physical iPad upgrade remains open.
[Mixed-version outcomes](evidence/final-recovery.json) · [Disk-full controls](evidence/final-disk-full.json)
· [Partial-write comparison](evidence/final-disk-short-write.json) · [Platform and build identities](evidence/platform-recovery.json)

In redb 5 a multi-process writer can leave an unflushed primary-slot marker.
Q-Periapt opens its protected databases with an exclusive writer. It rejects
that foreign pending-publication state before redb can flush it on reopen.
The same admission check still accepts the exclusive writer's clean and
two-phase recovery flags.
[Recovery header check](../../../crates/q-periapt-host-store/src/database_format.rs)

The redb upgrade also changed where handshake faults must be injected. The
initial and responder fixtures each performed 22 physical syncs, including
the original 20 two-phase commit barriers. Each operation was cut immediately
before and after all 22 syncs. A fresh reply used 12 syncs. Reopening the
empty owner before the initial gave a reply with 13 syncs, including a file
allocation during insertion. Witness-adoption and transferred-root fixtures
likewise used their own matched file-opening histories for calibration and
fault injection. In a cold case the expected bytes came from a disposable
copy of the closed file. All retries used the original file and plan.
[Fault counts and layouts](evidence/recovery-boundaries.json)

## Native validation

At revision `21c30bcb4715e35e2e389ed77a7a3736b50bcf7b`, all 1,461 native
Continuity library tests passed in the release build with the connection,
anchor and control TLS features enabled. Every test listed by the executable
produced a passing result. The root workspace passed 712 tests and the
reference application passed 179. None of these three runs ignored or
filtered a test.

An earlier debug run passed 1,460 tests and failed the case for abandoning
a staged roster before Witness preparation. A file-growth sync in redb 5
moved the intended fault relative to the start of the operation. The fixture
now measures the second configuration commit barrier and injects the fault
there. It still checks the staged state, abandonment and the original Witness
result. The corrected case passed in debug and in the full release run.
[Commands, counts and binary digests](evidence/validation.json) · [Individual optimized native tests](evidence/native-passed.txt)

## Reproduction

Run the offline public readback from the repository root. The original
observer capsule in the repository supplies the independent serial validator.

```sh
study=research/continuity-persistence-030/service
sh artifact/python-run.sh "$study/readback.py" "$study/evidence/primary.zip" |
  cmp - "$study/evidence/primary.json"
sh artifact/python-run.sh "$study/readback.py" "$study/evidence/latest-primary.zip" |
  cmp - "$study/evidence/latest-primary.json"
sh artifact/python-run.sh "$study/readback.py" "$study/evidence/final-primary.zip" |
  cmp - "$study/evidence/final-primary.json"
```

To measure from source, supply the original platform release assets, including
their SHA256SUMS, on a host with Rust 1.98.1 and the locked Cargo inputs.
The build verifies the ten packages, the archived observer, its manifest and
lock before applying the selected changes. Offline cached Cargo dependencies
are needed for the separately built observers. The original macOS experiment
used the mounted internal filesystem for both arms. Use a new working
directory for each invocation.

```sh
sh artifact/python-run.sh "$study/run.py" primary "$ASSETS" target/primary-reproduction
sh artifact/python-run.sh "$study/run.py" final-primary "$ASSETS" target/final-primary-reproduction
```

The runner accepts the other experiment names shown by `--help` and can
reuse an existing verified `baseline.py build` with `--control`. Raw archives
contain synthetic delivered payloads, protocol observations and executable
hashes. Private authority files and journals stay in the run directory.

The recovery experiment uses the same product changes with the release's
public installation workload. Supply a directory with the original platform
crate archives as `$ASSETS`. The driver verifies the distribution inputs and
builds separate writer and reader executables. The cache can be reused while
the work and output directories must be new.

```sh
sh artifact/python-run.sh "$study/assurance.py" build "$ASSETS" target/service-owners target/service-owner-cache
sh artifact/python-run.sh "$study/assurance.py" run target/service-owners target/service-recovery
sh artifact/python-run.sh "$study/current_recovery.py" target/updated-owners target/service-owners target/service-owner-cache
```

On macOS, the same public release assets and a pinned reader build the
mounted-volume test and the unsigned iPad executables. The iPad build needs
the Rust 1.98.1 `aarch64-apple-ios` target and the Xcode iOS SDK.

```sh
reader=1fbb6193330eb7cbf0044d3da1d69baab3ac2352
sh artifact/python-run.sh "$study/platform_recovery.py" disk "$ASSETS" target/volume-owners target/volume-cache "$reader"
sh artifact/python-run.sh "$study/../disk/run.py" run target/volume-owners target/volume-full
sh artifact/python-run.sh "$study/../disk/run.py" run target/volume-owners target/volume-partial --headroom 8192
sh artifact/python-run.sh "$study/platform_recovery.py" ipad "$ASSETS" target/ipad-owners target/ipad-cache "$reader"
```
