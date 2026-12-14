# SDK internal implementation review

This record tracks internal code, security-boundary and maintainability checks
for the 0.2.0 work. The inspected product source is
`0e2a670b8e63584632190d50b308e2d8e4eabf7a`; ABI major remains 2. Each conclusion
below names the implementation boundary it covers. Remaining review items are
kept separate from completed observations.

## Verification turnaround and maintenance cost

The current CI configuration selects the unmodified official CodeQL 2.27.6 Rust
query pack with 40 queries. The [maintenance receipt](../research/codeql-performance/20261212-codeql-2276/README.md)
binds the full runtime, source and precompiled-query inventories. All previous
39 query paths remain, with `rust/unsafe-deserialization` added. Current-source
qualification requires the full four-target hosted cohort.

With the earlier CodeQL 2.27.4 pack, a retained old macOS database completed all 39 queries in 668.612
seconds with four threads and a 56,000-MB query budget. This is an isolated
version feasibility result. The 14,000-MB control completed in 978.288 seconds;
all 39 decoded results matched the larger-memory run. The
[recorded validation](../research/sdk-alpha1/evidence/20261112-codeql-official-query-pack/VALIDATION.json)
also includes positive and negative `?` return/callback cases and compilation
of all four custom quality queries. These checks do not themselves establish
current-source hosted qualification.
On source `b31c3fff`, all three existing hosted profiles completed the full suite:
native in 582.250 seconds, WASM in 275.843 seconds and macOS-origin in 379.425 seconds.
Their independent profile validators passed, but paired publication rejected 769
Windows-only macro entities with no compiled peer. This is a coverage gap, not
a successful cohort. The added Windows GNU cross-target profile must complete
the same full suite and unchanged paired macro checks before publication can pass.
The runtime, query-pack, complete-query and paired-publication checks remain
active. The earlier projection experiments below are historical evidence.

Verification turnaround is part of implementation maintenance. The
[archived 2.27.2 projection path](../artifact/codeql_summary_projection.md) combines
Stage3/Stage4 read-target projection, forward-state fusion and five-column
Unit state while retaining all 39 selected queries. In the two stages whose
type domain is a singleton, the candidate-generation and filtering layers feed
the five-column forward closure. The type is rebuilt at local typed interfaces.
Exact projection and embedding preserve all seven-column consumers, including
positive recursive type-flow feedback. The full read relation remains available
to reverse and path consumers.

The [source review and actual compilation](https://github.com/billlza/q-periapt/tree/1dd35b683864c2b2b35aa879486e62fd7fdaf0c6/research/sdk-alpha1/evidence/20261111-codeql-unit-forward-state-source)
establish the least-fixed-point correspondence and inspect the resulting
relational algebra. Stage3 and Stage4 each retain one recursive
`fwdFlowUnit/5`, with five-field delta and deduplication keys and no separate
six- or seven-column forward entity. One consumer projection also shrinks
from four columns to three. Every original branch, filter, context, cast,
clear and node-admission condition is retained, including the None/Some
stored-state distinction. The other stages preserve their typed materialization
boundaries. The additional specialization is 19 net vendor-source lines.
The fixed capsule uses the production join option and an empty private compiler
cache; it compiles in 69.905 seconds. The original root queries and other 38
QLX files retain their bytes. The source qualification passes 294 controls in
11.277 seconds on tree `9daa64caa7814d759397fbde3218b6a2f6721348`. Integrating
the [completion-boundary repair](https://github.com/billlza/q-periapt/pull/170)
from SDK source `3b042375` passes all [298 combined controls](https://github.com/billlza/q-periapt/tree/2e1a1f6b6a9246cb64e10e6ac8017bba3b06a2a8/research/sdk-alpha1/evidence/20261111-codeql-integrated-completion-controls)
in 10.642 seconds.

The [same-runner B–A–A–B control](https://github.com/billlza/q-periapt/actions/runs/43087152738)
compares A = `b5185165` with B = `ed38e305` on four byte-identical copies of
one freshly extracted database. Each execution uses its own private runtime,
pack, cache and temporary directory, the original production command and
allocation resolver, and the same 14,000-MB/four-thread budget. All four
analyses complete before decoding begins. The [qualification record](https://github.com/billlza/q-periapt/tree/f0e0e4950319973cf202b368c9ad360f0bb6f970/research/sdk-alpha1/evidence/20261111-codeql-same-runner-baab-qualified)
identifies the original hosted artifact and records the completed independent
readback: all 156 query results were individually decoded, every query's full
schema and row multiset agreed, and all four complete 29-row frozen baselines
matched. Each execution records 39 fresh results, 39 precompiled loads and
zero compilation.

| Execution order | Plan | Complete 39-query command |
| --- | --- | ---: |
| B1 | Five-column Unit forward state | 93.834 s |
| A2 | Original read projection | 90.380 s |
| A3 | Original read projection | 89.934 s |
| B4 | Five-column Unit forward state | 91.237 s |

The original plan averages **90.157 s** and the five-column plan **92.536 s**:
a measured **2.379 s (2.64%)** increase on this fixture, with **2.80%** higher
observed process CPU. This integration accepts that measured fixture cost and
selects the smaller recursive state for native, WASM and macOS qualification.
The change removes redundant forward-state materialization and narrows its
recursive keys. The fixed large-database experiments below measure the
corresponding project-scale running cost. Each source has two timing
observations in this control. Non-atomic process-tree RSS samples remain in the
original resource record; their small difference is not a selection criterion.

The diagnostic [source-preparation repair record](https://github.com/billlza/q-periapt/tree/3ecccfc3d4bca918ca54daadf1c24cf1c1ad077f/research/sdk-alpha1/evidence/20261111-codeql-baab-source-preparation)
retains the preceding 180-second archive timeout before any analysis invocation.
The driver now prefetches the exact required Git objects in one batch and
archives the complete fixed artifact subtree. Both hosted archives complete
in under 0.072 seconds; full source census, identity checks and original
analysis deadlines are preserved.

The earlier [hosted five-column wrapper](https://github.com/billlza/q-periapt/actions/runs/43076555996)
qualifies source `ed38e305552db2825d90622c130973df87e16d50`: 39 fresh
results, 39 precompiled loads, zero implicit compilation, valid SARIF and full
29-row baseline byte equality on the fixed nonempty fixture. The
[independent readback](https://github.com/billlza/q-periapt/tree/db58329720170632b7cfb98a69e4c9043da84e0e/research/sdk-alpha1/evidence/20261111-codeql-unit-forward-state-wrapper-qualified)
checks the original artifact, both copies of all 39 BQRS files,
source bindings, the 1,357-file pack and 2,282-file private runtime.
Extraction takes 50.998 seconds and the full analysis command
94.944 seconds with 14,000 MB and four threads. The preceding
read-projection fixture records 40.858 and 71.723 seconds; the six-column fusion
fixture records 44.924 and 86.180 seconds. These separate-host runs qualify
semantics and integration; the same-runner comparison above supplies the
paired plan-selection measurements.

The version-two receipt binds the complete distinct query set, byte count and
digest of the original stderr, which publication independently rereads. The
six-column fusion fixture retains its actual 38 internal completion progress
messages alongside all 39 stderr completions and all 39 fresh results.
Internal logs continue to provide actual query-load, start and allocation
observations. One shared bounded reader handles progress and evidence parsing.
Its strict receipt path also rejects completion markers within oversized
physical lines, including markers split across read boundaries, while
accepting unrelated long diagnostics with bounded parser memory. The same
runtime, dependency and plan identities are checked after execution, and
publication joins the three target receipts from its own source revision.

The [checkout qualification](https://github.com/billlza/q-periapt/tree/6ebd0e9a50c828e83ec2020163bd3511b39b57cc/research/sdk-alpha1/evidence/20261111-codeql-checkout-qualification)
addresses the transfer portion of the long tail. The five non-Rust language
jobs precisely omit 542 historical ZIP blobs totaling 4,787,753,249 bytes.
A fresh hosted checkout completes in 15.862 seconds; all 7,387 retained files
match their complete-tree path, Git blob, mode and size, including 1,241 Rust
sources and 68 authenticated archived sources. Git object files occupy
100,256,247 bytes after checkout. Four Rust jobs keep full checkout for the
strict whole-tree provenance contract. Language and target queues are
independent, while the ordinary SDK matrix has one automatic PR run.

The [dependency bootstrap](https://github.com/billlza/q-periapt/actions/runs/43057408847)
qualifies source `251bc2ab4cc488543a5516785f3ac9788b681a0b` on five Linux
runner configurations with the existing CMake/pkg-config/OpenSSL consumer.
The fixed protobuf compiler's authenticated download, exact version and real
imported-schema compilation take 0.79 seconds on the Ubuntu 24.04 x86_64 runner.
Native and WASM preparation now select their required tools directly. The
shared Ubuntu installer preserves the archive keyring and package
requirements while bounding update and installation together to six minutes.
Its actual cross-toolchain installation completes in 42.07 seconds, followed
by successful AArch64 and RISC-V execution under QEMU. The ARM64 installation
completes in 14.30 seconds and the Memcheck consumer reports zero errors.
Independent readback checks the five exact source trees and all 25 receipts.
The six protobuf rejection controls, nine existing workflow contracts and
13 bounded-installer controls supplement these actual tool executions.

The [Ubuntu 26.04 follow-up](https://github.com/billlza/q-periapt/actions/runs/43062177678)
qualifies source `96e9a63cf8359b130003cd851008a7ce3649aea7` with the runner's
actual `amd64v3` configuration. Removing the explicit base-architecture filter
lets APT retain its existing variant selection. All four previously failing
dependency sets install in 59.40 seconds; the independent before/after census
records 146 additions and unchanged versions for all 1,234 existing packages.
Actual Memcheck, RISC-V, formal-tool dependency and OpenSSL consumers pass.
The minimal source change preserves package trust, the total time budget and
downgrade refusal. The five original job failures remain in the evidence record.

The original retained workload and Stage4-only follow-up each reached their
five-hour bounds with 38 equal fresh results. Their storage and relation
records guided the new fusion. The
[projection-only experiment](https://github.com/billlza/q-periapt/actions/runs/43016694869)
continues under its original source; the separate
[fusion experiment](https://github.com/billlza/q-periapt/actions/runs/43071289945)
fixes source `9c0d63d4`. The [five-column follow-up](https://github.com/billlza/q-periapt/actions/runs/43078185419)
fixes source `ed38e305`; both preserve the same database, cache, 39 queries,
resource budget and complete paired comparison. The retained workflow's sparse
inputs now include the real stderr fixture. The original six-module preflight
passes all 178 checks on exactly that input set. With the completion-boundary
repair, those modules account for 182 successful checks in the combined
298-control run. Native, WASM and macOS jobs each require their own
current-source completion and publication records.

## Android account-root integration

The account-root adapter is now in the main sources. JNI dispatch is 126 lines;
`RootOperations` and shared `RetiredOperations` are 36 and 51 lines. The public
controller carries typed immutable approvals and delegates persistent decisions
to the existing native owner. Standalone retired-owner signer erasure consumes
that owner; controller cleanup preserves the active successor until controller
close. Neither the code split nor these line counts establish a performance gain.

The [root lifecycle](../research/sdk-alpha1/evidence/20261012-android-root/README.md)
and [noncommit/cancellation](../research/sdk-alpha1/evidence/20261012-android-root-controls/README.md)
checkpoints cover 724 host calls and 362 ART calls, with 124/62 actual cuts.
All 69 main library/JNI inputs match the accepted AAR. The normal qualifier now
requires all five routes in the exact 30-test catalog and rechecks original
journals, reports, successor traffic, expected cuts and diagnostics. Historical
24/25/29-test catalogs are accepted only when explicitly selected for their old
archives. The [combined current-source qualification](../research/sdk-alpha1/evidence/20261012-android-root-integrated/README.md)
now passes 4,294 Debug/Release Java calls. All 15,965 archive member hashes,
20 root exports, four retirement exports and 44 roster exports were reread after
terminal completion. The existing single-phone AAR acceptance remains passed.

## Android retirement adapter

The isolated [Android retirement qualification](../research/sdk-alpha1/evidence/20261012-android-retirement/README.md)
adds a cleanup-only owner rather than more operational enrollment dispatch. The
Java owner is 76 lines and JNI adapter 150 lines; typed immutable report and
inventory values handle framing separately. It delegates authorization and
persistent state changes to the existing native engine. Output allocation precedes
persistent mutation; complete report loading authenticates the original before
allocating its bounded Java representation. The tested private-MAC and receipt-purpose
refusals remain native. Debug/Release host calls and the installed ART consumer pass,
including actual process interruption. This improves responsibility boundaries;
no speedup or reduction of security work is claimed. The adapter and replacement
consumer are now in the main sources. All 60 library/JNI inputs match the physically
accepted AAR. The shared qualifier adds the exact 25th test, checks original and
successor process outcomes, and rereads its public export. The
[complete integrated qualification](../research/sdk-alpha1/evidence/20261012-android-retirement-integrated/README.md)
passes 3,570 Java processes under Debug/Release, including 128 replacement/retirement
calls and twelve process cuts. All 13,407 captured member hashes and exported
retirement/roster records were reread after terminal completion.

The [Android-created successor extension](../research/sdk-alpha1/evidence/20261012-android-replacement/README.md)
reuses the existing configuration, enrollment and peer APIs. Its first same-counterparty
connection correctly fails with Checkpoint 105 until the test consumer explicitly
admits the independently approved roster. The corrected host and ART routes preserve
that requirement. Test publication now takes an explicit revision to generate
separate prekey identifiers for the successor's fresh bootstrap; revision 2 preserves
the original helper's identifiers and manifest version. No library or native engine
change is needed for this extension.

The package reader checks the signed report body's framing and purpose; it cannot
authenticate a modified signature or secret MAC. Its negative controls therefore
change original bindings, report bodies, process outcomes and counterparty effects.
Native executed refusals cover receipt-purpose misuse and private report-MAC
admission; signature verification also remains native. Historical roster captures retain an explicitly named 24-test catalog;
current qualification requires the complete 25-test catalog and cannot use that
historical census by default. The process driver now uses an ordered prefix table
instead of an expanding nested conditional, preserving dispatch order and native
failure behavior.

## Current C/C++ alert review

The [four-result review](../research/sdk-alpha1/evidence/20261012-codeql-cpp-review/DISPOSITIONS.json)
covers the complete C/C++ analysis `1934170308`. Its PR merge tree equals
`7c4d26fa`; all eight inspected source files match that commit. Three path reports
refer to the explicit fault-injection consumer and separately loaded sync probe.
The harness removes inherited test/loader settings, supplies owned target and
receipt paths, and the probe checks file shape and opens without following the
final symlink. These are local operator-selected test inputs, not remote or
privileged SDK requests; this does not claim general filesystem confinement.

The fourth report concerns overwriting a public session identifier and peer
configuration before `finish_open`, to expose borrowed-input defects. It is not
private-key erasure. Inspection of the retained macOS arm64 Release client finds
the buffer overwrites between preparation and finish; other compiler outputs are
not inferred from this binary. The capture retains all four supplied data flows,
source files, release assembly, symbol mapping and hashes. This static review
adds no runtime rerun, query suppression, remote dismissal or resolution of the
remaining language alerts.


## Explicit policy authority for local roster refresh

Source `b8372b1b` closes a binding gap: native Rust already allowed roster refresh
after policy adoption, but the C entry always loaded the original policy. The old
entry retains that behavior; the new selector uses the existing current-target
admission and never falls back. Both routes share the existing durable operation.
A separately selected policy does not itself grant renewal authority. Swift and
Kotlin preserve their original methods and add explicit overloads. The
[local qualification](../research/sdk-alpha1/evidence/20261012-local-policy-roster/CHECKS.json)
covers actual old-policy expiry, missing selection, bad signatures, cancellation,
staging before activation and original-message recovery. Runtime and signature
verification are preserved; no performance improvement is claimed from this
interface change. Full Android integration and the new installed Swift/Kotlin
lifecycle route remain separate work.

## Android independent-policy adapter and shared fixture review

Source `b8c8226c` adds explicit Java values and big-endian JNI framing for the
existing native independent-policy contract. The 33 KiB request is heap allocated,
and Java/C result allocation precedes operations that may mutate or transfer an
owner. Native admission still checks the independently selected target, original
request, root approvals and required registry. The prior helper accepted at most
16 fields while policy staging needs 17; an actual JNI failure led to one shared
bounded capacity and a compile-time shape check. The
[retained qualification](../research/sdk-alpha1/evidence/20261012-android-policy-renewal/CHECKS.json)
includes the failing and passing boundary runs, 234 ART calls and 1,482 host Java
calls, with malformed-input and original-operation checks.

The policy JNI dispatcher is 164 lines and its codec 81; the Java enrollment
facade is 194 lines at this source. Shared receiver-policy setup is 254 lines,
while the expiry-specific caller is 62. This separates public encoding, native
operations and test timing, and reuses receiver setup across C and Android tests.
The existing C first-configuration flows pass after extraction. These changes
reduce duplicated review work; line counts alone establish no runtime speedup.
No end-to-end performance claim is added.

The public export list originally named a file the C target-creation command does
not emit. A copy-and-reverify regression fails on that list and passes after the
correction; the complete real ART export is reread. Host recovery is limited to
successful commands with exact identities and unchanged source/tool/package
bytes. It neither treats the failed export as success nor substitutes a prior
result for a failed runtime command. These observations do not dispose existing
CodeQL alerts or qualify untested lifecycle combinations.

## Retained CodeQL inventories and scoped reviews

The [SDK policy-value review](../research/sdk-alpha1/evidence/20261015-sdk-policy-codeql-review/README.md)
checks alerts 700/537 against analysis 1930866657 and current `abc731a1` source.
All eight supplied flows and seven named sink occurrences are retained. The
reported boolean and fully overwritten public policy metadata do not supply the
independent journal-key or bootstrap-nonce fields at those sinks. Five existing
replay/authentication/revocation/entropy tests pass with the macOS feature set.
Changed source files and the limited disposition scope are explicit; no remote
alert, product implementation or aggregate security gate was changed.

The [policy-receipt review](../research/sdk-alpha1/evidence/20261010-policy-receipt-codeql/DISPOSITIONS.json)
disposes three specific hard-coded-value reports (indices 741, 742 and 746) from
the 832-result Rust analysis at `e0e1dee0`. Their sources are completion booleans
and a derived receipt-phase comparison. The twelve supplied flows pass through
service/context owners, but neither named cipher-key sink uses those values:
both borrow the original `JournalKey`. The completion result gates continuation;
it never constructs or replaces key bytes. All thirteen flow source files are
byte-identical at the analyzed commit and `69d6d4bb`. The capture retains the raw
selected results, every supplied flow and the complete inspected source files.
This is a static disposition of these three reports, without a new runtime test,
remote dismissal, query suppression or passing aggregate security claim. Other
results and earlier review batches retain their separate identities and status.

The [b1006eb3 inventory](../research/sdk-alpha1/evidence/20261009-codeql-b1006eb3-inventory/README.md)
retains successful Rust analysis/quality/upload and a hash-verified diagnostic
download. The aggregate check fails with 1,617 reported new alerts; the PR has
1,626 open alerts and the raw Rust SARIF has 819 results. This checkpoint adds no
dispositions. The earlier nine-result review below is tied to its separate
809-result analysis and is not automatically applied to this new inventory.

The [67e1a5b0 inventory](../research/sdk-alpha1/evidence/20261008-codeql-67e1a5-inventory/README.md)
records successful Rust analysis/quality/upload but a failed aggregate security
check: 1,607 new PR alerts, 1,616 total open PR alerts and 809 raw Rust SARIF
results. These counts have different scopes. The complete inventory and source
identity are retained; this checkpoint completes no new dispositions. Earlier
scoped conclusions below remain tied to their original analyses.

The [2026-10-09 scoped follow-up](../research/sdk-alpha1/evidence/20261009-codeql-67e1a5-scoped-review/README.md)
completes seven dispositions in that same 809-result analysis: two bounded
benchmark allocations, two boolean branch conditions reported as journal keys,
one public-certificate vector removal reported as logging, and two test-only
metadata projections. The original results, every supplied flow, both named
key sinks and the 13 inspected source files are retained. All 13 comparison-file
hashes still match local `dc1e41f7`; the original analysis and comparison identities
remain explicit. **802 results still lack a completed disposition in this
record.** No runtime test, remote dismissal, query suppression or passing aggregate
security review is claimed.

The [derivation follow-up](../research/sdk-alpha1/evidence/20261009-codeql-derivation-review/README.md)
adds two distinct dispositions from that same SARIF. Result 709 traces a buffer
capacity accumulator to three nonce sinks; the inspected value is never assigned
to those independently generated/restored nonce fields. Result 710 identifies
the intentionally fixed public HKDF domain salt, whose contract assumes
pseudorandom combined-KEM input. Its two existing RFC/framing tests pass on the
current source. These records cover **9 of 809 results; 800 remain without a
completed disposition**. The fixed salt supplies no fresh entropy or peer
authentication, and these local results do not close the aggregate security gate.

## 2026-10-08 scoped CodeQL follow-up

The [source-bound SARIF review](../research/sdk-alpha1/evidence/20261008-codeql-scoped-triage/README.md)
records six specific dispositions and an initially partial multi-sink result
from the successful `1ca9ba6b` analysis. The actual PR merge tree matches that
head; 22 inspected files also match `5a9f335b`. The subsequent
[key-initialization review](../research/sdk-alpha1/evidence/20261008-codeql-key-initialization/README.md)
checks all 23 named sinks of result 695, including producer, persisted-key and
erased-state paths. Its 21 source files match `db9cac63` byte for byte. The
buffers are filled before these cryptographic uses; the reported initial zero
value is not a hard-coded operational key. Of that original 780-result analysis,
773 still lack a completed disposition. These counts do not apply automatically
to newer analyses. No remote dismissal, query suppression or cryptographic
parameter change was made. The independently discovered scanner
read-budget defect has a separate tested repair; it does not close filesystem
confinement or the broader security review.

## Original installation recovery checkpoint

Frozen source archive
`f8681b0cca762fcb99eb95aa091a09016e0290eab9dffe2c94d7deda7cc4c860`
adds a cleanup-only installation entry. `InstallationRecovery` opens existing
Active configuration and an existing index, checking the independently retained
key commitment and exact path binding. Discovery IDs do not authenticate a
session. Selecting one authenticates its original archive MAC and checks journal
and device ownership. Required protection additionally matches the original
policy digest and witness binding before the existing restricted journal opens.
No current policy, device credential or operational context is reconstructed.

`InstalledSessionRecovery` holds the cleanup journal, index and installation in
that drop order. It exposes only the existing closure/catalogue engines. Creating,
missing configuration, wrong key/path/owner, archive forgery and missing journals
cannot create replacement state. A separately retained archive is an explicit
input for lost-row recovery; it cannot overwrite a conflicting index record.
Required witness and original signer admission remain mandatory, and request or
reply loss returns no recovery owner. Trust in independent configuration and the
local-only profile's rollback limitation are unchanged. Local-only archives do
not carry a signed-policy digest; their cleanup scope is authenticated by the
original key, journal, device owner and original session binding.

The public integration uses three actual post-revocation processes: freeze and
durably record the complete report, exit before acknowledgement; reopen and match
that exact report before acknowledgement/index retirement; then independently
authenticate the retained archive and confirm the terminal journal state. A
competing process checks all three leases. Separate native cases retain an actual
unconfirmed outbox in the report and exercise catalogue restoration and original
witness failures. This internal boundary review does not qualify foreign packages,
authority renewal, anti-rollback configuration or physical power-loss behavior.

## Public native service consumer checkpoint

The native external-consumer change is reviewed against source archive
`b989b629f6b81e124bf1b81000c04d43bbea2c938a14e9de75566f82bcafe417`.
`BootstrapContext::device(role)` and `policy()` borrow existing verified objects;
they create no identity, policy owner or permission. Installation still checks
the selected local device against its retained binding. The external consumer
checks both device projections, policy pointer identity, wrong-role refusal and
closed-owner propagation. The additive host-store `PrivateFileError` error traits
preserve the original error type and do not alter filesystem admission.

`tests/owned_connection.rs` provisions actual persistent SDK policy stores and
original installations. Peer processes load their own encrypted signing owner;
remote private signing keys are not part of their configuration. The application
record includes session, message ID and plaintext. Fresh records reserve their
private filename and sync bytes; duplicate reconciliation checks exact bytes and
syncs the same file and pinned directory before success. Partial or conflicting
records fail instead of repeating an external effect. This sink's only effect is
the record itself; other host transactions need their own reconciliation contract.

An actual receiver exits after application fsync and before consumption ACK.
Sender restart retains and retries the original committed message ID. Separate
bounded processes check all eight store leases; signed persistent SDK revocation
closes cached admission and refuses stale-policy restart. A discovered reference
startup race left an empty ready file observable before the address write.
Readiness now publishes a fully written, synced temporary file without replacing
an existing marker. The original failed log and empty-file evidence are retained.
This is a native integration/internal review, not independent cryptographic
analysis, installed foreign bindings or cross-host qualification.

## Native installation ownership checkpoint

The separate native installation change is reviewed against frozen source archive
`6812fe42a9498e417c5d02009c17d509a9ea93257b0d4f93d4ceaf4e0a1326d1`, not the earlier
product checkpoint named above. `installation.rs` reuses the private-file,
exclusive redb, journal and archive-index implementations. It creates no new
primitive or transport path and remains outside the published SDK dependency graph.

- Provisioning commits the independent journal identity and original key commitment,
  storage owner, policy, witness and normalized path bindings before child creation.
  The shared file admission synchronizes the reserved name through its pinned parent
  before initialization; unknown callback results preserve the file.
- Only Creating can prepare absent initial children. Existing children must prove
  exact empty genesis, including the original required protection. Activation opens
  existing children and commits Active before returning the service; it repeats
  current policy and original-witness checks after that commit. An uncertain commit
  or post-commit refusal returns no service but can leave Active persisted.
- Active restart cannot create children. Tests first commit an actual initial
  outbox, remove each child in turn, observe refusal without replacement, and
  recover the exact outbox only after restoring the original file.
- The service retains the configuration lease with both child owners. Child fields
  drop before the installation field. Bounded contender processes check exclusion
  at real process-cut boundaries; activation sync faults are measured before owner
  destruction, separately from database-close synchronization.
- Configuration is trusted host state outside journal backups. It is neither an
  authenticated remote directory nor a rollback witness. The host must choose its
  authoritative path and must not use direct low-level provisioning or an alternate
  path as recovery. Simultaneous rollback of configuration and journal is outside
  the local-only guarantee. Required-witness checks preserve their original model.

This review covers initialization order, binding and owner/error propagation. It
does not complete protocol security analysis, installed language integration,
device/root replacement or physical power-loss qualification. Source-bound executed
results are recorded in the release ledger and retained installation cohort.

## Owned runtime and C boundary

| Contract | Inspected implementation | Observation |
| --- | --- | --- |
| Runtime configuration must originate from signature/root/state verification | `crates/q-periapt-sdk/src/lib.rs`, `Runtime::from_signed_policy` | Lengths and limits are checked before signed monotonic policy loading. Only the explicitly authenticated absence of a supported suite becomes a disabled runtime; other resolution errors return `PolicyDenied`. No SDK runtime constructor takes a serialized 40-byte decision. |
| Closing between admission checks must release its budget | `State::begin_control`, `Operation::drop`, `Runtime::generate_with` | The operation lease is constructed immediately after reservation and before the second open check. Error/unwind releases the counter. The key lease is likewise established before entropy acquisition and backend preparation. |
| Handles must not wrap or expose unpublished owners | `crates/q-periapt-ffi/src/sdk/registry.rs`, `Registry::reserve`, `Reservation::publish` | IDs use checked increment. Reserved slots remain pending; publication rechecks the live runtime parent. A dropped unpublished reservation removes only its matching pending ID and drops the object after releasing the table lock. |
| Poisoned state must not become usable state | `Object::close`, `Registry::lock`, `Reservation::drop` | Normal acquisition returns `ERR_INTERNAL` on poison. Recovery of the inner value is confined to disposal; the poison flag remains. Key/secret cleanup reports the internal error. |
| Failure must not publish partial C outputs | `crates/q-periapt-ffi/src/sdk.rs`, `execute_with_admission`, `OutputGuard` | Bounds/null/alias checks precede initialization. The output guard commits only on `Ok`; operation errors and caught panics leave its cleanup armed. Public C pointer validity remains the caller's memory contract. |
| Policy activation must have one winner and remain possible at capacity | `crates/q-periapt-sdk/src/policy_update.rs`, `PolicyUpdate::activate_after_persist`; registry activation | Preparation verifies a strictly newer policy using the pinned root and trusted state. Activation uses the previous runtime's atomic close as its admission boundary, with resources reserved before persistence. The raw runtime API's documented host compare/persist obligation is distinct from activation itself. |

Relevant regression names in `crates/q-periapt-ffi/src/sdk/tests.rs` include
`bounds_aliases_and_panics_do_not_publish_success_fragments`,
`unpublished_reservations_are_bounded_and_revocation_prevents_late_publication`,
and `purpose_key_handles_enforce_shapes_type_separation_and_runtime_revocation`.
The Apple workload also exercises actual owner calls, pairwise named-purpose
separation, signed revocation, quota recovery, pre-cancellation and concurrent
asynchronous decapsulation. Its policy-update slot is in-memory; durable-store
review uses the separate host-store implementation and its process tests.

## Durable host policy storage

`crates/q-periapt-host-store/src/policy.rs` opens a descriptor-backed
`FileBackend`, holds its exclusive lifetime lock, and re-reads the same inode's
metadata after lock acquisition. `replace_policy` compares the expected signed
state inside the write transaction, commits policy/signature/root/state together
with immediate durability and two-phase commit, then activates the replacement.
Storage, uncertain commit and post-commit activation failures close the store;
dropping its active state closes retained runtime aliases. `open_configured`
reconciles the application's configured signed policy before returning a runtime.

`filesystem.rs` uses descriptor-relative private-file admission. An unclean redb
image without the two-phase flag is refused before recovery. This is tied to the
documented redb 2.6 format and does not provide a hardware rollback counter.
The existing 15 host-store tests pass on macOS with
`cargo test --locked --offline -p q-periapt-host-store`. They include real commit
failure, persisted activation failure, a competing process lock and a committed
revocation surviving a child process exit that bypasses Rust cleanup. These
observations cover the implemented macOS/Linux store's checked paths; Android
and iOS durable application storage are separate integration responsibilities.

The following product paths were inspected at `99fb979`. Their bytes match
`0e2a670`; the runtime-harness changes have separate validation. These findings
cover the named boundaries and do not imply unrun target execution.

## Foreign asynchronous ownership

- Swift `runOwnedOperation` checks cancellation before dispatch, before native
  work and after its result. The parent awaits the detached worker. Captured
  owners remain retained until the call finishes; cancellation discards result
  wrappers, whose `OwnedHandle.deinit` closes the native handle. `OwnedHandle.use`
  extends both wrapper and parent lifetime through native calls.
- JVM `submitOwned` uses the atomic `CompletableFuture.complete` result. If the
  consumer has already cancelled, the worker closes its undelivered owner.
  `finally` cleans the captured input; failures that cannot be delivered to a
  cancelled future are logged. Native work is not interrupted.
- Android `OwnedTask` serializes `cancel` and result publication, forces
  `cancel(false)` for native work, closes an undelivered result and logs disposal
  failure. Its one-winner `started` guard prevents repeated `run` calls from
  erasing input still used by the admitted worker. The supplied executor retains
  responsibility for bounded queues and execution. Input snapshots are bounded
  before cloning.
- The existing tests `testCancellationDiscardsCompletedNativeOwnerAndReturnsQuota`
  and `cancellationDisposesUndeliveredNativeOwnerAndReturnsQuota` stop workers
  after native generation and before publication; they check cancellation and
  quota recovery. They do not claim forced interruption inside a primitive.

## Transcript and secret storage

- `combine_policy_bound` feeds the same ordered, eight-byte big-endian
  length-prefixed fields as `encode_policy_bound_context`. It emits the outer
  context length before the domain, policy digest and caller context, with
  checked bounded lengths. No field is replaced by a shorter digest.
- `StreamingSha3_256Xof` uses the pinned RustCrypto core and padding. The wrapper
  wipes the complete residual block on drop; `sha3` has its `zeroize` feature.
  Compiler and provider internal copies remain outside owner-level erasure.
- `PreparedMlKem768Key` borrows the paired public field at the fixed expanded-key
  offset, checks generated public output, uses checked/PCT expert import and
  retains native expanded-key validation for every decapsulation.
- Purpose derivation binds the suite, ContextBound profile, trusted policy state,
  root digest, global direction/purpose, protocol label, context and output
  length. The returned PRK is explicitly wiped; HMAC/SHA-256 zeroize features
  are enabled. Export remains an explicit caller-owned copy.

## Reference connection authentication and failure

- `standard::provider` offers only TLS 1.3 suites and X25519MLKEM768. Client and
  server require trusted certificates, disable resumption/early data, and create
  fresh handshakes. The reference engine additionally checks full handshake,
  negotiated group, ALPN and exact peer certificate digest.
- Before application readiness, both roles check policy/root state, application
  context and ordered peer identities against a TLS exporter binding. The
  exporter value uses constant-time equality; confirmation frame types are
  role-specific. The stored binding is dropped after confirmation.
- `Live::check` enforces the absolute current phase deadline and runtime state.
  `Connection::finish` closes on wire/protocol/state failures; failed encrypted
  output is cleared. Framing rejects malformed lengths/sequence/replayed
  confirmations. EOF cannot become an empty successful message.
- Existing connection tests cover missing confirmation/ALPN, cross-session
  exporter replay, exact leaf pinning, fragmentation/reconnect, independent
  policy/context mismatches, capacity, revocation, deadlines and EOF. Actual
  Swift/macOS-to-Rust/Linux execution still requires its selected endpoints.

## Product WASM boundary

The product is `q-periapt-sdk-wasm`; the separate `q-periapt-wasm` crate retains
its existing expert/KAT contract. The product constructor checks original JS
numeric limit types and bounded `Uint8Array` lengths before copying into linear
memory, then calls the shared signed-policy constructor. The SDK enables the
`getrandom` WASM JS backend; entropy failure remains an error. The default web
entry point exports owner APIs, while private transfer has an explicit expert
entry point. Initialization retains a rejected promise after failure. Host policy
persistence, same-realm trust and exported copies retain their documented scope.

## Release cohort and installation

The existing SDK package classifier validates twelve publishable Rust crates
and their production dependency order. Inspecting actual offline Cargo metadata
confirms that the historical ten-crate 0.1.5 uploader lacks `q-periapt-sdk` and
`q-periapt-host-store`; its old order also places `q-periapt-ffi` before its new
`q-periapt-rustls` dependency. That uploader must retain its historical contract.

The SDK package producer already has the required dependency-safe order:

1. `q-periapt-mlkem-native-sys`
2. `q-periapt-core`
3. `q-periapt-kem`
4. `q-periapt-sig`
5. `q-periapt-backends`
6. `q-periapt-policy`
7. `q-periapt-sdk`
8. `q-periapt-host-store`
9. `q-periapt-rustls`
10. `q-periapt-ffi`
11. `q-periapt-wasm`
12. `q-periapt-cli`

The active SDK producers and consumers now select `0.2.0` and `sdk-020`.
This coordinated transition includes exact internal dependencies, archive names,
installed consumers, C contract metadata and the native CBOM profile. Its
source/package qualification and release procedure remain required; the frozen
0.1.5 publisher order cannot publish the twelve-crate cohort.

The SDK now has a separate coordinator and receipt schema for this order.
It shares the existing persistent lock, intent/outcome journal, exact API+sparse
observations and explicit unknown-outcome retry mechanism. Inspection covers
source/report/archive resampling after lock acquisition, complete source-input
maps, exact internal dependency pins and rejection of mixed release receipts.
Source `57334d4` passes 2,311 complete artifact tests and its real hosted package
consumer and coordinator dry-run. No registry upload is part of that check.

The uploader's directory transition has a retained real-filesystem counterexample:
replacing the selected parent previously redirected the output. The repair pins
the private directory descriptor, uses the shared no-replace writer and checks
bytes plus inode before enabling execution. At `a07789f`, CLI output authority
comes from a closed profile and the selected report digest. Its 214 affected
tests pass, the real twelve-crate hosted uploader is materialized, and the
Python scan removes the eleven preceding path warnings without new alerts.
The remaining 41 IDs/rules and thirteen location-file blobs match `10de0c7`;
these existing dispositions retain their prior scope.

## Python input-flow assessment and output admission (2026-09-29)

CodeQL check `109631309472` on `fb98db1c` reports 36 Python path/command
annotations. The retained Python SARIF is analysis `1862706844`, merge
`b1ab7aba235cc8feb808706fb786fea62d43d96e`. All thirteen files on those
reported source-to-sink flows have identical Git blobs at `a9fcf139`; this
comparison does not equate all branch alerts or languages with this snapshot.
The earlier internal dispositions above already identified operator-controlled
harness inputs. The current assessment records the actual flows rather than
relying only on stable alert counts.

| Alert IDs | Reported boundary | Source-specific assessment |
| --- | --- | --- |
| 467, 468 | Android/JVM JDK path checks | Local `JAVA_HOME` read from the invoking environment; no package or network value is the reported source. These commands require a caller-selected trusted JDK. |
| 439 | Shared process launch | Reported callers select JDK/Gradle through environment/CLI and LLVM tooling through the Apple CLI. The helper uses an argv sequence and `shell=False`; it bounds execution, not the caller's authority to select an executable. It must not be exposed as a service accepting untrusted commands. |
| 485–492 | Reference connection files | Local CLI selects binaries and output; `run_boundary` resolves and exclusively creates the output, freezes selected executables and records hashes. Peer protocol messages do not select these paths. This does not sandbox the selected binaries. |
| 493–501 | Installed connection files/output | Local CLI selects pinned archives, report, cache and output. Archive intake uses the existing strict extractor; the output destination is resolved and confined under `target`. Current helper behavior is exercised below. |
| 471, 482, 502–506 | OpenSSL/reference file paths | Sources are local connection CLI arguments. The harness uses resolved/exclusive output and fixed child names; executable identity reads use the bounded no-follow snapshot reader. The operator selects the root, not an HTTP or protocol field. |
| 476, 483 | OpenSSL/reference processes | Fixed command structures contain explicitly selected local tools and fixture paths. Calls use argument lists without a shell. CLI tool selection remains trusted configuration; an arbitrary tool path is intentionally not treated as authenticated package data. |
| 477, 478 | JNI contract compiler inspection | Test-only `JAVA_HOME` selects `javac`/`javap`; fixed flags, fixed source discovery and a disposable compilation directory. It is not a remotely invocable compile API. |
| 472 | Third-party license cleanup | CLI selects the package root. Cleanup names are fixed `THIRD_PARTY/rust[.staging]`; package name/version and license basenames are validated before construction. Cleanup still requires exclusive control of that selected workspace. |
| 473, 474 | WASM runtime identity reads | CLI explicitly selects Node and npm; resolved paths are read through bounded no-follow snapshots and compared after consumption. Archive contents do not select those executables in the reported flow. |
| 484 | Windows static-copy output | Local CLI selects the output; exclusive `xb` creation prevents replacing an existing final entry. This is an operator filesystem operation, not a confined service endpoint. |
| 581 | SPQR variant inventory | Local experiment CLI selects the tree; recorded entries have symlink rejection, bounded snapshots/count/size and retained preparation identity. This is isolated research tooling, not a product receive path. |

These are internal dispositions of the named reported flows under a trusted
local-operator/workspace model, not proof that every caller of those helpers is
safe. No alert has been suppressed or dismissed. They do not assess the whole
223-result Python analysis, later Rust results, missing configurations or the
latest source. Hosted aggregate status and complete release review remain open.

The same inspection found a real adjacent Android output-admission defect:
`Path.absolute()` followed by lexical `is_relative_to(ROOT / "target")` admitted
both `target/../escaped` and `target/redirect/escaped` when `redirect` was a
symlink to an outside directory. Executing the original admission and mkdir
nodes in disposable directories writes actual marker bytes outside the intended
tree. This is an operator-supplied-path confinement violation; the experiment
does not claim a remote exploit or execute a complete Android package build.

Android packaging and the installed connection now share
`evidence_io.fresh_output_directory`. It returns the actual resolved destination,
requires a canonical boundary, rejects final symlinks/existing output/escapes,
and uses `lstat` so a filesystem error cannot masquerade as absence. Tests caught
the non-strict resolver preserving a symlink loop while `exists()` returned
false; both that loop and a non-directory parent now fail explicitly. This is
read-only admission, not a held directory capability. The caller must own the
workspace throughout external-tool execution; hostile concurrent ancestor
replacement is not claimed to be prevented by a returned `Path`.

The old Android code fails three admission regression subcases. The fixed
Android, installed-connection and evidence-I/O modules pass **47 tests** with
Python warnings treated as errors and no skips. The retained old/new filesystem
probe has two old escapes, two new rejections with no output, and valid writes
inside the target on both versions. Three real CLI calls additionally distinguish
invalid destination rejection from the subsequent invalid-pin check, without
creating output or invoking build tools. No primitive, SDK ABI, journal or wire
contract changes. These checks do not replace full Android packaging/device
execution or the preceding native Continuity qualification.

The `f151c136` Windows 2022 and Windows jobs in run `36637764476` subsequently
failed the existing symlink-loop/non-directory-parent checks. The helper returned
only through its `FileNotFoundError` branch: those invalid child lookups could
therefore be mistaken for a valid missing output on Windows. The repair walks
back to an existing parent and requires positive ordinary-directory metadata;
symlinks, Windows reparse points and non-directories are refused. It still creates
nothing and retains the exclusive-workspace assumption. A portable regression
models that reported missing-child result while reading the real parent metadata:
the old helper fails both subcases, and the repaired three affected modules pass
**48 tests** with warnings as errors. This local error-mapping regression does not
claim native Windows execution; exact-head Windows CI remains pending. The prior
hosted failures and their six existing platform skips remain in the raw record;
no new skip or suppression is introduced.

## Validation and remaining review

The clean source passes 2,268 artifact tests in 453.901 seconds without skips,
with its pre/post source gate and the 43-export ABI 2 contract check. The actual
host workload, iOS executable linkage and unsigned app build pass locally. The
new host/iOS CI step also passes at run `36345633624`, artifact `10940517353`
(SHA-256 `ce567e45fd0e4ecf771735a898ad5b332823d2c7d97089ee6ef98a1de0b9e1df`).
This artifact contains host/build logs; device execution has its own capture.

The same source completes all 36 CI jobs in run `36345633624` and all six
CodeQL analyses in run `36345633631`. Its PR merge
`06db6468429b8097f2af0bb9087b49e0e2b55962` has the same tree as the inspected
source. The 41 open alerts retain the preceding IDs and rules; all thirteen
files containing their reported locations have unchanged Git blobs. Existing
internal dispositions therefore retain their source scope. No alert is
dismissed or suppressed, and analysis completion alone is not a security proof.

The named ownership, persistence, asynchronous disposal, transcript/erasure,
WASM and reference-authentication paths now have internal inspection records.
The completed `99fb979` analysis retains the same 41 alert IDs/rules. Twelve of
thirteen location files are unchanged; the three path findings in the changed
AGP consumer were rechecked against its caller-selected directory, fixed bundle
names, bounded readers and exact closure. The new runtime selector does not
construct filesystem paths. Later harness changes still require their own
source-specific analysis. Platform execution, controlled performance and the
coordinated release transaction remain in the
[readiness ledger](SDK_0_2_RELEASE_READINESS.md).


### Archived session cleanup boundary (2026-09-30)

The unpublished native QPCSCA01 archive is authenticated under a dedicated
HKDF-derived journal-wrapping subkey. It binds the original journal, storage owner,
local/peer account, peer device/generation, context/session/role, storage protection
and exact signing-key binding. Preparation takes the retained verified context but
can precede message activation, allowing the host to fsync its archive before that
transaction. Archive parsing alone does not produce any verified authority.

The restricted opener checks MAC and independently expected journal ID before I/O;
then it holds the normal exclusive lease, verifies the existing authenticated image
or original sealed activation target, and reconciles only saved write-intent bytes.
It exposes only closure status, freeze/loss report, terminal acknowledgement and
owner shutdown. It shares the original closure engine and cannot return a live
DeviceJournal or BootstrapContext. Required-witness attachment compares the original
pin and signing key, with the existing subject/current-head/advance protocol. Witness
enrollment expiry still rejects new advancement; no local fallback is introduced.

Public archive fields reveal metadata linkage. Wrapping-key disclosure, historical
image rollback in the local-only profile, host archive/index durability, aggregate
recipient-set archive recovery and witness renewal remain separate assumptions or
integration work. No erased private session data is recovered from the archive.
The new path changes no v20 disk grammar, wire KDF, KAT or published ABI.


### Native connection archive persistence (2026-09-30)

The native Actor now owns both the device journal lease and its separate bounded
SessionArchiveStore lease. Index provisioning/opening reuses the protected database
capability and shared immediate/two-phase transaction helper. The index holds public
MAC-bearing records and no wrapping key. Header/grammar/index scope admission is
separate from archive MAC authentication by the actual journal owner.

The initiator commits its exact archive before sending the final bootstrap flight;
the responder commits its archive before message activation/READY. Both recheck
cancellation/deadline/authority afterward. Unknown index commits close the index
owner and require exact readback/retry; no index error creates a new session ID or
refunds crypto work. Application send/receive additionally require the original
scope/MAC before send reservation or inbox mutation. This is an immutable local
prerequisite, not a new two-database rollback scheme or proof of remote filesystem
compliance. An older index can block availability but cannot reset the protected
journal. No automatic reset, removal, replacement or silent network retry is added.

The native complete path now includes context-free cleanup processes using the
actual indexes. Other bindings/service adapters, catalogue lifecycle, missing archive
restoration, witness renewal and initial-bootstrap cancellation remain explicit work.


### Journal creation identity and enrollment recovery (2026-09-30)

The observed pre-return process cut shows why an ID generated only inside creation
cannot serve as independently retained recovery input. Both native provisioning
entry points now require a public identity retained before the call. Existing open
interfaces and v21 encrypted grammar are unchanged. Missing/partial creation is
refused, with no implicit replacement of a potentially active lineage.

`recover_anchor_genesis` holds the original database lease, authenticates the full
image under the original key/owner and refuses any pending journal intent. It checks
the independently expected ID, local account, exact policy and witness, fence 1,
revision 1 and original roster genesis. The result contains public enrollment
metadata, no DeviceJournal or signing/runtime capability. The original witness
still controls enrollment and fresh admission. redb may perform its own storage
recovery on open; this API performs no application-image transition or intent
reconciliation. An old genesis snapshot is not proof of a current witness head.

Process-cut tests cover local creation before/after commit and required creation
after commit, with bounded competing processes. Exact recovery performs actual
bootstrap/prekey work; an authenticated pending-intent fixture remains unchanged.
The initial full-suite failures were a test-marker publication race. Atomic marker
publication preserves the assertions and removes the partial-observation window;
the frozen Debug and Release suites then each pass 252 tests.

The wrapping-key follow-up now reconciles an exact single-link file through file
and pinned-parent synchronization before returning an owner. A separate real-process
counterexample exposed shared initializer cleanup: a concurrent opener had already
used the complete key for a durable signing owner when the creator's failure
unlinked the wrapping file. `provision_private_file` now propagates the original
error while preserving admitted state. This fixes the root helper used by both the
native candidate and actual SDK policy/authority stores; no replacement file or
permissive fallback is introduced. Private admission failures before initialization
retain their existing empty-file cleanup.

Targeted tests preserve the same dependent signer across creator failure, seven
process cuts and six before/after sync injections. The actual SDK signed-policy
path also preserves a committed image when the creation result is lost; exact
reopening restores its runtime, and closing the store revokes its key aliases.
An incomplete authority-store image stays refused and exclusive provisioning
cannot replace it. redb may change its own recovery header during a refused open;
the preservation assertion is placed around provisioning, not that independent
engine operation. A failed creation can now leave a reserved path that requires
explicit diagnosis; automatically deleting it would reintroduce the observed race.

Installed owner initialization still must retain creation intent and enforce one
authoritative journal per device lineage. A public ID supplies no rollback
protection, and these tests do not prove hardware power-loss behavior.

The same shared storage behavior is exercised through the actual packaged Rust
SDK on Rust 1.98.1 and 1.90. A bounded child process imposes a real kernel file-size
limit and checks explicit failure, preservation, no replacement and no runtime
from partial storage. The native candidate's 258 Debug/258 Release tests and the
shared SDK suites cover the same frozen Rust source. Installed Continuity owners
and independent endpoint/device qualification remain separate unfinished work.

Package qualification also exposed an audit false green: cargo-audit 0.22.2
reported missing fuzz registry entries on stderr while returning zero and empty
JSON warnings. The original result remains unqualified. A failing acceptance
regression now passes with strict diagnostic rejection; fetching both lockfiles
before auditing supplies the missing entries. The corrected real package run has
empty workspace/fuzz/consumer audit stderr and zero reported advisories/warnings.
This closes incomplete audit acceptance, not every dependency or protocol risk.

The archive catalogue recovery path retains the cleanup owner's restricted
authority. Index IDs are only discovery hints; grammar checks cannot authenticate
their MACs or grant message permissions. Restoration checks the independently
pinned journal, original authenticated session scope and fresh witness head before
reconstructing the original QPCSCA01 bytes. The canonical encoder/HMAC and immutable
retention transaction are shared with normal archive preparation/retention.

Retirement additionally requires `Closed` with the exact acknowledged host report
ID. It refuses open/pending state, another report, aggregate abandonment and changed
index bytes. Absence is an idempotent result only after the same fresh witness
checks and a successful schema-checked index read. Storage errors close the index;
witness failures close the cleanup owner before index mutation. Exact reopen/retry
reconciles unknown commits. No journal tombstone, budget, claim, sequence or slot
is removed or refunded. A separate process readback checks the unchanged terminal
journal digest and retained unknown-delivery outcome.

Index rollback/loss still affects discovery and availability, and the original
archive backup is needed when the index is gone. This adds no hardware erasure,
new anti-rollback anchor or operational context reconstruction. Installed service
initialization, authoritative device lineage and binding integration remain open.

## Lifecycle module size and fanout cost (2026-10-12)

This targeted source inspection uses `deaf34d5`; it is not a full performance
profile. Native enrollment (1,486 lines), credential renewal (1,430 lines) and the
C enrollment adapter (1,123 lines) combine multiple lifecycle responsibilities.
Their length raises review and change-locality costs, but does not itself establish
runtime overhead. In particular, the C adapter already shares the
`witnessed_renewal` boundary across Commit, Close and Reconcile. A split must retain
its historical reconciliation before any fresh-policy admission; duplicating those
branches into independent wrappers would make that security boundary harder to audit.
The renewal codec and its version flags are a reasonable later extraction boundary,
provided encoded bytes, old-state acceptance and invalid-state rejection stay exact.

There is a concrete cost candidate in
`durable/messages/fanout.rs::send_account_message`: each selected recipient gets a
separate zeroizing plaintext vector and associated-data vector, then its complete
state is serialized into the reserved journal image. `resume_account_message`
reloads that image, computes every recipient and persists the aggregate before
releasing output. The direct input copies therefore grow with recipient count and
payload size; their share of total latency, peak memory and storage cost has not
been measured by this inspection. Sharing persisted input is a format/recovery
change, not a harmless removal of `clone()`. Measure those costs under equal
recipient counts and payloads before changing the representation; preserve whole
batch commit, original-intent checks and zeroization. No speedup is claimed here.

## Physical iOS storage and connection integration (2026-10-12)

The offered iPhone exposed a real source gap: publication and ACL adapters did
not admit iOS. Enabling the Apple boundary then exposed Foundation's `/var`
abbreviation and sandbox denial of ancestor directory reads. The integrated fix
uses the raw canonical app-owned path and iOS `O_SEARCH` for intermediate
components. Final directory ownership, mode, ACL, no-follow, no-replace and sync
checks remain in force. The warning-clean Release app passes two fresh identity
routes and eight exact 203 path/mode refusals; the Main host-store suite passes
57 tests and Clippy. Source and device receipts are retained in the
[iOS Main checkpoint](../research/sdk-alpha1/evidence/20261012-ios-main-integrated/README.md).

The [USB connection checkpoint](../research/sdk-alpha1/evidence/20261012-ios-network/README.md)
adds two original-session/message recovery routes across a real iPhone and Mac.
The C receiver exits after the durable effect and before ACK; the iPhone closes,
relaunches and retries the original message. Effect bytes and count remain exact.
Twenty app launches and six TLS exchanges pass; the app is removed afterward.
The USB relay is a bounded qualification transport outside product code, and the
wrappers share the Rust engine. This does not close independent implementation,
iOS witnessed lifecycle, release-package or physical power-loss requirements.

The next [iOS managed witness checkpoint](../research/sdk-alpha1/evidence/20261012-ios-managed-witness/README.md)
uses device-generated authority wrapping keys and registries, not copied host
stores. Four fixed/recoverable and signed TCP/mTLS cases complete 66 launches,
12 peer TLS exchanges and 486 device-witness exchanges. Exact refusals cover
missing/wrong witness, cancellation, bad signed receipt, absent registry and
closed/released registry. Each receiver exits after one effect; exact retry keeps
that effect once. The multi-connection USB harness records 28 refused retries
instead of calling them successful streams. Eight public-capture mutations fail
readback. Signatures remain native execution evidence, not a second crypto engine.
Expiry/renewal, replacement/root, background/Data Protection and package admission
are not closed by this checkpoint.

The subsequent [physical iOS credential checkpoint](../research/sdk-alpha1/evidence/20261012-ios-credential/README.md)
completes 130 app launches under four trust/witness combinations. Real clock
expiry refuses old activation and fresh requests with 104. After the witness
commits once and truncates its response, 218 preserves the unknown result;
historical reconcile/replay does not dispatch another commit. It can read that
original terminal result without a live registry, while fresh activation remains
blocked with 211. Original signing identity, journal, session/message and one
business effect survive the sequence. Twelve capture mutations are refused and
raw iOS execution identity is checked directly. This is same-key credential
renewal, not key replacement or a confidentiality-recovery claim.

The [physical iOS policy checkpoint](../research/sdk-alpha1/evidence/20261012-ios-policy/README.md)
then completes 122 launches under the same four combinations. It waits for real
P0 expiry after the receiver has adopted P1, refuses old activation with 104, and
requires independent account/policy approvals. Tampering returns 102; exact
staging, proposal recovery and Applied reconciliation retain the original
session/message and one effect. Twelve altered captures are rejected. A prior
CoreDevice launch failure (10004, no process identifier before SDK work) remains
in the archive; the retry adds a startup grace before SDK work and still requires
exact receipts, markers and process exit 0. Replacement/root lifecycle,
background/Data Protection and package work remain.


The [physical iOS replacement checkpoint](../research/sdk-alpha1/evidence/20261012-ios-replacement/README.md)
completes 64 calls with four phone-created identities under fixed/recoverable
trust. Six explicit app exits occur before normal owner disposal after report
retention, journal erasure and signer erasure. Run-bound receipts, device exit
77 and host-driver exit 77 are checked; exact reports and logical terminal state
survive reopening. Tampered private report MACs return 208, wrong-purpose erasure
returns 102 and old operational reopening returns 215. The same C counterparty
admits the successor roster, receives its new session, exits after its effect,
and confirms the exact retried message. Both original and successor effects
remain distinct and unchanged. Twelve altered captures are rejected. This keeps
physical erasure, independent implementation and confidentiality-recovery claims
separate; account-root, background/Data Protection and package admission remain.


The subsequent [iPad root checkpoint](../research/sdk-alpha1/evidence/20261012-ipad-root/README.md)
completes all five root routes with 362 Swift calls and 62 on-device process cuts.
Typed public approvals and the unchanged native engine preserve exact proposals,
reports and distinct business effects. Noncommit/cancellation and explicit
controller-close revocation are checked. Ten capture mutations are refused.
Qualification failures were localized rather than suppressed: a local test lease
now owns one close attempt, and a Scene-based app with an explicit host startup
acknowledgement replaces the short command-line entry. CoreDevice 10004 was
observed before SDK dispatch; a separate platform trap named the missing Scene
lifecycle. The earlier opaque exit remains recorded without assigning an
unproved cause. All final calls have exact startup, result and exit evidence.


The [installed iOS binary-package checkpoint](../research/sdk-alpha1/evidence/20261012-ios-binary-package/README.md)
contains the 24 unchanged Swift library files, exact C header, 152-symbol device
and arm64 simulator archives, dependency notices and standard-library licenses.
After extraction, an application builds without manual SDK header/library search
paths and runs the original root route on iPad: 68 calls and twelve process cuts.
This checks package resolution/linkage against physical behavior, rather than
using packaging success as a runtime result. Unused policy-fixture parsing was
removed from the application's helper compilation; it is not a new SDK parser.
All 503 compared compilable source files match main. Normalized manifest/release
producer integration, simulator execution and background/Data Protection remain
separate, as do independent implementation and performance qualification.


### 2026-10-12 iPad Complete-protection checkpoint

The [physical Data Protection capture](../research/sdk-alpha1/evidence/20261012-ios-data-protection/README.md)
uses the already extracted Swift binary candidate. Both fixed and recoverable
trust profiles close their owners before the host applies Complete protection to
40 private-tree entries. During an actual protected-data-unavailable interval,
the public control file returns EPERM and both SDK current-open attempts return
702. After unlock, namespace/file metadata remain unchanged and both profiles
reactivate with the original request, signing ID, journal and next publication
ID. The native issuer verifies both original request signatures independently.
All five launch admissions, terminal exits and receipts pass; 178 archive member
hashes and extracted public records are reread. The run-owned app is removed.

The first trial correctly refused a harness call on an enrollment whose owner
had transferred at activation (code 2); its source and logs are retained. The
successful test reads enrollment metadata before transfer. No SDK behavior was
relaxed. This closes the stated closed-owner lock/unlock storage check; live-owner
memory erasure, in-flight transaction suspension, restart/power-loss behavior and
an automatic host lifecycle manager are not asserted. Simulator execution and
canonical release-pipeline integration remain open, as do the other 0.2.0 gates.


### 2026-10-12 canonical Apple binary-package producer

The [Apple package producer capture](../research/sdk-alpha1/evidence/20261012-apple-package-producer/README.md)
records the new `--with-apple-package` path from admitted C source to an extracted
Swift product with macOS/iOS/device-simulator arm64 slices. It reuses the existing
archive, license and link-map verification machinery. Sixty relevant checks and
a complete local producer invocation pass. Every selected native archive is
bound to the final consumer executable, with cancellation/close probes running
on macOS and an owned iOS 27 simulator. All 686 package files and 120 evidence
members are checked; the simulator is removed.

Distinct native builds yielded identical libraries but varying Xcode slice
inventory order. Canonicalizing only that metadata produces matching archives;
the final full invocation matches the expected SHA-256. Target-specific link
maps fix a real consumer build collision; filesystem alias validation preserves
exact selected-file identity. The CI entry point retains the full parent Rust/C
qualification. Its hosted outcome and physical execution of this exact new ZIP
remain open; the local simulator probe has no full-lifecycle or PCS scope.

### 2026-10-12 canonical Apple package physical lifecycle

The subsequent [physical iPad capture](../research/sdk-alpha1/evidence/20261012-canonical-apple-device/README.md)
closes account-root lifecycle acceptance for that exact canonical ZIP. The
extracted-package Release consumer completes five routes with fixed/recoverable
trust: 362 calls/startup admissions, 62 app exits, 20 receiver exits and 28
on-device identities. Link-map, native-slice, app and package hashes are rechecked.
All 8,203 capture members are hashed and reread; ten altered records are refused.
The app is uninstalled and absence queried. No private device state is exported.
Hosted package CI, live-owner background handling and the remaining product and
research gates stay separate; this does not extend earlier lock/unlock evidence
to the new archive or claim independent implementation/PCS.
