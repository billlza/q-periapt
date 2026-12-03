# Independent commands on one Witness

The candidate raised four-pair Witness throughput over the previous roster candidate by 9.8% and 9.1% in two exclusive Hamilton allocations, and by 8.1% on the Mac. In the direct candidate windows each run confirmed 768 deliveries and handled 16,736 original signed exchanges. Grouping the changed heads into shared durable transactions saved 520, 507 and 765 individual selections respectively. Every one-pair window recorded zero grouped commands. The local protection profile runs without a Witness.

Against released 0.2.0, Hamilton met all four performance gates twice. The Mac met both latency gates. Its local and witnessed throughput ratios were 1.187× and 1.870×. Against maintenance 0.2.1, only local latency on Hamilton reached its target. Each run used fresh enrollments and both members of every comparison were timed. [First Hamilton run](evidence/20261203-mixed-witness/linux/SUMMARY.json) · [Second Hamilton run](evidence/20261203-mixed-witness/linux-repeat/SUMMARY.json) · [Native Mac run](evidence/20261203-mixed-witness/mac/SUMMARY.json)

## Paired results

Latency runs time a 1 KiB application offer through durable confirmation in epoch one. Throughput runs use four independent pairs in a closed loop, including four rekeys per window. Each column of block counts reports the number of paired blocks at the numerical threshold. A pass requires both the pooled threshold and at least seven of the eight blocks. Across the three complete runs the reader reopened 34,560 public receiver effects. The two Linux runs used separate exclusive allocations on the same 128-CPU XFS node. The APFS Mac was a Mac16,5 running macOS 26.7.3 on AC power. Its one-minute host load ranged from 3.70 to 7.18 at workload boundaries. These observations cover those hosts and workloads. Sustained open-loop throughput and p99 have their own sampling requirements. [Registered modes and thresholds](mixed-witness-inputs.json) · [Frozen executable identities](mixed-witness-cohorts.json)

### Required Witness

| Run | Control | Single-pair p50 in ms, control → candidate | p50 ratio | Blocks ≤0.70 | Four-pair confirmations/s, control → candidate | Rate ratio | Blocks ≥2.00 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Hamilton 1 | Previous candidate | 88.12 → 88.90 | 1.009 | 0/8 | 24.61 → 27.01 | 1.098× | 0/8 |
| Hamilton 1 | Maintenance 0.2.1 | 105.22 → 85.97 | 0.817 | 0/8 | 20.75 → 27.05 | 1.303× | 0/8 |
| Hamilton 1 | Public 0.2.0 | 179.57 → 88.07 | 0.490 | 8/8 | 11.91 → 27.02 | 2.268× | 8/8 |
| Hamilton 2 | Previous candidate | 88.21 → 86.64 | 0.982 | 0/8 | 24.74 → 26.99 | 1.091× | 0/8 |
| Hamilton 2 | Maintenance 0.2.1 | 105.89 → 89.34 | 0.844 | 0/8 | 20.80 → 27.20 | 1.307× | 0/8 |
| Hamilton 2 | Public 0.2.0 | 181.32 → 87.55 | 0.483 | 8/8 | 11.88 → 27.25 | 2.294× | 8/8 |
| Mac | Previous candidate | 159.53 → 153.79 | 0.964 | 0/8 | 10.27 → 11.10 | 1.081× | 0/8 |
| Mac | Maintenance 0.2.1 | 150.43 → 150.59 | 1.001 | 0/8 | 10.30 → 11.06 | 1.074× | 0/8 |
| Mac | Public 0.2.0 | 287.21 → 153.06 | 0.533 | 8/8 | 5.90 → 11.03 | 1.870× | 4/8 |

All 16 Hamilton blocks improved over the preceding candidate across the two allocations. The Mac result varied with run order. Against the preceding candidate the four candidate-first ratios were 1.088–1.350×, and the four control-first ratios were 0.954–0.980×. Against public 0.2.0, the four candidate-first blocks reached 2.003–2.131× and the four control-first blocks reached 1.660–1.719×. The pooled Mac estimate covers both orders. The mechanism of this order dependence remains open. [Mac direct comparison and schedule](evidence/20261203-mixed-witness/mac/roster/throughput.zip) · [Mac public-version comparison and schedule](evidence/20261203-mixed-witness/mac/020/throughput.zip)

### Local protection

| Run | Control | Single-pair p50 in ms, control → candidate | p50 ratio | Blocks ≤0.70 | Four-pair confirmations/s, control → candidate | Rate ratio | Blocks ≥2.00 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Hamilton 1 | Previous candidate | 20.06 → 20.11 | 1.002 | 0/8 | 171.89 → 174.52 | 1.015× | 0/8 |
| Hamilton 1 | Maintenance 0.2.1 | 29.88 → 20.12 | 0.673 | 8/8 | 122.08 → 176.71 | 1.448× | 0/8 |
| Hamilton 1 | Public 0.2.0 | 43.56 → 20.14 | 0.462 | 8/8 | 85.24 → 175.70 | 2.061× | 8/8 |
| Hamilton 2 | Previous candidate | 20.18 → 20.23 | 1.003 | 0/8 | 175.43 → 175.25 | 0.999× | 0/8 |
| Hamilton 2 | Maintenance 0.2.1 | 29.78 → 20.08 | 0.674 | 8/8 | 121.34 → 176.08 | 1.451× | 0/8 |
| Hamilton 2 | Public 0.2.0 | 43.48 → 20.04 | 0.461 | 8/8 | 84.93 → 173.39 | 2.042× | 7/8 |
| Mac | Previous candidate | 88.82 → 89.16 | 1.004 | 0/8 | 15.36 → 15.37 | 1.001× | 0/8 |
| Mac | Maintenance 0.2.1 | 86.05 → 82.32 | 0.957 | 0/8 | 15.44 → 15.27 | 0.989× | 0/8 |
| Mac | Public 0.2.0 | 157.15 → 81.99 | 0.522 | 8/8 | 13.04 → 15.48 | 1.187× | 0/8 |

## Remaining handler cost

In the maintenance comparison the new serialized handler used 35.07 and 34.98 ms per confirmed delivery on Hamilton. Its measured cost alone sets ceilings of 28.52 and 28.59 confirmations/s. Twice the corresponding maintenance controls requires 41.50 and 41.61/s, or at most 24.09 and 24.03 ms of serialized work per delivery. Even with perfect overlap elsewhere the handler must shed another 31.3% in both runs. The Mac corresponding lower bound is 18.0%. [Raw-clock budgets and group widths](evidence/20261203-mixed-witness/BUDGET.json)

The separate diagnostic executable measured four fresh Hamilton windows with one, four, four and one pair, totaling 240 persisted effects. The table divides each nonoverlapping parent interval by the number of confirmed deliveries at that concurrency. The signing span includes constructing the receipt, both original signatures and any helper startup and join. The residual covers other dispatcher work.

| Measured handler interval | One pair, ms/confirmation | Four pairs, ms/confirmation | Four-pair share of handler |
| --- | ---: | ---: | ---: |
| Authenticate and decode current image | 1.60 | 3.55 | 10.1% |
| Authorize and verify requests | 11.26 | 9.96 | 28.3% |
| Select durable state | 1.89 | 2.72 | 7.7% |
| Construct and sign original replies | 23.03 | 18.85 | 53.6% |
| Whole handler | 37.90 | 35.19 | 100% |

Reading the image and selecting durable state together took 6.27 ms per four-pair confirmation. Eliminating that entire measured cost would still leave a gap to the approximately 11 ms reduction required on Hamilton. Fresh reply signing accounted for 18.85 ms, the largest interval. The two direct runs contained 12 and 11 four-member groups across 16,736 requests per run. Single- and two-member dispatches processed over three quarters of the requests in both runs. Each original reply binds its own attempt and decision. Separating signing-helper overhead from the two primitive costs at these common widths is the next measurement supported by this profile. [Four diagnostic windows](evidence/20261203-mixed-witness/phases/PHASES.json) · [Clock placement and readback](mixed_witness_phases.py)

## Correctness and replay

Both native toolchains passed formatting, strict release Clippy and seven targeted tests with the original TLS features enabled. The failure cases covered rejection of a mismatched signing key, expiry, duplicate subjects, cancellation before commit, unavailable signing after commit, process death on each side of selection, and injected failures before and after each measured sync. Reopening recovered either both selected heads or both predecessors. Original read-only grouping and single-use receipt checks also passed. A separate Linux run reduced only the child process's soft thread limit to zero on each side of verification. The child observed an actual kernel refusal, verified four original replies while restricted, and recovered both exact heads afterwards. Its parent restored the original limit. The first coordinator looked for a Cargo target kind called `lib`. The package emits `rlib` and `cdylib`, so that job exited before either scenario. The corrected run selected the exact named test executable. [Mac qualification](evidence/20261203-mixed-witness/qualification/mac/QUALIFIED.json) · [Linux qualification](evidence/20261203-mixed-witness/qualification/linux/QUALIFIED.json) · [Kernel refusal readback](evidence/20261203-mixed-witness/qualification/worker-limit/KERNEL_LIMIT.json)

The timed entry point runs the application workload and the signed TCP observer against the patched Continuity engine. At source `25c009c5`, the standalone operator command `q-periapt-continuity-witness serve` still opens the owner and calls `Witness::handle` for one frame. Adoption through that entry point and an installed upgrade to this exact candidate remain separate release work. [Operator command](../../../../research/continuity-reference-app/src/bin/q-periapt-continuity-witness.rs) · [Reference host handler](../../../../research/continuity-reference-app/src/witness/store.rs)

From the repository root, run the following command. It checks result-file hashes, the frozen source and executables, 18 raw measurement archives, receiver records, original and altered-record controls, exact paired decisions, dispatcher costs, and native qualification transcripts. A separate calculation in the reader uses per-message timestamps and service elapsed times to cross-check all 36 decisions. [Offline reader](mixed_witness_replay.py) · [Experiment registrations and scheduler jobs](evidence/20261203-mixed-witness/STUDY.json)

```sh
python3 -B -S research/continuity-persistence-030/service/maintenance/mixed_witness_replay.py
```

## Motivation

The preceding request-scoped roster candidate spent 38.64 and 38.61 ms per confirmed delivery in the serialized Witness handler on Hamilton. Reaching twice the measured 0.2.1 throughput requires that time to fall below about 24 ms even with perfect overlap elsewhere. In the first block of the maintenance comparison, 2,092 signed requests were already arriving in groups of up to four. The preceding dispatcher could share a fresh image and sign replies together only for consecutive reads. [Previous service and time accounting](TRANSPORT_ROSTERS.md)

## Candidate and decision rule

Extend the signed TCP ingress to consider consecutive ordinary Query, Advance and AdmitAuthority frames that have already arrived. A group containing an Advance requires two to four distinct subjects. Pure read groups keep the previous read-only API. A singleton uses the existing individual handler. Both APIs operate on the same exclusively borrowed store. [Engine change](../mixed-witness-commands.patch) · [Ingress and counters](../mixed-witness-ingress.patch)

The store authenticates one current image. It checks retirement, freeze, adoption, the subject and its enrolled verification key using the same code as the individual handler. One scoped helper and the caller verify the original request signatures. The original interpreter then evaluates the commands at the selected time. An ineligible group can return to individual handling only before a durable selection or reply. No failed credential or signature can obtain an authorization through that path.

On distinct subjects these three operations consult shared authority state but can change only their respective entries. Applying them in arrival order to the private image therefore yields the same heads, last commands and individual decisions as that serial order. Each changed head consumes its ordinary store revision. The existing transaction compares the prior authenticated image digest and rechecks cancellation and the earliest deadline before selecting the new image. The receipts bind the original challenges and are signed after selection. When signing cannot start a helper because of thread or memory pressure, the caller signs the selected decisions once. A signing error withholds the replies and closes the store. Recovery reconciles the original commands against their persisted heads. These properties concern this bounded command set and the original single-owner contract.

Compare this candidate with three actual executables on each host, using the previous roster candidate, the selected 0.2.1 maintenance candidate and public 0.2.0. Freeze all three pairs before timing. Use eight counterbalanced blocks in both profiles, one pair for 1 KiB epoch-one offer-to-confirmation latency and four independent pairs with 96 confirmed messages and four rekeys per window. A latency pass requires a pooled ratio at most 0.70 and seven of eight qualifying pairs. A throughput pass requires a pooled ratio at least 2.00 and seven of eight qualifying pairs. Record all six archives, grouped Advance counts, durable selections and original receiver effects on each host. The Linux comparison uses the exclusive 128-CPU XFS node. The Mac uses the native APFS workload and records its power, free space and load at each boundary. [Pinned controls and sources](mixed-witness-inputs.json) · [Runner and independent readback](mixed_witness_service.py)

The qualification tests separately cover scope, expiry, changed and read-only outcomes, single-use receipts, admission cancellation, signer failure after selection, sync errors and two real process kills at the transaction boundary. The initial fixture reused a device owner across journal enrollments and the store rejected it. The corrected fixture enrolls independent account and device keys. It checks every mismatched receipt before consuming the intended attempts, then checks the once-only rule separately. [Qualification cases](../mixed-witness-tests.patch)

Repeat the entire three-control Hamilton comparison once with the same executable bytes and new enrollments in another exclusive allocation. Both runs retain their own decisions. A separate Linux qualification lowers only an already running child process's soft thread limit, first before group verification and then after verification at commit admission. The child observes the kernel refusal and verifies every receipt while still restricted. It reopens both selected heads after the parent restores the limit. [Frozen binaries and controls](mixed-witness-cohorts.json) · [Worker refusal test](mixed_witness_worker_limit.rs)

A separate native build measures elapsed time in four disjoint dispatcher stages for the same candidate. It times the authenticated store-image read, request authorization and signature verification, durable state selection, and fresh reply signing. A parallel group contributes the parent interval once. Snapshots bracket the original service timer after enrollment. Run witnessed windows with one, four, four and one pair, recording all 240 receiver effects. Each window must account for no more phase time than the measured handler and service windows. [Counter scope](mixed_witness_phases.py) · [Diagnostic source identities](mixed-phase-inputs.json)
