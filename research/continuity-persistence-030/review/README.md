# Independent review of Continuity and the 0.3.0 experiments

The research question is whether one original responder slot can release a
response that survives a crash and whether reducing the persistent state
improves real delivered service under the same workload. A reviewer can
check the safety argument and the performance estimates independently.
The 169-page manuscript at dbb958f9 includes the finite bounds, the symbolic query dispositions and the expanded service and delivery experiments. Table 20 reports the older 256 observations and Table 22 reports 4,096 messages on a separate host. The main 508-step Tamarin certificate and all 24 reusable premises were replayed locally. [Current manuscript review](MANUSCRIPT_DBB958F9.md) · [Proof replay](evidence/manuscript-dbb958f9/MAIN_SECRECY_REPLAY.json) · [156-page revision](MANUSCRIPT_47D74F7F.md) · [Earlier manuscript audit](MANUSCRIPT_AUDIT.md)

## Claims to examine

| Claim | Evidence and boundaries |
| --- | --- |
| Computational message secrecy | The frozen manuscript (`2d360085c7265ef549992c9b856c53bdfc37ea23`) concerns one online selected message after an executed rekey. Review the post-cut original generation and encapsulation reservations, the uncompromised actual signing key, unrevealed target-epoch entropy, acquisition of post-cut versions and the original-slot interface. The new storage format has a separate leakage obligation. |
| Symbolic result | The complete Tamarin certificate replayed under the original 900 s / 12 GiB bounds. The secrecy query and its 24 reusable dependencies verified together. The original search left 13 queries incomplete. The separate 47d74f7f artifacts supply 11 checked existential witnesses, transfer one previously verified formula and refute one historical invariant. The original search receipt retains its own 40 statuses. |
| Stage 4 and phase 5 | Check the original 24 archived native observations, including acceptance before Ready and recovery of the identical 4,714-byte signed response. In the new inductive model, authenticated original-slot selection, an isolated signer and deterministic replay are assumptions. Confirm whether these match the implementation for the claimed observer. Local return and peer acceptance have separate events. |
| Incremental records | Trace the pending-write constructor, persistence before Witness, target installation, and restore/reconciliation through the release `durable/write_intent.rs` and the delta overlay. Check that prefix/suffix compression and its timing change the observable interface. The measured redb savings alone do not discharge this obligation. |
| Full-service performance | Replay the paired local and witnessed cohorts against the released writer. Check the application submission boundary, four independent pairs and four callers sharing one session. Evaluate the 30% and 2× thresholds on one candidate at a time. Each receiver effect has an independent byte-level readback. [Current comparisons and synchronization contracts](../service/COALESCING.md) · [Earlier measurements](../service/README.md) |
| Cross-protocol observations | Replay the 49 configurations / 98 snapshots. The new comparison takes, for each schedule, the intersection of actually admitted post-capture request IDs across all seven profiles. Counts and denominators are grouped by owner. FIFO selection can favor earlier requests. The journal, reference serialization, transport and identity-authority differences remain material for protocol-level inference. |
| Usability and migration | The three first-use tasks and the Mac/Android original-state upgrade are executable. Automated test duration measures a machine workload. First-user time requires observations of people completing the task. |

## Reproduce and respond

Use the packet's manifest and Git bundle instructions, then run its public
readback command. A complete fresh prover run uses the repository's
`artifact/continuity_multi_epoch_search.py`, Tamarin 1.12.0, Maude 3.5.1 and a
fresh output directory. Running the archived certificate checker alone reads
the existing proof and receipts. Rebuilding the storage, group and physical
experiments has its own commands in their directories.

To build a new review packet from a named study branch, pass
`--study-ref "$(git symbolic-ref HEAD)"` to `packet.py` together with the
recorded maintenance package inputs. The packet includes both source commits.

Please record the source commit, artifact digest, tool versions, OS, command,
result and any changed assumptions. For a proof observation, cite the
transition, lemma or line and its consequence. For a performance discrepancy,
include the workload, protection profile, denominator, and raw row or trace.
Classify each proposed claim as supported within a stated scope, requiring a
change, or still open. Keep independent reruns and written scientific judgments
as separate records. This packet was prepared for review. A signed or dated
human opinion can be attached once its author returns it.

## First-use timing

Invite three people who have never used Q-Periapt. Assign one of the three
starting tasks to each participant before the session and rotate the remaining
tasks if time permits. Start at the public installation instructions, stop at
the stated successful readback, and use a 15-minute target per task. Record
cold or warm dependencies, network wait, prior Rust/Node experience, hints,
abandonment and failures. Record elapsed wall time separately from active work.
Use a participant pseudonym and retain the observed outcome for each attempt.
