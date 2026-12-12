# Completion of the thirteen retained symbolic queries

The thirteen propositions previously reported as incomplete are now resolved:
**eleven complete existential witnesses, one exact reuse of an already verified
universal proposition, and one explicitly refuted obsolete counter invariant.**
The original archive is unchanged. Its historical terminal summary remains
27 verified / 13 analysis incomplete; the present logical dispositions are
recorded separately in `completion_manifest.json`.

The restored revision was checked again on 2 December 2026. Both semantic
implementations reproduce all eleven complete witnesses, and fresh no-search
Tamarin executions reproduce the 18-step counterexample and the seven-step
counter-origin proof. The output proof bytes equal the respective input
certificate bytes. The new execution receipts and logs are retained as
`tamarin/counter-verification-20261202.*` and
`tamarin/origin-verification-20261202.*`.

The source is the *actual replayed* certificate
`replay-01/01-baseline-replay.proof.spthy`, recovered from commit
`228c944fc476e3e57d6c08063cacb19bca5b360e`, archive
`research/sdk-alpha1/evidence/20261104-multi-epoch-replay/CAPTURE.zip`.
Its SHA-256 is
`dde5d06a071b1560da0d4c28c3f1fd81a3c39708f9fd8564ee391ddc362bcf7f`.
The reference uses `natural-numbers`, `PositionedPhaseState/7`, and enabled
initial application traffic. The earlier bare `multi-epoch.spthy` is not used.
`source_identity.json` pins the source and every frozen support file.

## Per-query disposition

Every formula is extracted without changing its quantifiers, events, equalities,
orders, negations, or global restrictions. Full source formulas are in `formulas/`.

| Original declaration | Result in the original theory | Evidence |
| --- | --- | --- |
| `two_rounds_recover_with_exposed_ancestor_is_executable` | True | Exact recovery trace and two complete formula checkers |
| `two_rounds_with_confirmed_record_is_executable` | True | Same trace; confirmed saved revision checked |
| `two_rounds_with_first_message_is_executable` | True | Same trace; initial sending-counter transition checked |
| `two_rounds_with_responder_confirmation_is_executable` | True | Same trace; first responder counter/confirmation checked |
| `two_rounds_with_both_responder_confirmations_is_executable` | True | Same trace; both responder confirmations checked |
| `two_rounds_with_matching_wire_events_is_executable` | True | Same trace; all eight matching flights checked |
| `two_rounds_with_aligned_phase_owners_is_executable` | True | Same trace; both persistent owner identities checked |
| `two_rounds_with_exact_phase_positions_is_executable` | True | Same trace; all specified positive-natural positions checked |
| `two_rounds_with_ordered_phase_positions_is_executable` | True | Same trace; all additional strict order constraints checked |
| `two_rounds_with_complete_phase_anchors_is_executable` | True | Same trace; full formula, including all intermediate phases, checked |
| `delayed_receipt_exposes_pre_cut_epoch_two_reservation` | True | Exact delayed-receipt trace and explicit plaintext recipe |
| `epoch_generation_secret_derivation_origin` | True | Exact formula-token identity with the already verified 591-step `epoch_generation_secret_derivation_origin_with_phase_roots` |
| `initial_epoch_counter_is_zero` | **False** | Seven-step independent ground counterexample and **18-step Tamarin counterexample certificate in the original unrestricted model** |

The old counter invariant is preserved and refuted, not silently removed. Its
replacement is the precise unbounded message-count invariant below. The old
origin query is the same proposition as the proved successor, not a weaker or
conditionally substituted claim.
All 24 reusable premises in the original joint certificate have verified
terminal results. Neither historical incomplete universal declaration has a
`reuse` or `sources` attribute. The counterexample therefore leaves the
508-step main secrecy certificate and its discharged premises unchanged.

## The eleven existential witnesses

`traces/recovery.json` has 40 transitions, comprising 30 instances of original
protocol rules and ten explicit intruder sends. It contains 35 fresh births,
213 action events, fourteen public outputs and fourteen successful `Eq` actions.
The trace completes epoch label 2, captures B's confirmed phase-0 record,
discloses the wrapping keys, derives the first root, and completes epoch label 3
with both new entropy reservations after the cut. It then sends A's first
epoch-3 application message.

| Recovery milestone | Step |
| --- | ---: |
| Setup | 6 |
| B commits the first receipt | 19 |
| A accepts the first receipt | 21 |
| Snapshot of B's confirmed epoch-2 record | 22 |
| Cut | 23 |
| Intruder derives the exposed ancestor root | 24 |
| B reserves the epoch-3 generation secret | 25 |
| A reserves the epoch-3 encapsulation secret | 29 |
| A commits the epoch-3 receipt | 37 |
| B accepts the epoch-3 receipt | 39 |
| A sends the epoch-3 application message | 40 |

The most explicit query binds 47 existential variables. The independent evaluator
checks 76 positive event occurrences and 71 strict-order occurrences, as well
as signer inequality, global unique snapshot, and global absence of identity
and entropy leaks. All ten declarations are checked individually. Additionally,
`check_logical_transfers.py` verifies by exact parsed-conjunct inclusion that
the strongest declaration implies the other nine by existential-variable
projection. This includes the quantified global conditions, not only the
positive schedule.

`traces/delayed-receipt.json` is another 40-transition trace with 213 events.
B commits the first receipt at step 19, reserves its next generation secret at
20, publishes that next offer at 22, and has its phase-3 record captured at 23.
The cut is at 24; A accepts the delayed receipt at 26 and reserves its next
encapsulation at 28. The application message is at 39, and a legal public
recipe derives its *actual* plaintext at 40. That recipe decrypts the captured
record using the disclosed wrapping key, projects the generation secret and
old root, decapsulates the publicly visible KEM ciphertext, reconstructs the
public hash/KDF terms, and decrypts the application ciphertext. It never treats
constructor arguments as automatically known.

This witness precisely violates the post-cut **generation** condition; it does
not refute the verified theorem requiring both reservations after the cut.

### Why this settles existence

A fully checked concrete trace satisfying an existential formula is a witness
to that formula in an unbounded transition system. No search-space exhaustion
is needed for an existential result. These are complete finite certificates
for the *exact* existential statements, not a bounded security experiment.

The recorded 40 steps form a protocol-rule/intruder-send skeleton. Each checked
fresh birth can be expanded into the standard fresh-name rule immediately
before its use. Each public output can be received by the intruder, and each
checked recipe can be expanded into the public-constructor/destructor deduction
rules followed by `isend`. These inserted steps add none of the protocol action
predicates constrained by the eleven formulas. Their timepoints give a strictly
increasing embedding of the recorded action positions; all equalities and
strict orders are preserved. Thus this compact representation has a direct
expansion into the standard Tamarin trace semantics. It is not a different
protocol transition system.

The certificates are not labelled as Tamarin proof certificates. The two
semantic implementations independently check the original multiset-rewriting
rules, all linear and persistent premises, fresh-name uniqueness and sorts,
all eleven equations, equality guards, prior-output attacker recipes, and the
complete quantified formula. Their results are in `ground_results.json` and
`independent_results.json`. The second implementation imports neither the
constructor nor its parser, normalizer, or formula evaluator.

The thirteen controls in `control_results.json` include two accepted positive
controls (original and fresh-name alpha-renaming) and eleven rejected changes:
extra valid snapshot, valid identity leak, valid entropy leak, missing phase
transition, repeated fresh signer, future output recipe, private literal
recipe, zero natural, wrong reservation time, wrong phase owner, and omitted
existential variable. The three extra-disclosure traces remain valid rule
executions and fail their formula conditions.

## Historical origin: the same formula already has a proof

The two origin declarations are exactly identical as formulas:

```text
All s %epoch key #created #known.
  GenerationSecret(s,%epoch,key)@created & !KU(key)@known ==>
  (Ex #leaked. EntropyLeak(s,%epoch,'generation')@leaked)
  | (Ex role #captured. CapturedPhase(s,role,%epoch,'1')@captured)
  | (Ex role #captured. CapturedPhase(s,role,%epoch,'2')@captured)
  | (Ex role #captured. CapturedPhase(s,role,%epoch,'3')@captured)
```

Parentheses in the retained `.txt` files give the exact source parsing. The older
name occurs before the later phase-root invariants; the proved declaration
occurs after them and has a fully verified 591-step proof in the archived joint
replay. Phase-root invariants are proof dependencies, not extra antecedents of
the theorem. Exact token equality transfers that existing proof to the old
proposition immediately. The original `by sorry` frontier is retained as
historical search data, not mistaken for a different unproved proposition.

## Counter correction: retain the false statement and prove the right one

The original formula is

```text
All s role %counter #produced.
  CounterState(s,role,%1,%counter)@produced ==> %counter = %1
```

The natural label `%1` is the model's initial epoch/counter position. With
initial application traffic enabled, a single application message produces
`CounterState(s,'A',%1,%1%+%1)`. The seven-step ground trace uses two identity
keys, two storage keys, one public context input, setup, and one application
send. `initial_counterexample_independent.json` checks the exact universal
formula's falsifying assignment.

Tamarin first found this counterexample under two trace-selection restrictions.
Both added restrictions were then removed and the stored proof was replayed
**without search** in the original unrestricted operational model. The accepted
terminal result is `falsified - found trace (18 steps)`; the proof and execution
receipt are `tamarin/counter-unrestricted-replay.proof.spthy` and
`tamarin/counter-unrestricted-replay.receipt.json`. The original rules, equations,
actions, equality restriction and old formula are checked for exact identity.

### Unbounded counter-history theorem

For a finite trace prefix through time `t`, let `N(s,q,e,t)` be the number of
`Message(s,e,q,_,_)` events at times at most `t`. Then, in every finite trace of
the original model,

```text
CounterState(s,q,e,k)@t  ==>  k = 1 + N(s,q,e,t).
```

Strengthen the induction to the unique live `SendState` of each created session
and role. The complete rule classification is:

| Rule class | Sending-state effect | Message count and counter effect |
| --- | --- | --- |
| `Setup` | Two fresh-session states, one per A/B role | Epoch 1, counter 1, no preceding message |
| `Application_Message` | Consumes/reproduces one state at the same session, role, and epoch | Exactly one matching message; counter increases by 1 |
| `Final_Reservation_7`, `Receipt_Reservation_9` | Reproduce the same state | No message; same counter is observed again |
| `Final_Commit_8`, `Receipt_Commit_0` | Consume the unique old state; epoch increases by 1 | New counter 1; no message at the new local epoch precedes its installation |
| Other fourteen rules | No sending-state effect | No counter or message action |

Fresh session creation, linearity, and preservation of the session/role pair
give a unique live state. Every change in epoch is a positive increment, so an
epoch cannot be reinstalled or have earlier same-endpoint traffic before its
first installation. Every counter event records the rule's produced state.
The initial, increment, preservation and rekey cases therefore prove the
invariant for arbitrary trace lengths, sessions, application counts and epochs.
`check_counter_induction.py` parses all twenty source rule schemas and checks
every syntactic premise of this induction. It is an executable structural
audit of the written induction, not a finite-state enumeration or a theorem
prover result.

A complementary first-order property, `initial_epoch_counter_origin`, has a
new **seven-step Tamarin proof and separate no-search replay in the unrestricted
model**. It states that an initial-epoch counter event comes from setup at
counter one, a message, or one of the two reservations that re-observe the old
counter. The proof includes those two reservation sources; omitting them would
be incorrect. Files `tamarin/initial-counter-origin-replay.*` retain the accepted
replay, and `check_logical_transfers.py` checks the entire operational prefix
and parsed formula across its input, proof and replay.

## Tamarin search copies and the restriction projection

`prepare_tamarin.py` copies the exact original operational prefix and the exact
target formulas. The recovery/delayed copies add only these restrictions:

1. At most one `Message` event in the trace.
2. At most one `WireReceived` event per session, epoch, role and flight kind.
3. At most one `WireSent` event per session, epoch, role and flight kind.
4. At most one `Setup` event in the trace.

The counterexample copy instead forbids `WireReceived` and permits at most one
`Message`. Exact formulas are retained in
`tamarin/existence_restrictions.spthy-fragment` and
`tamarin/counter_restrictions.spthy-fragment`. The supplied ground witnesses
satisfy these restrictions. There are no added operational rules, equations,
action facts or axioms. The input audit rejects any other declaration between
the exact original prefix and the unchanged target lemma.

For original theory `T` and added restrictions `R`,

```text
Traces(T plus R) is a subset of Traces(T).
```

The map is the identity on every rule instance and action event. An existential
witness or counterexample in the restricted theory therefore transfers to the
original theory. A positive all-trace theorem does not transfer in this
direction. No such invalid universal transfer is used here.

`toolchain.json` pins official Linux Tamarin 1.12.0 and Maude 3.5.1 archive and
binary hashes. The versions match the earlier macOS replay; the binary bytes
are platform-specific. `run_tamarin.py` records each invocation, exact input
and output hashes, terminal results, one-worker configuration, wall limit and
process-tree RSS limit. Resource-limited runs remain recorded without a
success claim. The complete ground proofs and the certified origin identity
do not depend on these optional searches finding a second proof representation.

## Reproduce

Run the full offline verification from this directory in a repository checkout
that includes the original evidence archive listed below.

```sh
python3 verify_completion.py
```

This reconstructs both 40-step witnesses and the seven-step counterexample,
replays every original existential formula in both implementations, runs the
thirteen controls, verifies the counter induction's twenty rule cases, checks
the exact logical transfers, and validates the retained Tamarin receipt/file
identities. It does not silently rerun Tamarin.

The verifier checks all eight inputs against the SHA-256 values in
`source_identity.json` before replay. Five remain in `frozen/`, including
the two trace helpers. Three historical tools are read as data from
`research/sdk-alpha1/evidence/20261105-delayed-receipt-ground-trace/CAPTURE.zip`,
relative to the repository root. The SHA-256 of that archive is
`44710faf7125d5b1a8bf2c9ce4d9672c25c9e0fa1815ec822dc0d58a406b813e`.
Each member's original bytes must match the digest recorded under its
`frozen_support` name.

| Name in `frozen_support` | Member in `CAPTURE.zip` | Historical CodeQL annotations |
| --- | --- | ---: |
| `continuity_multi_epoch_search.py` | `artifact/continuity_multi_epoch_search.py` | 7 |
| `evidence_io.py` | `artifact/evidence_io.py` | 6 |
| `independent_delayed_check.py` | `target/continuity-delayed-receipt/independent_check.py` | 2 |

The current trace helpers parse the theory through `theory_parser.py`.
The independent verifier uses its own parser in `independent_check.py`.
The path-handling annotations on the three historical sources can be inspected
in the [original CodeQL result](https://github.com/billlza/q-periapt/runs/147156151201).

For an actual new no-search formal replay, use the pinned tools and a fresh
execution label, for example:

```sh
python3 run_tamarin.py \
  tamarin/counter-unrestricted-replay.proof.spthy counter-recheck \
  --tamarin /absolute/path/to/tamarin-prover \
  --maude /absolute/path/to/maude --seconds 180

python3 run_tamarin.py \
  tamarin/initial-counter-origin-replay.proof.spthy origin-recheck \
  --tamarin /absolute/path/to/tamarin-prover \
  --maude /absolute/path/to/maude --seconds 180
```

The first must report the old formula falsified; the second must report the
corrected first-order property verified. These are the expected opposite
outcomes, not a requirement to turn every retained conjecture green.
