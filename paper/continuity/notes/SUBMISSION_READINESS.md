# Manuscript revision and completion status — 2 December 2026

The protocol, experiment, correspondence and exposition revision is retained.
The continuation work has completed the finite numerical instantiation, the
logical disposition of all thirteen retained symbolic declarations, and the
preparation of the two earlier manuscripts as explicitly unpublished preprint
drafts. The completed native sweep and grouped latency capture are recorded below
with their actual execution counts, independently recounted results and
session-level analysis.

[The full revision record](REVISION_20261202.md) identifies the source versions,
mathematical scope and evidence packages. The former 156-page count belongs to
the completed structural-revision stage. The final assembled manuscript has
169 pages, and its 56-page main reading copy includes all main text, declarations
and references. The local validation below identifies this exact document.

The numerical/symbolic completion checkpoint is
`9d7402d6c17b07afaf75c09d77641642d32047f4`; the two-preprint preparation
checkpoint is `1aedb458d65f2147bd7b5db32d7748a76ff6b7dc`. Historical protocol,
manuscript and experiment pins below retain their individual evidence roles.

## Final assembly and local validation — completed

The main theorem is on page 28, the numerical summary on page 30, and the main
conclusion ends on page 50. The bibliography ends on page 56; Appendix A starts
on page 57. The remaining appendix starts are B 69, C 78, D 122, E 124, F 128,
G 132, H 150, I 152, J 154, K 161 and L 164.

`make source` passed with the same isolated Python launcher used by manuscript
CI. A fresh nine-file source export compiled independently to 169 pages with
complete plain-text and layout-text equality and all 55 fonts embedded. Strict
document, figure and export log checks passed. All 169 pages were visually
inspected. The final source-preservation check retains the 60 existing formal
statements and 54 existing proofs and identifies the added finite-compression
lemma separately.

The [validation record](../artifacts/editorial-review/completion-20261202/validation.json)
binds the document, source package, preserved proofs, full visual review,
expanded-data checks and isolated-launcher repair. Its PDF SHA-256 is
`ce4d7271cb58241cf5e991a5b8ca095357d7da3bc0a40b40d2addd8289a46f5e`;
the [source archive](../artifacts/editorial-review/completion-20261202/joc-source.zip)
has SHA-256 `47328d23432c405040976aeedd4d14ca4705edf235df456aad99a05124c147a6`.

The completed revision also integrates main commit `14c94c0d`: published SDK
documentation, Apple package coexistence and the correction of unsupported
author-confirmation/review metadata. The three new Rust measurement sources
are pinned to published experiment checkpoint `2fa8bedf` in the complete
CodeQL inventory: 1,248 sources comprise 1,174 current and 74 archived files.
All 144 related local tests and the actual source/lock inventory checks passed;
the eight active Cargo fetch roots and full extraction requirements remain intact.
The [pipeline receipt](../artifacts/editorial-review/completion-20261202/codeql-archive-validation.json)
records the exact checks and the separate unstarted sparse-checkout documentation test.
Hosted workflow outcomes are attached to
their actual submitted commits; the exact result is recorded in the
[PR description and checks](https://github.com/billlza/q-periapt/pull/200).
The local receipts make no claim about a different commit's hosted outcome.

All original research and exposition revision items below, including final local
assembly, are complete. Additional 0.3.0 research does not become a new condition
for closing this revision.

## Version comparisons and preserved proofs

Two distinct comparisons are retained:

| Stage | Baseline | Actual preservation result |
|---|---|---|
| Historical 133-to-156-page structural revision | `2d360085c7265ef549992c9b856c53bdfc37ea23` | All 58 pre-existing labelled formal statements unchanged modulo whitespace. Of 52 proof bodies, 48 unchanged and four changed only to update or add appendix references. Two correspondence propositions were added. |
| Current continuation revision | `47d74f7f557d3302bc24eea75d3cd50d1624dc9a` | All 60 pre-existing labelled statements and all 54 pre-existing proof bodies unchanged modulo whitespace. One finite-compression lemma, `lem:finite-private-compression`, and its proof body were added. |

The second comparison passed the actual
[check_preservation.py](../artifacts/editorial-review/completion-20261202/check_preservation.py)
check; its [machine-readable receipt](../artifacts/editorial-review/completion-20261202/source-preservation.json)
records the baseline, flattened-source identities and full counts. The native
selected-message theorem's hypotheses, four main bound formulas and
confidentiality/integrity proof remain preserved. Text preservation establishes
the version relationship; the finite derivation has its own mathematical and
arithmetic verification.

## Completed protocol and exposition work

1. **Protocol and experiment.** The paper states the admitted call alphabet,
   semantic state, ten control phases, guards, durable outcomes, output
   recipients, disclosures, online selections and terminal tests. Failed and
   uncertain writes, receive-before-send, discarded private receive state,
   exact Resume and the acquisition/individual-projection distinction are
   explicit. The main call profile remains one established next rekey with
   authoritative endpoint histories and passive copies.
2. **Native correspondence.** The paper supplies the control, storage, message
   and output-coverage induction. The main theorem and primitive substitutions
   precede the detailed computational comparisons. The additional multiple-root,
   SDK-purpose and bootstrap interfaces keep their stated boundaries.
3. **Symbolic specification.** The actual certificate's theory, all 20
   operational rules, stored payloads and exact secrecy query are in the paper.
   Its phase/save abstraction and the native failure/reopen correspondence have
   separate stated roles. The unbounded secrecy certificate and its 24 reusable
   premises remain verified.
4. **Experimental interpretation.** The native/reference matrix identifies
   authentication, capture, persistence and commitment interfaces. Allocation
   contrasts, paired retry interventions, semantic controls and descriptive
   cross-profile observations retain their respective meanings. Historical
   timing data preserve batch/message units, empirical nearest ranks, session
   identities and interval boundaries.
5. **Exposition and prior work.** The direct comparisons with ACD19,
   Poettering–Rösler, Ristenpart–Yilek, PQXDH, computational and symbolic PQ3,
   clone detection and self-encryption are retained. English follows the
   author's operation → consequence → explanation order. Natural uses of
   note that, recall, clearly, e.g., i.e., perhaps and likely are retained when
   they serve the argument; repeated deployment and historical-proof passages
   have been compressed.

## Finite numerical instantiation — completed

The explicit finite compression lemma specializes the continuation comparison
to the actual native HMAC input languages. The derivation supplies a finite
hidden-input replacement cost and explicit quantum-collision constant. Complete
resource profiles account for preparation, failed operations, the real suffix
and the terminal test. No unspecified asymptotic NMAC constant is left in these
numerical instances.

Each profile supplies nonzero primitive inputs: ordinary ML-KEM component
advantage, single-user ML-DSA forgery probability, and ordered one-key AEAD
confidentiality/integrity terms at most `2^-64`; shared-key and message-recovery
correctness failures are separately at most `2^-128`.

| Profile | Candidate pairs | Seals | Chain horizon | Complete-query cap | Confidentiality | Integrity |
|---|---:|---:|---:|---:|---:|---:|
| A | 1 | `2^8` | `2^12` | `2^24` | `2^-58` | `2^-58` |
| B | `2^8` | `2^12` | `2^20` | `2^32` | `2^-38` | `2^-38` |
| C | `2^16` | `2^16` | `2^24` | `2^40` | `2^-18` | `2^-18` |

These are end-to-end consequences of the stated primitive caps and complete
budgets. The caps are explicit inputs, not estimates inferred from NIST
categories. Exact-rational evaluation and an independent 160-digit decimal
calculation reproduce every contribution and upward rounding. The separate
initialization budget is checked as `B+8`; the exact boundary passes and a
one-query excess is rejected. This validation correction leaves the A/B/C
result files byte-identical.

The executed commands and detailed checks are in
[verification-20261202.json](../artifacts/concrete-bounds/verification-20261202.json)
and its [readable report](../artifacts/concrete-bounds/verification-20261202.md).
The original numerical-instantiation revision item is closed in this stated
conditional scope.

## Retained symbolic declarations — completed

The original archive still records 27 verified queries and thirteen incomplete
searches. All thirteen logical propositions now have determined outcomes:

- **Eleven existential propositions are true:** ten recovery formulas and the
  delayed-receipt formula have complete concrete witnesses checked against the
  exact source formulas by two separately implemented semantic evaluators.
- **One universal proposition is true by an existing verified proof:** the
  complete historical generation-origin formula is token-identical to the
  already verified `epoch_generation_secret_derivation_origin_with_phase_roots`
  formula with its 591-step certificate.
- **One historical universal proposition is false:**
  `initial_epoch_counter_is_zero` has a concrete counterexample once initial
  application traffic is enabled. The declaration is retained and explicitly
  refuted. The replacement counter-history induction counts application
  messages per session, role and epoch and covers all twenty rule schemas.

Two actual no-search Tamarin replays were executed in this continuation:

| Receipt | Terminal result | Steps | Execution status |
|---|---|---:|---|
| `counter-verification-20261202.receipt.json` | `falsified - found trace` for the historical counter formula | 18 | Return code 0; byte-identical input/output certificate |
| `origin-verification-20261202.receipt.json` | `verified` for `initial_epoch_counter_origin` | 7 | Return code 0; byte-identical input/output certificate |

The receipts bind Tamarin 1.12.0, Maude 3.5.1, the unrestricted operational
prefix and exact formulas. The [completion manifest](../artifacts/symbolic-query-completion/completion_manifest.json)
keeps finite witnesses, existing-proof transfer and actual Tamarin replays
separate. The main unbounded secrecy theorem and dependency certificate are
unchanged; the old incomplete-search transcript remains an accurate historical
record.

## New native sweep and grouped latency sampling — executed

### Parameter sweep

All **360/360** planned native executions completed, with every native assertion
and independent trace recount passing; none failed or was skipped. The design
uses send budgets `{32,64}`, retry ages `{0,2,4,8,16}`, loss parameters
`{0,10,20}%`, reverse-flush windows `{1,4,7}` and four schedule seeds. Each
execution has 1,024 directed opportunities, giving 288 paired comparisons
against age 0. The opportunity-indexed loss mask is shared across policies,
including idle opportunities. Retry age is measured from the most recent
emission of the same retained logical frame. The recount reconstructs delivery
of every frame admitted to the transport queue, including each window reversal
and the final FIFO flush. Zero-loss seeds
replicate the same transport schedule with independently provisioned sessions.

For ages 4, 8 and 16, all **216 paired comparisons** increase delivery. Each
budget/age cell contains 36 pairs. Median delivery increases over age 0 are:

| Retry age in sender turns | Budget 32 | Budget 64 |
|---|---:|---:|
| 4 | +25.07% | +26.92% |
| 8 | +37.21% | +41.39% |
| 16 | +37.18% | +38.12% |

Age 2 has mixed results: 21/5/10 more/equal/fewer deliveries at budget 32 and
24/6/6 at budget 64. These are finite-workload effects on delivered service;
the measurements do not establish a globally optimum retry age.
Every configuration delivers a new-epoch message, first occurring at an
opportunity between 111 and 407. At the observation horizon, 173 configurations
retain committed but undelivered requests: 401 in total and at most eight in
one configuration. These endpoint counts are retained alongside deliveries.
[plan.json](../artifacts/experiment-completion/plan.json),
[sweep-summary.json](../artifacts/experiment-completion/sweep-summary.json)
and its CSV retain the full configuration and results. The execution receipt
is `artifacts/experiment-completion/sweep/execution-summary.json`.

### Newly collected latency cohort

All **4,096** new intervals have been collected: **64 session pairs × 64
measured intervals per pair**, after two separate warmups per pair, with
2,048 intervals in each direction. Every measured sample is retained. The
measurement starts at `next_message_id` and ends at `CommittedPlaintext`
return using distinct real FileBackend journals; setup, consume and ACK are
outside that interval. This separately recorded host/source cohort is not
pooled with the historical 256 intervals.

| Wall interval statistic | Milliseconds |
|---|---:|
| Mean | 15.267350 |
| Median | 14.757376 |
| P95 | 17.911852 |
| P99 | 24.810012 |
| Maximum | 69.836103 |

P95/P99 use nearest rank `ceil(p*n)`; P99 is the 4,056th order statistic.
Whole-pair cluster resampling uses 64 units and 4,000 replicates. Its 95%
percentile interval for P99 is **[22.634203, 27.942371] ms**. Resampling the
sixteen consecutive four-pair blocks gives **[22.768812, 27.795804] ms**.
The four chronological 16-pair sections have P99 values 24.992689, 24.351358,
23.127673 and 25.509675 ms. These results describe sensitivity to session
clustering and short-range collection dependence in this measured cohort.
[latency-summary.json](../artifacts/experiment-completion/latency-summary.json)
retains the exact summaries, grouping and resampling parameters.

The historical matched/retry corpus, original timing corpus and primitive
batch data retain their own identities. The new executions carry separate
protocol, harness, workload and host records.

All final offline checks were actually executed and passed. From
`paper/continuity`, they are:

```sh
python3 artifacts/experiment-completion/check_sweep_archive.py
python3 artifacts/experiment-completion/analyze_latency.py --check
python3 artifacts/experiment-completion/render_tables.py --check
python3 artifacts/experiment-completion/verify_packet.py
```

The checks cover 360 cases, 288 pairs, 1,440 members in eight trace archive
volumes, each retained recount and executable identity, recomputation of all
4,096 grouped latency samples, both generated tables and the complete 360-row
CSV. The [artifact manifest](../artifacts/experiment-completion/artifact-manifest.json)
binds native source `358b921ab3469ce49f166633fc9a762ff6ed7e3d` and 61 file records.
Both new experiment items and their offline verification are complete.

## Earlier manuscripts prepared as unpublished preprints

**Q-Periapt / Proof-to-Byte.** The manuscript and nine PDF figures at historical
commit `228c944fc476e3e57d6c08063cacb19bca5b360e` are frozen with Git blob and
SHA-256 identities. The prepared draft names Ziang Li and Durham's Department
of Engineering, gives a 225-word abstract, replaces anonymous submission
metadata with the 2 December 2026 preprint identity, and preserves the formal
results and historical measurement values. The PQXDH venue/scope and the
combined-KEM literature attribution are corrected. The source archive builds
independently; the reading copy is 17 pages, and its visual and preservation
checks passed. The
[verification receipt](../artifacts/preprints/qperiapt/verification.md)
explicitly discloses inherited `hfuzz=1pt` and `hbadness=vbadness=10000` settings;
its diagnostic counts are not an unsuppressed layout gate.

**SkyBridge Compass.** The 44-file historical manuscript snapshot
`d49d2a9ed4e1fb00905adeb06c02989562e375af` is frozen separately from experiment
snapshot `6576e954a5bb7b9c42a367ba43f086d383e5f495`, the January artifact date
and dated February extensions. The prepared main and supplementary drafts
retain the original authors, Zi'ang Li and Peng Liu. The actual historical
Tamarin inventory contains thirteen recorded verified declarations: four
existential and nine universal. The prepared text states the exact
initiator-to-responder agreement and secrecy/reveal conditions. In particular,
the v1 knowledge witness has no formula ordering KEM revelation after
completion. Six historical implementation labels are mapped to their actual
formal projections or implementation evidence; runtime cooldown, bootstrap
traffic gating, concurrent-open arbitration and the complete audit schema are
not presented as additional Tamarin lemmas. Historical numerical tokens,
figures, formal source and result summary are preserved. The
[preparation check](../artifacts/preprints/skybridge/checks/preparation-check.json)
and [preprint preparation notes](../artifacts/preprints/skybridge/PREPRINT-NOTES.md)
record source preservation and independent builds. The main paper is 17 pages
and the supplement 18; PDFs built from the source archive in an independent
directory are byte-identical to the prepared PDFs. This preparation did not
rerun SkyBridge experiments or Tamarin search.

Both prepared source packages and PDFs are archived in the public repository
at fixed commit `1aedb458d65f2147bd7b5db32d7748a76ff6b7dc`, with the explicit
status “unpublished preprint draft.” No arXiv or journal submission was performed
in this continuation. Their earlier binding and implementation results have the
historical scope stated in the papers; Continuity's recovery conclusions are
supported by its own arguments.

## Final assembly, declarations and external status

The assembly block above is the designated location for final page navigation,
the complete source archive, rendered-document review, artifact hashes and the
hosted workflow result. The historical 156-page stage retains its own record.

The author, funding, competing-interest, contribution and assisted-preparation
statements remain in `declarations.tex` and `author-metadata.json`. Research
branch/PR status and any submission action must follow their actual records;
internal automated checks do not imply author approval or independent peer
review. `integration_record.json` binds the final local PDF/source checks, and
the hosted workflow identifies its own exact commit and execution outcome.
