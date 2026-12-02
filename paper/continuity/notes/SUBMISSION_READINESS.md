# Manuscript revision status — 2 December 2026

The protocol, experiment, correspondence and reading-structure revision is
assembled and locally verified. The complete manuscript is 156 pages; its
main text and conclusions end on page 47, and its declarations and bibliography
end on page 53. The full technical appendices remain part of the manuscript.
[Revision details](REVISION_20261202.md) and
[the validation record](../artifacts/editorial-review/audit-structure-20261202/validation.json)
identify this revision's actual checks.

## Results and revision items completed

The existing parameterized native selected-message theorem, its hypotheses,
its four main bound formulas and its confidentiality/integrity proof are
preserved. All 58 pre-existing labelled formal statements have unchanged
text modulo whitespace. The two added correspondence propositions expose
the source and message invariants already used by those arguments.

1. **Protocol and experiment.** Appendix A now states the admitted call
   alphabet, semantic state, ten control phases, guards, durable outcomes,
   output recipients, disclosures, online selections and terminal tests.
   Failed/uncertain writes, receive-before-send, discarded private receive
   state, exact Resume and the acquisition/individual-projection distinction
   are explicit. The call profile remains one established next rekey with
   authoritative endpoint histories and passive copies.
2. **Correspondence and proof route.** Appendix B supplies the relation and
   the control, storage, message and output-coverage induction. Appendix C
   contains the full cryptographic comparisons. The main theorem and its
   primitive substitutions now appear before these detailed proofs.
3. **Symbolic specification.** Appendix I gives the actual checked
   certificate's theory, all 20 operational rules, stored payloads and exact
   secrecy query. It distinguishes atomic phase/save events from the native
   failure/reopen machine. The original main lemma and 24 dependencies remain
   verified; this revision does not claim a new Tamarin run or a mechanical
   refinement proof of Rust.
4. **Experimental interpretation.** The native/reference interface matrix
   identifies unequal authentication, capture, persistence and commitment
   boundaries. Allocation contrasts, paired retry intervention, semantic
   controls and descriptive cross-profile observations have separate roles.
   Timing text states batch-versus-message units, empirical nearest ranks,
   session grouping and exact inclusion/exclusion boundaries. Original data
   and displayed table values are unchanged.
5. **Exposition and prior work.** ACD19, Poettering–Rösler, Ristenpart–Yilek,
   PQXDH, computational and symbolic PQ3 analyses, clone detection and
   self-encryption now receive direct comparisons. The main reading route,
   proof dependencies and source map are explicit. Repeated deployment and
   historical-proof descriptions have been compressed. English follows the
   author's operation → consequence → explanation order.
6. **Evidence provenance.** The internal replay record is labelled as such.
   Earlier project manuscripts remain accurately described as unpublished;
   they are contextual sources rather than substitutes for missing proofs
   in this paper. No preprint publication is recorded by this revision.

These are manuscript and correspondence revisions. The rebuilt tables and
finite checks reproduce retained evidence; they are not new randomized
network trials, native performance runs or independent human peer review.

## Existing work still open

**Complete numerical security instantiation remains open.** The 26 November
assessment explicitly requested concrete lifetime/query budgets and numerical
instances. The present paper has parameterized bounds and makes no fixed
end-to-end bit-security claim. A complete numerical instance still requires
explicit primitive advantages, the relevant constants and the complete
reduction budgets; the cited asymptotic NMAC bound has not been converted
into a fully numerical end-to-end estimate here. This does not invalidate
the stated parameterized theorem, and this item is not marked completed.

The symbolic inventory still contains eleven incomplete multi-round execution
queries and two incomplete historical all-trace queries. The checked main
lemma/dependency group and the separately checked finite witnesses keep their
stated status. Completing those additional queries would add their own evidence.

The current comparative conclusions use the interfaces and deterministic
schedules actually measured. A broader cross-design performance claim would
require matching services and adversary capabilities; an optimum retry age
would require a wider parameter/schedule study. Neither is claimed by the
present results. These possible studies are not prerequisites for reporting
the existing within-implementation contrasts accurately.

## Submission and declarations

The author, funding, competing-interest, contribution and assisted-preparation
statements remain in `declarations.tex` and `author-metadata.json`.
The research branch and PR remain a draft. No journal submission or author
approval is inferred from document checks or internal automated review.

The earlier status is preserved by Git history. `integration_record.json`
binds the current PDF and source package to its local checks; the hosted
workflow records its own exact commit and execution status.
