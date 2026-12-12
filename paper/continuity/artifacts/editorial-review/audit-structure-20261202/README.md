# Protocol, experiment and audit-structure revision

This is an internal assisted editing and source-correspondence record for
2 December 2026. It is not independent human peer review or author approval.
The revision starts from commit `2d360085c7265ef549992c9b856c53bdfc37ea23`.

The manuscript now states its closed native call profile, persistence
outcomes and selected-message experiment in Appendix A, gives the source
and message correspondence induction in Appendix B, and reproduces the
actual checked symbolic model and main query in Appendix I. The existing
computational statements and proofs are organized around the main result
in §5. Extensions follow the main computational proof appendices.

## Records

- `source-preservation.json`: all 58 existing labelled statements match
  their baseline text modulo whitespace. The two new correspondence
  propositions expose invariants already used by the proof. Of 52 old
  proof bodies, 48 match and four only gain updated proof-location
  references. The original main theorem and its proof remain unchanged.
- `build-check.json`: strict final manuscript/source/dependency checks.
- `source-export-check.json`: a fresh nine-file export compiles to the
  same complete plain and layout text; all 52 fonts are embedded.
- `validation.json`: scope, source-identity checks, evidence counts,
  visual inspection and remaining numerical-instantiation work.
- `joc-source.zip`: the checked single-file submission source and its
  declared dependencies, with `SHA256SUMS.json`.
- `main-reading.pdf`: the complete main text, declarations and bibliography
  (53 pages). Technical appendix references refer to `continuity.pdf`.
- `reading-copy-check.json`: exact text equality of that excerpt with
  the full PDF prefix. `extract_main_reading.py` reproduces it using
  PyMuPDF and the first technical-appendix bookmark.

The complete paper has 156 pages, with the main theorem on page 28 and
main conclusions ending on page 47. The longer full copy incorporates
previously dispersed specifications and corresponding proofs. The main
reading copy is an aid to reading the result and evidence in order.

The original experimental inputs and table numbers are unchanged. Existing
finite/source checks and retained table regeneration passed. No new Rust
performance run, Tamarin run, mechanical Rust refinement, matched-service
cross-design trial or preprint publication is claimed. See
`../../../notes/REVISION_20261202.md` for the change report and
`../../../notes/SUBMISSION_READINESS.md` for the remaining work.
