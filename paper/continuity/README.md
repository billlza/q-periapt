# Exposure and Recovery with Persistent Randomness Reservations

Research manuscript for Journal of Cryptology.

**Author:** Ziang Li (李子昂), Department of Engineering, Durham University. **Correspondence:** 2403871950@qq.com. The alternative contact, bhmq03@durham.ac.uk, is retained in `author-metadata.json`.

The repository maintains one manuscript on **`paper/joc-persistent-recovery`**. [Manuscript PR #119](https://github.com/billlza/q-periapt/pull/119) integrated it into `main` on 13 November 2026; subsequent focused updates continue on the same research branch. The reading copy is [continuity.pdf](continuity.pdf). External copies use the stable filenames `Q-Periapt_JoC_Manuscript.pdf` and `Q-Periapt_JoC_Research.zip`; Git commits and artifact hashes identify the research history.

## Reading the 2 December revision

The main reading route is construction → record and recovery model → online
experiment and main theorem → symbolic/native executions → evaluation.
The main theorem is now Theorem 5.1 on page 28, rather than page 70 in the
133-page predecessor. Main text and conclusions end on page 47; declarations
and references end on page 53. The complete manuscript is 156 pages because
it now includes the previously dispersed native specification, full source
correspondence induction and checked symbolic model. These technical additions
are separate from the main reading route.

- [Complete reading copy](continuity.pdf): all statements, proofs and evidence map.
- [Main reading copy](artifacts/editorial-review/audit-structure-20261202/main-reading.pdf): pages 1–53, including the complete bibliography; appendix references refer to the complete copy.
- [Revision details](notes/REVISION_20261202.md): the changes, actual checks and remaining work.
- [Current status](notes/SUBMISSION_READINESS.md): completed revision items and the still-open numerical-instantiation item.
- [Validation record](artifacts/editorial-review/audit-structure-20261202/validation.json): source comparison, page map, build and export identities.

### Proof and implementation route

| Question | Manuscript source |
|---|---|
| What execution is protected? | `construction.tex`, `security-model.tex`, `main-security-result.tex` |
| What are the native calls, state changes and durable outcomes? | `native-protocol-specification.tex`, `native-experiment.tex` (Appendix A) |
| Why do those calls preserve source, root and message identities? | `native-correspondence-proof.tex` (Appendix B) |
| How are the computational comparisons composed? | `computational-proofs.tex` and its component modules (Appendix C) |
| Which primitive costs enter? | `primitive-inputs.tex`, `joint-primitive-bounds.tex` (Appendices D–E) |
| What do the extended interfaces establish? | `extended-interfaces.tex`, `bootstrap-entry.tex`, `common-virtual-accounting.tex` (Appendices F–H) |
| What exact symbolic model was checked? | `symbolic-model-specification.tex` (Appendix I) |
| Which code, executions and commands support each observation? | `artifact-map.tex` (Appendix J) |

All 58 pre-existing labelled formal statements retain their text, modulo
whitespace. The two new correspondence propositions collect the source and
message invariants used by the existing proofs. Main-theorem formulas and
its confidentiality/integrity proof remain unchanged. The record, component,
source-attribution and selected-message conditions are preserved.

The revised related work directly compares ACD19, reset/VM randomness reuse,
PQXDH and both PQ3 analyses, ratcheted key exchange, clone detection and
self-encryption. The experimental interface table distinguishes native
identity authentication and physical persistence from the reference harnesses'
interfaces. Allocation-budget contrasts, retry-readiness pairs and semantic
controls retain their respective scope. Timing tables retain the original
samples and now explain batching, nearest-rank tails and session grouping.

The writing follows concrete operations and their consequences. The revision
preserves ordinary explanatory transitions such as “note that” and “however”;
it does not impose a replacement vocabulary for the author's voice.

### Evidence identities

The original native protocol pin is `228c944fc476e3e57d6c08063cacb19bca5b360e`.
The [fixed evidence distribution](https://github.com/billlza/q-periapt/tree/947297e59be9d7fc8febb5d81a4e2b945e328208/paper/continuity)
contains the retained experimental and primitive packages. Each later
execution records its own source, executable and host identities. The new
symbolic appendix follows the actual replay certificate, not the earlier
bare theory declaration: 27 of 40 recorded queries are verified, including
the main lemma and all 24 reusable dependencies. No new Tamarin run or
mechanical Rust-refinement result is claimed.

The packages under `artifacts/` preserve the finite exposure checks,
ContextBound and ordinary-KEM connections, candidate-local accounting,
joint/finite-chain continuations, source attribution and signature bridge,
confirmation/message authentication, multiple-root and purpose-key
extensions, bootstrap connections, reference/matched workloads, retry pairs
and timing data. Appendix J gives their exact paths and reproduction commands.
[RESEARCH_HANDOFF.md](notes/RESEARCH_HANDOFF.md) records the earlier research
connections; [the SkyBridge scope note](notes/skybridge-scope.md) distinguishes
the earlier establishment/admission work from this recovery manuscript.

Historical editing records remain under `artifacts/editorial-review/`.
They are internal automated checks, not independent human peer review or
author approval. The present result is a revised manuscript with reproduced
checks; submission approval and a complete numerical security instance
have not been supplied by these records.

## Edit, build and review

Edit `main.tex` and the section modules. From the repository root, run:

```sh
make -B -C paper/continuity check PYTHON="sh $PWD/artifact/python-run.sh"
sh artifact/python-run.sh paper/continuity/artifacts/chain-prefix/check_prefix.py
sh artifact/python-run.sh paper/continuity/artifacts/native-online-chain/check_native_chain.py
sh artifact/python-run.sh paper/continuity/artifacts/contextbound-connection/check_contextbound_adapter.py --output paper/continuity/build/contextbound-check.json
sh artifact/python-run.sh paper/continuity/artifacts/source-attribution/check_source_attribution.py --finite-only --output paper/continuity/build/source-attribution-finite.json
sh artifact/python-run.sh paper/continuity/artifacts/signature-bridge/check_bridge.py --crate-archive paper/continuity/artifacts/signature-bridge/sources/fips204-0.4.6.crate > paper/continuity/build/signature-bridge-check.json
sh artifact/python-run.sh paper/continuity/artifacts/signature-bridge/review_generic_controls.py > paper/continuity/build/signature-bridge-review.json
sh artifact/python-run.sh paper/continuity/artifacts/reference-comparison/analyze_reference.py --check
sh artifact/python-run.sh paper/continuity/artifacts/matched-comparison/analyze_matched.py --check
sh artifact/python-run.sh paper/continuity/artifacts/matched-comparison/check_input_controls.py
sh artifact/python-run.sh paper/continuity/artifacts/retry-readiness/analyze_retry.py --check
sh artifact/python-run.sh paper/continuity/artifacts/native-authentication/review_auth_bit_accounting.py
make -C paper/continuity source PYTHON="sh $PWD/artifact/python-run.sh"
```

The source-attribution finite checks run from the manuscript checkout alone.
The full source audit additionally reads the seven native files at checkpoint
`72acaaccde1ca9ea27e5af022da5fbce932ed4e9` from a separate checkout supplied with
`--repository`. The [artifact reproduction instructions](artifacts/source-attribution/README.md#reproduce-the-finite-and-source-checks)
provide the exact sparse checkout and full command. Manuscript CI uses that
pinned checkout and uploads both the check receipt and `native-source-commit.txt`.

The signature-bridge source packet is self-contained. Its checker authenticates
the original crate archive and the retained native/upstream source identities;
the separate finite controls exercise exact caching, shared-XOF distribution
and owner-ledger accounting. Manuscript CI runs both through the same isolated
launcher and uploads their separate receipts. The supplement also retains
normal/optimized Python comparisons and source-tampering controls.

The build expands the modules into **`joc-submission.tex`**, compiles that source and copies its PDF to `continuity.pdf`. `flatten_manifest.json` binds the generated source to its modules. `make check` verifies references, citations, overflow, author/contact metadata, the four bootstrap source packets and the retained research checks. `make source` produces `build/joc-source.zip` with the single-file entry and its dependencies. Manuscript CI also compiles the exported package in a clean directory and compares its complete plain and layout text with the reading copy; separate receipts retain the bootstrap and source-export results.

The manuscript CI compiles the PR head, runs the finite-record and ContextBound checks, and uploads the PDF, source package and execution receipts.

The build checks the final TeX and BibTeX logs once references have settled. Compiler warnings, missing glyphs and underfull or overfull boxes fail the build. CI applies the same checks to the figure and the independently compiled submission package. The [typesetting review](artifacts/editorial-review/strict-typesetting/validation.json) records the bookmark hierarchy, table contents and comparison with the preceding reading copy.

The preamble loads the mathematical glyph mappings supplied by the LaTeX base or, on older TeX Live installations, by the `pdfx` support files. CI extracts text from the committed reading copy and the rebuilt PDF and compares their Unicode mathematical symbol counts. The [glyph check](artifacts/editorial-review/pdf-math-encoding/validation.json) records the affected operators in the earlier Ubuntu artifact.

For a separately reviewed PDF, pass `REVIEWED_PDF=/path/to/reviewed.pdf` to `make check`. The build passes its bytes to the verifier on standard input. The reported SHA-256 digest identifies the same bytes used for text extraction.

CI and the repository commands above use the common isolated Python launcher. The Makefile supplies absolute script and output paths so that the launcher's repository-root working directory preserves the manuscript's build locations.

## Publisher format

The unchanged official Springer Nature `sn-jnl.cls` supplies the single-column authoring layout. The [current layout decision](format/layout_decision.md) records the journal-specific instructions and a visually inspected recent JoC publication. The numerical bibliography is ordered alphabetically by author surname and includes all authors, using the named derivative `joc-basic.bst`; the original publisher style and template provenance are retained in `format/`.

The current build statistics, PDF hash, visual review and independent source-export result are recorded in `integration_record.json`.

## Evidence identity

Native source facts and retained protocol evidence are pinned to `228c944fc476e3e57d6c08063cacb19bca5b360e`, with inspected development checkpoint `1c68aa666db22d36ee136be1ec712545a9e74f03`. The retained live profile compares 24 files. The ContextBound audit separately compares 14 files and checks 12 static assertions; all inspected files match the two stated revisions.

The finite-record model covers 5,360 assignments, 360 histories, 2,160 prefix checks and 17 independent expected cases, together with mutation and invalid-input controls. The ContextBound checker has 36 format and finite-adapter cases. Each receipt records its own execution and scope. New mathematical results have their complete proof and internal automated review; historical native, Tamarin and benchmark evidence retains its source and execution identity.

The [indexed exposure evaluator](artifacts/guarded-provenance/indexed-evaluation.md) now maintains the same source/record/key closure across cumulative acquisitions and disclosures. Proposition `guarded-worklist` gives `O(N + M + U)` total time and `O(N + M)` working space on fixed indexed graphs, with complete snapshot output charged separately. Its differential checks reproduce all 5,360 finite assignments and 2,189 history prefixes. The [separate least-model checker](artifacts/guarded-provenance/indexed-review.md) checks 2,592 seed sets over 24 typed Horn theories by intersecting all satisfying assignments. Reverse key-chain and layered-record controls record structural work and verify that the indexed path never constructs the exponential route table. Both new checkers run as part of `make check`; the existing checker and its historical results retain their original bytes.


The source-attribution supplement passes 24 self-contained checks and 44 checks including seven exact native-source identities. Its two fault models each explore 34 reachable recovered states, and all six deliberate source-tracking mutations yield counterexamples. These checks validate the finite model and recorded source interfaces; they execute neither Rust nor a formal verifier.

`integration_record.json` binds the current local document and research checks. Prior integration records are archived in `artifacts/prior-integration/`. Remote CI outcomes are attached to the dedicated PR's actual head commit.
