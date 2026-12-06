# Exposure and Recovery with Persistent Randomness Reservations

Research manuscript for Journal of Cryptology.

**Author:** Ziang Li (李子昂), Department of Engineering, Durham University. **Correspondence:** 2403871950@qq.com. The alternative contact, bhmq03@durham.ac.uk, is retained in `author-metadata.json`.

The manuscript is maintained on **`paper/joc-persistent-recovery`** in [PR #200](https://github.com/billlza/q-periapt/pull/200). The 6 December revision brings the paper branch up to date with `main`. The introduction now traces the saved random tape from the crash to the public response. The construction explains when a file joins a shared synchronization, and the discussion follows an encrypted record from acquisition to disclosure of its wrapping key. The [current integration record](integration_record.json) identifies the PDFs and links to the [reproducible source archive](artifacts/editorial-review/merge-20261206/joc-source.zip).

## Current document set

| Document | Pages | Contents |
|---|---:|---|
| [Main manuscript](continuity.pdf) | 121 | The established-session model, original main theorem, complete core proofs, concise evaluation, finite bounds and new PCS preservation proof. |
| [Supporting extensions](supporting-extensions.pdf) | 23 | Complete multiple-root, SDK-purpose, bootstrap and alternative-accounting statements and proofs. |
| [Supporting evidence](supporting-evidence.pdf) | 33 | Full experimental methods and tables, symbolic model and query outcomes, source maps and the retained finite persistence-model packet. |
| [Main reading copy](main-reading.pdf) | 37 | The main text, declarations and bibliography, extracted from the start of the main manuscript. It omits the proof appendices. |

The first three PDFs form the complete document set. The 37-page reading copy is a navigation and discussion copy, **not the complete proof submission**. Keep the three full PDFs together when following cross-document links; each companion has its own appendix numbering.

### Review route

Start with the main reading copy for the construction, acquisition and recovery model, online experiment, main result and principal observations. The original **Theorem 5.1 is on page 23**. Its complete main proof remains in **Appendix C.14, pages 102–103 of `continuity.pdf`**; the protocol and component proofs it uses remain in that same manuscript.

For the persistence change, read the shared-completion description in the construction and then **Appendix H, pages 119–121**. Lemma H.1 establishes completion and release; Theorem H.2 gives PCS preservation. Read Supporting evidence for the measurement methods, original tables, symbolic outcomes and source identities. Supporting extensions is needed when reviewing its additional interfaces; those extensions are not premises of the established-session main result.

| Question | Source and location |
|---|---|
| What execution and selected message are protected? | `construction.tex`, `security-model.tex`, `main-security-result.tex`; Theorem 5.1. |
| What are the native calls, states and durable outcomes? | `native-protocol-specification.tex`, `native-experiment.tex`; main Appendix A. |
| Why do those calls preserve source, root and message identities? | `native-correspondence-proof.tex`; main Appendix B. |
| How are the computational comparisons composed? | `computational-proofs.tex` and its component modules; main Appendix C. |
| Which primitive costs and finite budgets enter? | `primitive-inputs.tex`, `joint-primitive-bounds.tex`, `concrete-bounds.tex`; main Appendices D–F. |
| How are acquired records combined? | `exposure-details.tex`, `guarded-provenance.tex`; main Appendix G. |
| Why does 0.2.1 preserve the security argument? | `persistence-optimization.tex`, `pcs-preservation-021.tex`; main Appendix H. |
| What do the additional interfaces establish? | `supporting-extensions.tex` and its inputs; Supporting extensions. |
| Which exact measurements, symbolic formulas and source packages support the observations? | `supporting-experiments.tex`, `symbolic-model-specification.tex`, `symbolic-query-completion.tex`, `artifact-map.tex`, `pcs-evidence.tex`; Supporting evidence. |

## PCS integration and preservation

The new correspondence compares implementation commit `649154ad6d1b3410b476794aa7720a8c36819fc9` from [PR #215](https://github.com/billlza/q-periapt/pull/215) with manuscript baseline `dbb958f94605631e470816b78986a6b0f27c46cb`. A complete target may first become durable through a pending write, including a completion initiated for another file. The new proof therefore records that first save when it actually occurs, preserves the exact target through uncertain outcomes and recovery, and places Witness advance and output release after their required persistence and authority checks.

Theorem H.2 is conditional on the stated storage and database-recovery contracts, supported authoritative ownership and the original experiment's acquisition, private-computation and cryptographic premises. Its online weak simulation preserves eligibility and terminal score pathwise. The original main proof then gives the same forms of security bounds with the **new execution's complete budgets**, with zero additional cryptographic comparison loss from the persistence refinement. The changed Query schedule remains observable in the model.

All **58 original input modules** remain in the combined input closure. All **116 original formal blocks—61 statements and 55 proofs—retain their contents modulo whitespace**. Both `main-security-result.tex` and `native-chain-composition.tex` are byte-identical to the fixed baseline. The [preservation receipt](artifacts/editorial-review/pcs-integration-20261204/formal-preservation.json) records this check.

### What became shorter

The complete main manuscript fell from **169 to 121 pages**; the main reading copy fell from **56 to 37 pages**. Repeated explanation was removed from the introduction, computational roadmap and discussion, and the evaluation now gives the questions, principal results and comparison boundaries directly. Detailed experimental inputs remain in Supporting evidence. The additional interface results have their own Supporting extensions document.

These page reductions describe the main manuscript and its review route. The two companions retain material needed for their separate proofs and reproduction; the three full PDFs together have 177 pages, including their separate front matter and references. The revision does not claim that the total research record has become shorter. [Revision details](notes/REVISION_20261204.md) distinguish exposition edits, moved material and retained formal content.

## Evidence and validation for the 4 December revision

The [local validation record](artifacts/editorial-review/pcs-integration-20261204/validation.json) and [archived integration record](artifacts/prior-integration/20261206-before-main-sync.json) identify the 4 December artifacts and scope of each check:

- `make all` built the main manuscript and both companions. The original strict TeX/BibTeX and figure-log checks passed.
- The [nine-file main source archive](artifacts/editorial-review/pcs-integration-20261204/joc-source.zip) rebuilt in a fresh directory to the same complete plain and layout text. All **54 fonts** were embedded. This archive is the standalone main-manuscript source; companion sources remain in the repository.
- The main reading copy matches the extracted text of the first 37 pages of the main manuscript. Formal preservation, cross-document links and the recorded visual checks passed.

**This revision did not rerun the full native regression suite, the full research `make check`, production latency measurements or physical power-loss qualification.** Those are distinct from the document checks above. Historical experimental results retain their original source, harness, host, endpoint and execution identities. The earlier 256-message and 4,096-message latency cohorts are retained as separate historical measurements.

The finite persistence-controller model in `artifacts/pcs-preservation/` was imported with its original result bytes and stated scope. Its 2,061 states, 7,578 transitions and seven assertions concern that abstract model, not a new native or physical-device execution. The source census of 19 Queries and five Advances identifies changed work; it is not an elapsed-time measurement. There is **no new source-bound 0.2.1 performance packet** in this revision. New timings can be added as a separately identified cohort when their implementation, harness, host, samples and measurement endpoints are supplied.

The original native protocol pin is `228c944fc476e3e57d6c08063cacb19bca5b360e`. The [fixed historical evidence distribution](https://github.com/billlza/q-periapt/tree/947297e59be9d7fc8febb5d81a4e2b945e328208/paper/continuity) and [numerical and symbolic completion checkpoint](https://github.com/billlza/q-periapt/tree/9d7402d6c17b07afaf75c09d77641642d32047f4/paper/continuity/artifacts) retain their original identities. Supporting evidence provides the detailed source and execution map, including the original finite exposure checks, indexed closure, component and workload comparisons, symbolic certificates and query dispositions. Their historical pass/fail records have not been relabelled as new executions.

## Historical completion revision: 2 December 2026

The 2 December completion revision had **169 pages**, a **56-page main reading copy**, and its **main theorem on page 28**. Its main conclusion ended on page 50 and technical appendices started on page 57. Its standalone archive had nine files and the historical rebuild reported 55 embedded fonts. These are historical document statistics, not the statistics of the 4 December revision.

The exact prior `integration_record.json` bytes are preserved in [20261204-before-pcs-integration.json](artifacts/prior-integration/20261204-before-pcs-integration.json). The [2 December revision note](notes/REVISION_20261202.md) and its retained evidence records describe the finite numerical instances, disposition of the thirteen symbolic declarations, 360-execution native sweep, grouped latency capture and preprint preparation completed then. Original results, raw traces and dated receipts remain part of the research record.

## Edit, build and review

Edit the modular entry files `main.tex`, `supporting-extensions.tex` and `supporting-evidence.tex` and their inputs. The build generates the three `*-submission.tex` sources and binds their inputs in the corresponding flatten manifests. From the repository root, the document-only build is:

```sh
make -C paper/continuity all
```

The following are the broader reproduction and export commands. They describe how to run the retained checks; their presence here is not a claim that they were executed for this revision:

```sh
make -B -C paper/continuity check PYTHON="sh $PWD/artifact/python-run.sh"
make -C paper/continuity source PYTHON="sh $PWD/artifact/python-run.sh"
```

`make check` includes the finite/source, bootstrap, symbolic, workload and retained experiment checks. `make source` depends on that target before creating `build/joc-source.zip`. Some source audits require their separately pinned source checkouts; the relevant package README gives those inputs. Each check keeps its own execution receipt and scope.

The strict document checker rejects unresolved references/citations, compiler warnings, missing glyphs and underfull or overfull boxes after references settle. For a separately reviewed PDF, `REVIEWED_PDF=/path/to/reviewed.pdf` supplies the reference bytes to `make check`. Source exports are independently compiled and compared with the full main manuscript. A hosted CI outcome must be read against the actual published commit; the local record does not assert a new remote result.

## Publisher format

The unchanged official Springer Nature `sn-jnl.cls` supplies the single-column layout. The numerical bibliography is ordered alphabetically by author surname using the named derivative `joc-basic.bst`; original publisher files and provenance remain in `format/`. English exposition follows the author's operation → consequence → explanation order. The formal preservation check protects existing statements and proofs while the surrounding prose is shortened.
