# Exposure and Recovery with Persistent Randomness Reservations

Research manuscript for Journal of Cryptology.

**Author:** Ziang Li (李子昂), Department of Engineering, Durham University. **Correspondence:** 2403871950@qq.com. The alternative contact, bhmq03@durham.ac.uk, is retained in `author-metadata.json`.

The manuscript is maintained on [PR #200](https://github.com/billlza/q-periapt/pull/200). The shared-completion proof relates to the qualified 0.2.1 source. The 9 December revision adds separately pinned 0.3.0 operator comparisons and static-analysis measurements. Two color figures show when an acquired version becomes readable and how the send budget changes exposure and delivery across seven schedules. The [integration record](integration_record.json) identifies the checked documents and source revisions.

## Current document set

| Document | Pages | Contents |
|---|---:|---|
| [Main manuscript](continuity.pdf) | 122 | The established-session model, original main theorem, complete core proofs, concise evaluation, finite bounds and new PCS preservation proof. |
| [Supporting extensions](supporting-extensions.pdf) | 23 | Complete multiple-root, SDK-purpose, bootstrap and alternative-accounting statements and proofs. |
| [Supporting evidence](supporting-evidence.pdf) | 36 | Full experimental methods and tables, symbolic model and query outcomes, source maps and the retained finite persistence-model packet. |
| [Main reading copy](main-reading.pdf) | 37 | The main text, declarations and bibliography, extracted from the start of the main manuscript. It omits the proof appendices. |

The first three PDFs form the complete document set. The 37-page reading copy is a navigation and discussion copy, **not the complete proof submission**. Keep the three full PDFs together when following cross-document links; each companion has its own appendix numbering.

### Review route

Read the [main reading copy](main-reading.pdf) for the construction, exposure model, online experiment and measured results. Theorem 5.1 appears on page 23 of the complete manuscript, with its proof in Appendix C.14. Appendix H begins on page 119; Lemma H.1 establishes completion and release, and Theorem H.2 on page 120 transfers the PCS bounds under the stated storage assumptions. The evidence supplement gives the experimental inputs and source identities. The extensions supplement contains the additional interfaces and proofs.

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

The original shared-completion analysis pins implementation `649154ad` and reference manuscript `dbb958f9`. The release proof follows the changes to qualified source `189463d2`, including the standalone macOS Witness retaining a verified volume across requests. The storage contract extends across that handle’s lifetime. Each request reopens and authenticates the store, and a failed service start releases no protocol output. The model preserves every actual Query, Advance and public error. The original bounds apply with the execution’s complete budgets. The [formal comparison](artifacts/editorial-review/preprint-20261206/formal-comparison.json) identifies the added service case; the original main theorem and proof are unchanged.

### Page reductions in the preceding December revision

In the preceding revision, the complete main manuscript fell from **169 to 121 pages**; the main reading copy fell from **56 to 37 pages**. Repeated explanation was removed from the introduction, computational roadmap and discussion, and the evaluation now gives the questions, principal results and comparison boundaries directly. Detailed experimental inputs remain in Supporting evidence. The additional interface results have their own Supporting extensions document.

These page reductions describe the main manuscript and its review route. In that revision the three full PDFs totalled 177 pages, including their separate front matter and references. The revision does not claim that the total research record has become shorter. [Revision details](notes/REVISION_20261204.md) distinguish exposition edits, moved material and retained formal content.

## Evidence in the preprint revision

The [matched-budget figure generator](artifacts/matched-comparison/budget_figure.py) reads the original fourteen native budget/schedule cases. A [new release-tool comparison](artifacts/maintenance-021/published_sbom.json) exercises four Cargo-accepted lockfile layouts against both published Linux maintenance binaries. The [SPQR selector replay](artifacts/spqr-selector-replay/README.md) compares seven published public traces on native x86-64 and emulated AArch64, with and without the upstream instruction change. The evidence supplement also records a [separate x86-64 ML-KEM backend experiment](https://github.com/billlza/q-periapt/tree/5b511b763fbb5fe1075c709db5a6cc59e888e20a/research/mlkem-forward-ntt) with three complete bridge configurations. [Samsung device logs](artifacts/android-16k-device/README.md) record the full and minimal released SDK consumers on two 16 KiB Galaxy A56 devices.

## Operator and analysis evidence: 9 December 2026

Supporting evidence, pages 14–15, gives the signed Montgomery NTT mechanism, two- and four-state Keccak kernels, conformance checks and complete-KEM measurements at [fixed source `be996e82`](https://github.com/billlza/q-periapt/tree/be996e8277f242434438099980c18c01fe12c3f2/research/mlkem-forward-ntt). The ten-profile packet and the separate four-profile upstream comparison each retain two repetitions with identical source and library hashes. Table 13 keeps AVX2 arithmetic fixed: the four-state replacement improves on the upstream AVX2 profile, while both upstream AVX-512 configurations are faster. The original three-profile experiment and delivery-latency cohorts retain their own identities.

Page 29 records the CodeQL execution and [provenance measurements at `de46631a`](https://github.com/billlza/q-periapt/tree/de46631a4c05abaf7eafd9185406f6f2b4f81a3f/research/codeql-performance/20261209). Chunked hashing reduces the measured provenance subprocess peak RSS from 102.4 to 18.2 MiB. The two successful hosted runs retained 2,524.9 and 247.7 MB of compressed artifacts, including the required macOS transfer; these runs have different source revisions. These measurements concern provenance memory and retained artifact bytes.

The [validation record](artifacts/editorial-review/operators-20261209/validation.json) records the full `make source` gate, strict document logs and visual review. The [nine-file source archive](artifacts/editorial-review/operators-20261209/joc-source.zip) independently rebuilds to the same complete plain and layout text. All 63 formal statements and 57 proof bodies are unchanged from paper parent `0d11c885` modulo whitespace. The 37-page reading copy matches the complete manuscript prefix. The original integration record is [preserved byte for byte](artifacts/prior-integration/20261209-before-operator-evidence.json).

## Evidence and validation for the 4 December revision

The [local validation record](artifacts/editorial-review/pcs-integration-20261204/validation.json) and [archived integration record](artifacts/prior-integration/20261206-before-main-sync.json) identify the 4 December artifacts and scope of each check:

- `make all` built the main manuscript and both companions. The original strict TeX/BibTeX and figure-log checks passed.
- The [nine-file main source archive](artifacts/editorial-review/pcs-integration-20261204/joc-source.zip) rebuilt in a fresh directory to the same complete plain and layout text. All **54 fonts** were embedded. This archive is the standalone main-manuscript source; companion sources remain in the repository.
- The main reading copy matches the extracted text of the first 37 pages of the main manuscript. Formal preservation, cross-document links and the recorded visual checks passed.

**This revision did not rerun the full native regression suite, the full research `make check`, production latency measurements or physical power-loss qualification.** These checks are recorded separately from the later preprint build. Historical experimental results retain their original source, harness, host, endpoint and execution identities. The earlier 256-message and 4,096-message latency cohorts are retained as separate historical measurements.

The finite persistence-controller model in `artifacts/pcs-preservation/` was imported with its original result bytes and stated scope. Its 2,061 states, 7,578 transitions and seven assertions concern that abstract model, not a new native or physical-device execution. The source census of 19 Queries and five Advances identifies changed work; it is not an elapsed-time measurement. The 4 December packet contained no new source-bound 0.2.1 performance measurements. New timings can be added as a separately identified cohort when their implementation, harness, host, samples and measurement endpoints are supplied.

The original native protocol pin is `228c944fc476e3e57d6c08063cacb19bca5b360e`. The [fixed historical evidence distribution](https://github.com/billlza/q-periapt/tree/947297e59be9d7fc8febb5d81a4e2b945e328208/paper/continuity) and [numerical and symbolic completion checkpoint](https://github.com/billlza/q-periapt/tree/9d7402d6c17b07afaf75c09d77641642d32047f4/paper/continuity/artifacts) retain their original identities. Supporting evidence provides the detailed source and execution map, including the original finite exposure checks, indexed closure, component and workload comparisons, symbolic certificates and query dispositions. Their historical pass/fail records have not been relabelled as new executions.

## Historical completion revision: 2 December 2026

The 2 December completion revision had **169 pages**, a **56-page main reading copy**, and its **main theorem on page 28**. Its main conclusion ended on page 50 and technical appendices started on page 57. Its standalone archive had nine files and the historical rebuild reported 55 embedded fonts. These are historical document statistics, not the statistics of the 4 December revision.

The exact prior `integration_record.json` bytes are preserved in [20261204-before-pcs-integration.json](artifacts/prior-integration/20261204-before-pcs-integration.json). The [2 December revision note](notes/REVISION_20261202.md) and its retained evidence records describe the finite numerical instances, disposition of the thirteen symbolic declarations, 360-execution native sweep, grouped latency capture and preprint preparation completed then. Original results, raw traces and dated receipts remain part of the research record.

## Edit, build and review

Edit the modular entry files `main.tex`, `supporting-extensions.tex` and `supporting-evidence.tex` and their inputs. The build generates the three `*-submission.tex` sources and binds their inputs in the corresponding flatten manifests. From the repository root, the document-only build is:

```sh
make -C paper/continuity all
```

Run the reproduction and source-export checks from the repository root:

```sh
make -B -C paper/continuity check PYTHON="sh $PWD/artifact/python-run.sh"
make -C paper/continuity source PYTHON="sh $PWD/artifact/python-run.sh"
```

`make check` includes the finite/source, bootstrap, symbolic, workload and retained experiment checks. `make source` depends on that target before creating `build/joc-source.zip`. Some source audits require their separately pinned source checkouts; the relevant package README gives those inputs. Each check keeps its own execution receipt and scope.

The strict document checker rejects unresolved references/citations, compiler warnings, missing glyphs and underfull or overfull boxes after references settle. For a separately reviewed PDF, `REVIEWED_PDF=/path/to/reviewed.pdf` supplies the reference bytes to `make check`. Source exports are independently compiled and compared with the full main manuscript. A hosted CI outcome must be read against the actual published commit; the local record does not assert a new remote result.

## Publisher format

The unchanged official Springer Nature `sn-jnl.cls` supplies the single-column layout. The numerical bibliography is ordered alphabetically by author surname using the named derivative `joc-basic.bst`; original publisher files and provenance remain in `format/`. English exposition follows the author's operation → consequence → explanation order. The formal preservation check protects existing statements and proofs while the surrounding prose is shortened.
