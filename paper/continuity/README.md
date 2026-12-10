# Exposure and Recovery with Persistent Randomness Reservations

Research manuscript for Journal of Cryptology.

**Author:** Ziang Li (李子昂), Department of Engineering, Durham University. **Correspondence:** 2403871950@qq.com. The alternative contact is recorded in `author-metadata.json`.

The paper studies how saved randomness affects recovery after compromise. It follows each original draw through pending writes, installed records and acquired copies, then gives confidentiality and integrity bounds for a selected message. The shared-media correspondence applies the argument to the qualified 0.2.1 storage implementation. The evidence supplement also gives separately identified 0.3.0 NTT, Keccak and static-analysis measurements.

## Documents

| Document | Pages | Contents |
|---|---:|---|
| [Main manuscript](continuity.pdf) | 121 | Established-session model and theorem, complete core proofs, evaluation, finite bounds and shared-media correspondence. |
| [Supporting extensions](supporting-extensions.pdf) | 23 | Multiple-root, SDK-purpose, bootstrap and alternative-accounting statements and proofs. |
| [Supporting evidence](supporting-evidence.pdf) | 34 | Experimental methods and tables, symbolic witnesses and counter invariants, source maps and finite controller evidence. |
| [Main reading copy](main-reading.pdf) | 37 | Main text, declarations and bibliography. The proof appendices are in the complete manuscript. |

The first three PDFs form the complete submission. Keep all four PDFs together for cross-document links; the reading copy links to proof appendices in the complete manuscript, and each companion has its own appendix numbering. The [integration record](integration_record.json) identifies their source and document hashes.

## Reading route

The reading copy introduces the construction, exposure model, online experiment and measured results. The complete manuscript states the main result as Theorem 5.1 and gives its proof in Appendix C.14. Appendix H proves that shared media completion preserves the original reservation and first-save history, under the stated storage contract.

| Topic | Source |
|---|---|
| Execution and selected message | `construction.tex`, `security-model.tex`, `main-security-result.tex` |
| Native calls, states and durable outcomes | `native-protocol-specification.tex`, `native-experiment.tex`; Appendix A |
| Source, root and message correspondence | `native-correspondence-proof.tex`; Appendix B |
| Computational comparisons | `computational-proofs.tex` and its inputs; Appendix C |
| Primitive costs and finite budgets | `primitive-inputs.tex`, `joint-primitive-bounds.tex`, `concrete-bounds.tex`; Appendices D-F |
| Acquired records and readable sources | `exposure-details.tex`, `guarded-provenance.tex`; Appendix G |
| Shared media completion | `persistence-optimization.tex`, `pcs-preservation-021.tex`; Appendix H |
| Additional interfaces | `supporting-extensions.tex` and its inputs |
| Measurements, witnesses and source identities | `supporting-evidence.tex` and its inputs |

## Results and evidence

The exposure and communication studies record reconstructed keys together with commitments, deliveries and costs. The retry comparison changes the scheduling rule while keeping the protocol fixed. The two delivery cohorts retain their separate hosts and timing boundaries. Supporting evidence specifies the workload and reconstruction interfaces and gives all displayed tables.

The shared-completion model explores 2,061 states and 7,578 transitions under its ordering, completion-coverage and owner-return assumptions. Its seven assertions hold; four negative controls give counterexamples when the corresponding condition is removed. The source census changes the delivery verifier's Query count from 24 to 19 while retaining five Advances. That count describes verifier work; the delivery timings use a separately identified production source.

The [operator package](https://github.com/billlza/q-periapt/tree/be996e8277f242434438099980c18c01fe12c3f2/research/mlkem-forward-ntt) gives the signed Montgomery NTT and two- and four-state Keccak kernels. Its ten-profile comparison and the [four-profile upstream comparison](https://github.com/billlza/q-periapt/tree/be996e8277f242434438099980c18c01fe12c3f2/research/mlkem-backend-comparison) each contain two timing repetitions. Keeping AVX2 arithmetic fixed isolates the four-state Keccak change: it improves complete ML-KEM-768 calls over the upstream AVX2 profile, while both upstream AVX-512 configurations are faster.

The [provenance measurements](https://github.com/billlza/q-periapt/tree/de46631a4c05abaf7eafd9185406f6f2b4f81a3f/research/codeql-performance/20261209) compare whole-file and chunked hashing of the same source archive. Peak RSS is 102.4 and 18.2 MiB, respectively. The retained compressed analysis artifacts total 2,524.9 and 247.7 MB at two separately identified source revisions; both totals include the macOS database transfer.

The [source and evidence map](artifact-map.tex) identifies the original records for each result. Numerical inputs, public traces, counterexamples and certificates remain in their archived packages. The [fixed evidence distribution](https://github.com/billlza/q-periapt/tree/947297e59be9d7fc8febb5d81a4e2b945e328208/paper/continuity) and [numerical and symbolic packages](https://github.com/billlza/q-periapt/tree/9d7402d6c17b07afaf75c09d77641642d32047f4/paper/continuity/artifacts) provide immutable source snapshots.

## Build and verification

Edit the modular entries `main.tex`, `supporting-extensions.tex` and `supporting-evidence.tex` and their inputs. The build generates the three `*-submission.tex` files and records their inputs in the flatten manifests. From the repository root:

```sh
make -C paper/continuity all
make -C paper/continuity check PYTHON="sh $PWD/artifact/python-run.sh"
make -C paper/continuity source PYTHON="sh $PWD/artifact/python-run.sh"
```

The checks cover document diagnostics, source correspondence, symbolic certificates, numerical bounds, workloads and recorded experimental inputs. Source audits use the pinned files identified by each package. The source target exports `build/joc-source.zip` after these checks.

The document checker rejects unresolved references or citations, compiler warnings, missing glyphs and underfull or overfull boxes after references settle. `REVIEWED_PDF=/path/to/reviewed.pdf` supplies a separately reviewed mathematical-symbol inventory to `make check`. The standalone source archive can be compiled with pdfLaTeX and BibTeX.

## Format

The official Springer Nature `sn-jnl.cls` supplies the single-column layout. The numerical bibliography is ordered alphabetically by author surname using `joc-basic.bst`, which retains all bibliography authors. The original publisher style and its provenance are in `format/`.
