# Exposure and Recovery with Persistent Randomness Reservations

Research manuscript for Journal of Cryptology.

**Author:** Ziang Li (李子昂), Department of Engineering, Durham University. **Correspondence:** 2403871950@qq.com. The alternative contact, bhmq03@durham.ac.uk, is retained in `author-metadata.json`.

The manuscript is maintained on **`paper/joc-persistent-recovery`** in [PR #200](https://github.com/billlza/q-periapt/pull/200). The complete reading copy is [continuity.pdf](continuity.pdf). Git revisions and artifact hashes identify the document and each evidence package separately.

## Reading the 2 December completion revision

The main reading route follows construction → record and recovery model → online experiment and main theorem → symbolic/native executions → evaluation. The complete protocol, durable outcomes, security experiment, source correspondence and proofs are included in the manuscript. The explicit finite-query instances appear next to the main theorem, with their derivation and complete budgets in Appendix F.

The completed manuscript has **169 pages**. The **56-page main reading copy** includes the main text, declarations and bibliography. The main theorem is on **page 28**, the numerical summary on **page 30**, and the main conclusion ends on **page 50**. Technical appendices start on page 57. The final source archive rebuilds independently to the same complete plain and layout text, with all 55 fonts embedded.

- [Complete reading copy](continuity.pdf): all statements, proofs and evidence map.
- [Main reading copy](artifacts/editorial-review/completion-20261202/main-reading.pdf): complete main text, declarations and bibliography, extracted from the full manuscript; appendix references refer to the full copy.
- [Revision details](notes/REVISION_20261202.md): the completed work, new results and actual verification records.
- [Current status](notes/SUBMISSION_READINESS.md): result scope, evidence identities and final assembly status.
- [Validation record](artifacts/editorial-review/completion-20261202/validation.json): source preservation, document and export checks.

### Proof and implementation route

| Question | Manuscript source |
|---|---|
| What execution is protected? | `construction.tex`, `security-model.tex`, `main-security-result.tex` |
| What are the native calls, state changes and durable outcomes? | `native-protocol-specification.tex`, `native-experiment.tex` (Appendix A) |
| Why do the calls preserve source, root and message identities? | `native-correspondence-proof.tex` (Appendix B) |
| How are the computational comparisons composed? | `computational-proofs.tex` and its component modules (Appendix C) |
| Which primitive costs enter? | `primitive-inputs.tex`, `joint-primitive-bounds.tex` (Appendices D–E) |
| What explicit constants and complete budgets yield finite numerical instances? | `concrete-bounds.tex` (Appendix F); the summary table follows the main theorem |
| What do the extended interfaces establish? | `extended-interfaces.tex`, `bootstrap-entry.tex`, `common-virtual-accounting.tex` (Appendices G–I) |
| What exact symbolic model was checked? | `symbolic-model-specification.tex` (Appendix J) |
| What resolves the thirteen unfinished historical queries? | `symbolic-query-completion.tex` (Appendix K) |
| Which code, executions and commands support the observations? | `artifact-map.tex` (Appendix L) |

All 60 labelled formal statements and all 54 proof bodies in the recovered `47d74f7f` reading source retain their text modulo whitespace. The new finite-compression lemma has its own complete proof. This comparison is separate from the earlier 133-to-156-page structural revision, whose 58-statement/52-proof baseline and two correspondence additions remain recorded in the historical audit directory.

The finite numerical profiles supply nonzero ordinary-primitive advantage inputs of at most `2^-64` and correctness inputs of at most `2^-128`, at complete stated resources. Their confidentiality and integrity bounds are conservatively `2^-58`, `2^-38` and `2^-18` for profiles A, B and C. The explicit constants, every reduction budget and each contribution are reproduced by exact-rational and independent decimal evaluators. The numerical implications are conditional on those primitive inputs; they do not infer primitive advantages from NIST categories.

The thirteen retained symbolic declarations now have determined logical outcomes: eleven complete existential witnesses, one formula identical to an existing verified theorem, and one refuted constant-counter assertion. The counter-history induction records the correct message-count relation. Two separate no-search Tamarin replays reproduce the 18-step counterexample and the seven-step counter-origin proof. The original 27/13 search transcript and the 508-step main secrecy certificate retain their historical identities; all 24 reusable premises remain verified.

The evaluation keeps the native/reference interface matrix, allocation contrasts, original paired retry intervention and historical timing captures. The [expanded native experiment packet](artifacts/experiment-completion/README.md) adds the frozen multi-parameter sweep and separately identified grouped latency capture; its raw records, manifests and offline reanalysis support the added tables. The final counts and numerical findings are recorded in the revision notes and validation record.

The [Q-Periapt preprint package](artifacts/preprints/qperiapt/README.md) and [SkyBridge main/supplementary package](artifacts/preprints/skybridge/PREPRINT-NOTES.md) preserve the original sources and historical measurements while providing independently buildable, explicitly unpublished drafts. Their public checkpoint is `1aedb458d65f2147bd7b5db32d7748a76ff6b7dc`. The prepared SkyBridge text maps the actual thirteen symbolic declarations separately from six implementation properties.

The revised related work directly compares ACD19, reset/VM randomness reuse, PQXDH, both PQ3 analyses, ratcheted key exchange, clone detection and self-encryption. English follows the author's operation → consequence → explanation order and retains ordinary explanatory transitions where they help the argument.

### Evidence identities

The original native protocol pin is `228c944fc476e3e57d6c08063cacb19bca5b360e`. The [fixed historical evidence distribution](https://github.com/billlza/q-periapt/tree/947297e59be9d7fc8febb5d81a4e2b945e328208/paper/continuity) preserves the earlier experimental and primitive packages. The [numerical and symbolic completion checkpoint](https://github.com/billlza/q-periapt/tree/9d7402d6c17b07afaf75c09d77641642d32047f4/paper/continuity/artifacts) records the new finite checks and replays. Each later native execution has its own frozen protocol, harness, executable and host identities.

The packages under `artifacts/` also retain finite exposure checks, ContextBound and ordinary-KEM connections, candidate-local accounting, joint and finite-chain continuations, source attribution and signature bridging, confirmation/message authentication, multiple-root and purpose-key extensions, bootstrap connections and the original workloads. Appendix L gives their paths and reproduction commands. [RESEARCH_HANDOFF.md](notes/RESEARCH_HANDOFF.md) records earlier research connections; [the SkyBridge scope note](notes/skybridge-scope.md) identifies the separate establishment/admission research line.

Historical editing records remain under `artifacts/editorial-review/`. The final local validation and the hosted workflow each identify the document revision they actually checked. Internal automated records do not establish independent human peer review.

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
