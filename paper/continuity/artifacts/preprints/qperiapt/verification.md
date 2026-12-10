# Historical Q-Periapt preprint: verification receipt

**Completed 2 December 2026.** The prepared paper is a 17-page **unpublished preprint draft**, attributed to **Ziang Li**, Department of Engineering, Durham University. Its abstract is 225 whitespace-separated words. This receipt concerns preparation of the earlier binding and implementation study.

## Identity and preserved evidence

The selected original is `paper/q-periapt.tex` and all nine `paper/figures/*.pdf` assets from commit `228c944fc476e3e57d6c08063cacb19bca5b360e`, dated 7 November 2026. That is the historical source cited by the companion Continuity manuscript. All ten Git blobs were confirmed identical at the restored head `47d74f7f557d3302bc24eea75d3cd50d1624dc9a`. Every frozen file has a Git blob ID, SHA-256 digest and byte count in `identity-manifest.json`.

`python3 verify.py` passed. It independently recomputed the frozen Git blob and SHA-256 identities and checked the following preservation conditions:

| Item | Result |
|---|---|
| Frozen original source files | 10 of 10 match their recorded identities |
| Prepared PDF figure assets | All 9 byte-identical to the originals |
| The separation theorem | Byte-identical LaTeX environment |
| ContextBound algorithm | Byte-identical LaTeX environment |
| Multiline construction formula | Byte-identical LaTeX environment |
| Data and formal inventory tables | All 8 byte-identical LaTeX tabular environments |
| Literature-positioning table | Only the column label changes from “Chempat” to the KSW citation; entries unchanged |
| Abstract | 225 words, within the requested 200–250 range |
| Labels and references | 32 labels; 23 referenced targets; no missing target |
| Bibliography | 40 items; 40 cited keys; no missing key |

The patch also passed `git apply --check` against `paper/q-periapt.tex` in the restored repository. No historical measurement value, theorem statement, formal assumption or PDF figure was changed by the preparation. The inherited release/backend qualifications are anchored to the historical source cohort in the introduction and retained next to the reported measurements.

## Build and visual review

The following command succeeded both in `prepared/` and in a fresh directory containing only the copied TeX source and included figure assets:

```sh
latexmk -pdf -interaction=nonstopmode -halt-on-error q-periapt.tex
```

The actual environment used the shared task TeX wrapper, Latexmk 4.86, pdfTeX 1.40.26 and IEEEtran 1.8b. The missing `algorithm2e` dependency was installed from the official CTAN package by the parent agent; its archive SHA-256 is recorded in `verification.json`. The document uses an inline bibliography.

Both builds completed with exit code 0 and generated 17 pages. The standalone build's recorder shows **no repository input from outside its copied source directory**. Its extracted PDF text is identical to the primary build's text. Standard TeX packages, fonts, `glyphtounicode`, IEEEtran and algorithm2e remain declared toolchain dependencies. Building the paper does not require a Rust checkout or experiment execution.

The final, converged logs record zero LaTeX/package warnings, overfull boxes, underfull boxes, undefined references, missing-character messages and LaTeX errors. **These counts use the inherited historical configuration: `hfuzz=1pt`, `hbadness=10000`, `vbadness=10000`, plus the existing Times font-shape mappings. They are not results from an unsuppressed layout gate.** No threshold was raised or added. Full console output, final logs and the standalone recorder are preserved under `build-records/`.

All 17 pages were rendered using Poppler at 1,600 pixels on the longer edge and inspected in nine page sheets. The review covered the title and author footnotes, version statement, figures, separation theorem, numeric tables and bibliography. No visible clipping, overlapping text, missing glyph, unresolved reference or off-page content was observed. Extracted text contains no `??` marker. PDF metadata identifies Ziang Li and the unpublished preprint preparation date.

## Reference corrections checked against primary sources

The [official USENIX proceedings page](https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan) establishes the PQXDH paper's correct venue, 33rd USENIX Security Symposium, 2024, pages 469–486. The prepared bibliography corrects the former IEEE S&P venue, and the introduction preserves the reported distinction between specification issues and Signal's implementation choices preventing exploitation.

The [combined-KEM analysis](https://eprint.iacr.org/2025/1416) is attributed to Krämer, Struck and Weishäupl. Its metadata and abstract were checked; this preparation does not claim a new full-proof review of that paper. The misleading “Chempat” shorthand as an author or work name is removed.

The official entries for [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html), [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) and the [version-specific concrete-hybrid-kems draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/) support the retained identifiers, dates and document status. These entries were not replaced with older versions.

The companion Continuity manuscript is explicitly identified as separate unpublished research. Its persistent-state exposure and recovery conclusions rely on its own definitions, experiments and proofs; the historical Q-Periapt paper preserves the prior combiner-binding evidence cited there.

## Deliverables

`prepared/q-periapt.pdf` is the reading copy. `qperiapt-preprint-source-20261202.zip` contains the complete prepared source, frozen original files, identity and verification manifests, patch, preservation checker, README and build records. `SHA256SUMS` records the released package and principal deliverable digests. Historical cryptographic experiments were not rerun as part of this editorial preparation.
