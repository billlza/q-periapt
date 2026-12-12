# Q-Periapt historical preprint preparation — 2 December 2026

This package prepares the earlier Q-Periapt paper, **Proof-to-Byte: Assumption-Minimal, Cross-Substrate Binding Assurance for PQ/T Hybrid KEMs**, as an explicitly **unpublished preprint draft** by **Ziang Li**, Department of Engineering, Durham University, Durham, United Kingdom. Correspondence: 2403871950@qq.com. The date identifies this editorial preparation; it does not assert journal acceptance or external review.

## Source identity

The immutable historical source is [repository commit 228c944fc476e3e57d6c08063cacb19bca5b360e](https://github.com/billlza/q-periapt/tree/228c944fc476e3e57d6c08063cacb19bca5b360e), dated 7 November 2026. This is the original paper snapshot cited by the companion Continuity manuscript. The original TeX and all nine PDF figures have the same Git blobs at recovered manuscript head `47d74f7f557d3302bc24eea75d3cd50d1624dc9a`. `identity-manifest.json` records every original file's repository path, Git blob ID, byte count and SHA-256 digest.

- `original/paper/` preserves those source files byte for byte.
- `prepared/` contains the independently buildable reading copy and its unchanged figure assets.
- `editorial.patch` records all changes to the manuscript source.
- `verification.json` and `verification.md` record the completed integrity, build and visual checks.
- `verify.py` repeats the preservation checks without rebuilding cryptographic experiments.

The prepared source archive preserves this directory structure. The PDF is generated from `prepared/q-periapt.tex`; it is not the historical anonymous PDF.

## Editorial changes

The preparation supplies the confirmed sole author and affiliation, removes the old anonymous submission metadata, and marks the work as an unpublished draft. The abstract is 225 whitespace-separated words and follows the mechanism, result and evidence structure. A nearby version paragraph anchors backend, release and measurement statements to the historical source cohort. Anonymous artifact references are replaced with the immutable public source URL.

The prior combiner binding theorem, separation map, algorithms, empirical table values and PDF figures are preserved. The related Continuity manuscript is cited as a separate unpublished work with its own persistent-state experiments and proofs. This historical paper supplies the earlier binding and implementation evidence cited there.

The PQXDH reference is corrected to the 33rd USENIX Security Symposium (2024), pages 469–486, using the official proceedings page; the introductory description also retains the distinction between specification vulnerabilities and the implementation choices that prevented exploitation in Signal. The combined-KEM analysis is attributed to Krämer, Struck and Weishäupl, replacing the misleading shorthand “Chempat” as an author or paper name. The verified 2026 RFC entries are retained.

## Build

A PDFLaTeX installation with `latexmk`, the standard TeX Live packages, `IEEEtran`, `algorithm2e`, and the packages declared in the preamble is required. No repository checkout, Rust toolchain, network access, separate BibTeX database or experiment run is needed to build the document. All figure inputs are included.

```sh
cd prepared
latexmk -pdf -interaction=nonstopmode -halt-on-error q-periapt.tex
```

The bibliography is inline. `glyphtounicode.tex`, the document class, fonts and LaTeX packages are toolchain dependencies rather than manuscript assets. The verification report records the actual build environment and diagnostics. The original `hfuzz=1pt`, `hbadness=10000`, `vbadness=10000` values and Times font-shape mappings are retained, disclosed, and not increased during preparation. Page renders supplement the compiler diagnostics.

To repeat the source-preservation checks from the package root:

```sh
python3 verify.py
```

Reproducing the historical experiments requires the complete pinned repository and its documented tools and hosts. This editorial preparation does not claim to rerun those experiments or refresh historical measurement cohorts.
