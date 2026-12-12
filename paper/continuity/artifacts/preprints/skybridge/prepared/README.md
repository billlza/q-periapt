# SkyBridge Compass — unpublished preprint draft

**Date:** 2 December 2026  
**Authors:** Zi'ang Li and Peng Liu

This package builds the main paper and supplementary materials for
*SkyBridge Compass: A Crypto-Agile P2P Handshake Framework for Remote Desktop and File Transfer with Auditable Downgrade Policy and Post-Quantum Readiness*.
It is an unpublished preprint draft. This preparation does not assert a
publication, acceptance, submission, or public deposit.

## Build

Run from this directory:

```sh
python3 build.py
```

The script builds `skybridge-supplement.tex` and `skybridge-main.tex` until
their cross-document references stabilize. The resulting PDFs have the
same basenames. A nonzero exit means a build failure, source identity
mismatch, unresolved reference, warning, missing glyph, or box diagnostic.
The final logs and a build receipt are written to `build-logs/`.

Requirements are Python 3 and a TeX Live installation with pdfLaTeX. The
standard package dependencies include IEEEtran, cmap, mathptmx, fix-cm,
amsmath, amssymb, graphicx, array, booktabs, url, xurl, fontenc, microtype,
hyperref, xr, xcolor, fvextra, calc, TikZ, float and placeins. The official
IEEEtran class is included unchanged, with its license header. All
manuscript-specific figures, generated macros, and tables are included.
No parent checkout, network connection, experiment runner, or Tamarin
installation is required to build these documents.

## Frozen sources and historical evidence

The manuscript snapshot is
[`billlza/Skybridge-Compass`](https://github.com/billlza/Skybridge-Compass)
at commit `d49d2a9ed4e1fb00905adeb06c02989562e375af`.
`provenance/upstream-source-manifest.json` records the exact upstream
paths, Git blob identities, and SHA-256 hashes of the 44 retained source
files. The working-copy originals are retained separately by the
preparation record; this compact package contains their prepared layout.

The manuscripts' historical experiment snapshot is separately identified
as `6576e954a5bb7b9c42a367ba43f086d383e5f495`, with the reported artifact
date `2026-01-23` and the explicitly dated February extensions. These
identities have different purposes and have not been merged. The
2 December date is the preparation date, not a new experiment date.

Historical numerical tables and figures are preserved. The generated
claim macros, figure PDFs, symbolic model, and retained Tamarin summary
are byte-identical to their frozen originals. Changes to generated table
sources concern line wrapping, column alignment, and one previously
undefined cross-reference; their numerical tokens are unchanged.
No SkyBridge experiment, implementation test, or Tamarin search was
re-run during this preparation.

## Formal claims

`formal/skybridge_v2.spthy` contains 13 lemmas. The included historical
summary records all 13 as verified: four existence statements and nine
universal statements. The supplementary table headed “Exact retained Tamarin inventory” gives
the exact names, formulas' scope, and recorded proof lengths. The formulas, rather than comments in
the historical model, determine the scope of a result.

The prepared text states initiator-to-responder agreement, the exact
reveal conditions of secrecy and v2 forward secrecy, and the modeled
policy-gate and downgrade-event properties. The v1 knowledge witness has
no formula ordering the KEM reveal after completion. The six historical
implementation labels are presented as implementation claims, with the
corresponding formal projection where one exists. Real-time cooldowns,
bootstrap traffic gating, concurrent-open arbitration, and the full audit
schema are not additional Tamarin lemmas. Their source and test anchors
are retained from the frozen manuscript, not described as newly checked.

## Preparation changes

The preparation preserves both authors and their original affiliations,
adds a clear preprint status, page numbers, PDF metadata, and source
provenance, shortens the abstract, corrects the formal/implementation
mapping, and repairs concrete line-breaking and float-layout problems.
The package does not mute warning or badness diagnostics. The surrounding
preparation record contains the unified patch, immutable-original checks,
visual review record, and independent clean-build receipt.

`source-package-manifest.json` identifies every source-package file except
itself. Generated PDFs, logs, and auxiliary files are intentionally not
part of that source manifest.
