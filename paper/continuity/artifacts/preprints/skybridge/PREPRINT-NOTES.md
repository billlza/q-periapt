# SkyBridge preprint preparation record — 2 December 2026

## Completed deliverables

| File | Result |
| --- | --- |
| `skybridge-main-preprint-20261202.pdf` | Main paper, 17 pages |
| `skybridge-supplement-preprint-20261202.pdf` | Supplementary materials, 18 pages |
| `skybridge-preprint-source-20261202.zip` | Independent source package, 48 files; run `python3 build.py` |
| `skybridge-preprint-20261202.patch` | Unified review diff for the 11 changed manuscript/table sources |
| `prepared/` | Editable manuscript sources and all document-specific build dependencies |
| `preprint-manifest.json` | File inventory and SHA-256 identities |
| `checks/preparation-check.json` | Frozen-original, numerical, formal-inventory, metadata and final-log checks |
| `checks/independent-build-report.json` | Fresh extraction and successful independent build receipt |
| `checks/visual-review.json` | Whole-document overview and detailed page review record |

Both PDFs identify an **unpublished preprint draft dated 2 December 2026**.
The authors remain **Zi'ang Li and Peng Liu**, with the original affiliations.
No submission, publication or public posting was performed.

## Source identity and preservation

The manuscript source is `billlza/Skybridge-Compass` at
`d49d2a9ed4e1fb00905adeb06c02989562e375af`. All 44 files under `original/`
still match the SHA-256 identities in `source-manifest.json`. The complete
upstream path/blob inventory remains available for review.

The historical experiment snapshot inside those manuscripts is separately
identified as `6576e954a5bb7b9c42a367ba43f086d383e5f495`, with the artifact
date 23 January 2026 and explicitly dated February extensions. The
preprint preparation date does not relabel those measurements.

The ten figure PDFs, generated claim macros, model, and retained proof
summary are byte-identical to the originals. Numerical-token comparisons
pass for every generated table and every unchanged inline table. The
security-contract, boundary-scope and formal-to-code tables were revised
explicitly for evidence attribution. Historical experimental rows were
preserved. No SkyBridge experiment, implementation test, or Tamarin run
was executed as part of this preparation.

## Formal evidence corrections

The retained summary reports **all 13 actual lemmas verified**: four
existence statements and nine universal statements. Table S40 in the
prepared supplement identifies every exact declaration, formula scope and
recorded proof length. The original six non-existent lemma labels have
been replaced by six implementation claims in Table S41, with the formal
projection where one exists and the inherited implementation/test anchors.

The main text and the security-contract and boundary-scope tables now
follow the formulas:

- Authentication is initiator-to-responder injective agreement, with the
  responder signing-key-reveal alternative specified by the model.
- Offered-suite integrity says that an initiator commit's selected suite
  was offered in the same session. Concrete share/encoding checks retain
  their implementation evidence.
- Honest-case root secrecy assumes no signing-key, KEM-key or ephemeral
  reveal anywhere in the trace.
- v2 forward secrecy requires a matching responder run, no signing-key
  reveal for either participant before the initiator commit, and no
  ephemeral reveal. Later signing-key reveals and static-KEM-key reveals
  are permitted.
- The v1 knowledge witness is verified as written. Its formula does not
  order the KEM reveal after session completion, so the text no longer
  attributes that extra temporal claim to the witness.
- The policy lemmas cover strict-policy classic exclusion, the earlier
  local-capability fallback gate under default policy, and downgrade-event
  presence or explicit classic-only policy. Real-time cooldowns, bootstrap
  traffic gates, concurrent-open arbitration, audit schema fields and hash
  chaining retain their distinct implementation/test evidence.

The original model and its comments are preserved unchanged. The prepared
text explicitly gives priority to the formulas when summarizing scope.

## Editorial and layout changes

The abstract is approximately 200 words (198 whitespace-delimited source
tokens, compared with 249 in the original). The PDFs have their original
complete titles and author names in metadata, a dated preprint header on
every page, and visible page numbers. The opening provenance paragraph
states the frozen manuscript identity and historical-evidence scope.

Long identifiers now have genuine line-break opportunities; narrow table
columns use ragged alignment. A previously undefined event-table reference
now points to the audit-signal fidelity table. The architecture figure's
vertical spacing was reduced to fit the column floats without overflow.
The original raised Introduction heading was replaced by a normal section
heading after visual review found it overlapping the provenance paragraph.
The final artifact-map heading and its table now remain together.

The original supplement's warning interception and badness suppression
were removed. No warning, box-overflow, or badness suppression was added.

## Verification

The strict build exits on a source-identity mismatch, failed TeX command,
unresolved reference, warning, missing character, overfull box or underfull
box. Both documents finish with **zero warnings, zero overfull boxes and
zero underfull boxes**. Cross-document references converge in two complete
supplement/main cycles in the tested environment.

A fresh extraction of the 48-file source ZIP, without auxiliary files,
builds both PDFs successfully. Its output is **byte-identical** to the
reviewed PDFs. PDF metadata is frozen to the preparation date through
standard TeX reproducibility variables. The build used pdfTeX
1.40.26 (TeX Live 2025/dev/Debian); the unchanged official IEEEtran class
is included in the ZIP.

All 35 pages were rendered and reviewed in page overviews. Detailed review
covered the title and provenance, architecture/state diagrams, security
section and contract, boundary-scope table, complete 13-lemma inventory,
six-claim implementation map, and final artifact map. Final renderings and
logs are retained under `checks/`.

The standalone preparation checks can be repeated with Python 3 and
PyMuPDF:

```sh
python3 check_preparation.py
```

To rebuild from the source ZIP, extract it and run `python3 build.py` in
the extracted directory with a suitable TeX installation. The source
package README lists the package requirements.
