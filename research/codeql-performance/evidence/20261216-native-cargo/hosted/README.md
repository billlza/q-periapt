# Hosted Rust CodeQL timing by stage

The [parent run on 88c6e97c](https://github.com/billlza/q-periapt/actions/runs/49629040971) and [candidate on b62dd775](https://github.com/billlza/q-periapt/actions/runs/49722772782) passed all six jobs listed below. These jobs ran on separate Linux allocations. The change affects Cargo settings for the native Linux and macOS workflows. The Windows and WebAssembly targets retain their previous settings.

| Target | Cargo preparation (s) | Build, extract and check coverage (s) | Security step (s) | Whole job (s) |
|---|---:|---:|---:|---:|
| Linux native | 262.92 → 226.89 | 1,211 → 1,153 | 711 → 701 | 2,038 → 1,967 |
| Windows | 291.55 → 280.16 | 1,092 → 1,140 | 280 → 313 | 1,539 → 1,603 |
| WebAssembly | 106.88 → 154.45 | 887 → 1,272 | 232 → 322 | 1,229 → 1,706 |

For native Linux, the consumer preparation interval fell from 136.0 to 112.08 s and the workspace and auxiliary checks from 126.92 to 114.81 s. Together they saved 36.03 s (13.70%). The whole native job took 71 s less (3.48%). With a single run on each revision, different runner speeds remain a source of uncertainty. Both unchanged cross-target jobs took longer, especially WebAssembly, where database creation alone rose from 415.4 to 601.3 s. No whole-workflow saving is inferred.

The next substantial time costs on this native worker were the existing security step (701 s), the compilation and evaluation of the coverage consistency query Metrics.ql (399 s), and database creation (380 s). The measurements retain the original query selection and admission checks. Job durations exclude waiting for a runner. macOS was still queued when the records were collected.

## Reproduction

Run `python3 -I -S analyze.py.txt` here. [jobs.json](jobs.json) preserves the original timing lines, revision, job URL and step timestamps for each job. [times.csv](times.csv) gives the complete results. The consumer interval begins at the final fetch completion and ends when the first compiler command starts. This matches the candidate's separately reported 112.082 s within 0.002 s. The compiler interval ends at database extraction start. Both intervals and the Metrics query are part of the build, extraction and coverage step. These overlapping fields should not be summed. Each step time uses the Actions start and completion timestamps. CodeQL reports its own query times at lower precision.
