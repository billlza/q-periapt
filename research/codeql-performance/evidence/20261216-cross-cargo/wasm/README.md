# WebAssembly preflight on GitHub Actions

[ABBA job](https://github.com/billlza/q-periapt/actions/runs/49737025193/job/153216462518) · [Input revision](https://github.com/billlza/q-periapt/commit/8d6fe35b2f7276ad01e0b17bbbf4a9922000b209) · [Full record](https://github.com/billlza/q-periapt/actions/runs/49737025193/artifacts/16975102433) · [Four observations with hashes](samples.json)

On one Ubuntu 24.04 runner, each trial started with empty build directories and used the same locked, offline Rust inputs. A used the existing development build profile. B set CARGO_INCREMENTAL=0 and CARGO_PROFILE_DEV_DEBUG=0. The browser inventory had 328 source entries and the Wasm test inventory had 13. All four normalized compiler-unit and compiled-source digests matched. See [the protocol](../measure.py) for the fields compared.

| Metric | A mean | B mean | Reduction |
|---|---:|---:|---:|
| Host preparation (s) | 91.35 | 80.73 | 11.63% |
| Target compilation (s) | 28.69 | 25.54 | 10.97% |
| Total measured commands (s) | 120.04 | 106.27 | 11.47% |
| Logical bytes | 1,250,533,488 | 541,036,901 | 56.74% |

This measures one part of the CodeQL workflow. Database creation, extraction, analysis and publication were outside these timers. The two observations per arm describe this run only. Use `python3 -I -S -B replay.py` to reproduce the means and savings from the four archived job lines.
