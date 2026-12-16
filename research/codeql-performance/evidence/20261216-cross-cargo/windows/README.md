# Windows cross-target preflight on Ubuntu

[ABBA job](https://github.com/billlza/q-periapt/actions/runs/49737025193/job/153216462064) · [Source](https://github.com/billlza/q-periapt/commit/8d6fe35b2f7276ad01e0b17bbbf4a9922000b209) · [Full record](https://github.com/billlza/q-periapt/actions/runs/49737025193/artifacts/16975313195) · [Four samples](samples.json) · [Wasm](../wasm/)

On the same Ubuntu 24.04 runner each time, each fresh directory builds the locked Rust host consumers and x86_64-pc-windows-gnu target commands. A keeps the existing settings. B sets CARGO_INCREMENTAL, CARGO_PROFILE_DEV_DEBUG and CARGO_PROFILE_TEST_DEBUG to zero. Across all four arms both the normalized compiler-unit digest and source digest matched. [The harness](../measure.py) records the inputs.

| Metric | A mean | B mean | Reduction |
|---|---:|---:|---:|
| Host preparation (s) | 82.51 | 75.02 | 9.08% |
| Target compilation (s) | 187.93 | 148.07 | 21.21% |
| Total measured commands (s) | 270.45 | 223.09 | 17.51% |
| Logical bytes | 3,401,424,922 | 1,295,090,826 | 61.93% |

The timers exclude database creation, extraction, analysis and publication. Run `python3 -I -S -B replay.py` to reconstruct the means and percentage savings. These observations come from a single runner with two measurements per configuration.
