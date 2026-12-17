# Same-job Rust extraction experiment

[Measurement workflow](https://github.com/billlza/q-periapt/actions/runs/50033919871) · [Native-only change](https://github.com/billlza/q-periapt/commit/047be0f14648a9448551575f0972e29245c9270c) · [Fresh integration check](https://github.com/billlza/q-periapt/actions/runs/50042324008)

Each hosted Linux worker used a fresh CodeQL 2.27.7 database and a new compiler output for each side. A used the default extractor target. B used the compiler target from the current preparation of that same profile. The experiment recorded the effective extractor option. All 121,563 decoded rows matched including multiplicity. The source inventory and digests, compiled sources, quality queries, compiler identity and active-profile checks also matched. Each profile has one pair. The timings below cover database creation and the larger prepare command, which includes database creation. Queue time, security queries and publication are outside this comparison.

| Target | Order | Database A → B (s) | Reduction | Prepare A → B (s) | Reduction | Rows per side |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| native | AB | 475.44 → 388.61 | 18.26% | 1167.00 → 1030.08 | 11.73% | 46,219 |
| windows | BA | 420.38 → 393.09 | 6.49% | 1045.02 → 1092.82 | −4.57% | 36,839 |
| wasm | AB | 552.35 → 543.53 | 1.60% | 1137.95 → 1058.02 | 7.02% | 38,505 |

Native LoadManifest fell from 134.468 to 35.268 seconds. The proposed change is limited to this profile. Windows had an adverse total preparation measurement. Wasm had a small change in database creation. macOS was not measured here.

The three original archives are listed in the profile archive.json files. To reproduce the table checks, place the original files in a directory with their artifact names and .zip extensions. In a copy of this directory run `python3 -ISB restore.py /path/to/downloads` and `python3 -ISB replay.py`. Both commands were tested with the original downloads. Each activation.txt contains the extractor option excerpt. The full decoded tables are retained separately with the experiment bundle.
