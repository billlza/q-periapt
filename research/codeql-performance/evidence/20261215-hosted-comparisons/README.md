# Hosted Swift and native Rust CodeQL observations

The workflow jobs below use CodeQL 2.27.7. Each row is one observation. Elapsed job time starts at the job's started_at timestamp and excludes the queue.

## Swift

| Job | Build steps | Whole job |
|---|---:|---:|
| [main](https://github.com/billlza/q-periapt/actions/runs/49406454450/job/152069825439) | 1,129 s | 1,382 s |
| [#242](https://github.com/billlza/q-periapt/actions/runs/49407136478/job/152072235754) | 78 + 600 s | 923 s |

The PR builds the native Rust FFI archive first. Including its 78 seconds, the two build steps together took 39.95% less time. The entire Swift job took 459 seconds less (33.21%). Both runs succeeded with the same sorted 95 SARIF artifact URIs, the same 28 extension rule IDs and zero results. Runner variation is included. This single comparison does not establish a long-run average.

## Native Linux Rust

| Job | LoadManifest | Extractor total | Fresh database | Full prepare step | Whole job |
|---|---:|---:|---:|---:|---:|
| [main](https://github.com/billlza/q-periapt/actions/runs/49406454450/job/152069824633) | 130.918 | 338.766 | 382.758 | 995 | 1,726 |
| [#242](https://github.com/billlza/q-periapt/actions/runs/49407136478/job/152072235666) | 169.245 | 456.373 | 519.898 | 1,359 | 2,209 |
| [#244](https://github.com/billlza/q-periapt/actions/runs/49427818201/job/152144998956) | 104.026 | 275.385 | 312.974 | 820 | 1,385 |
| [#245](https://github.com/billlza/q-periapt/actions/runs/49429371766/job/152150186096) | 28.646 | 254.965 | 296.799 | 903 | 1,635 |

All times are seconds. The columns are nested and should not be added. Only #245 reuses its own fresh preflight target during native Rust extraction. Its manifest stage took 72.46–83.07% less time and its fresh database took 5.17–42.91% less time than the three controls. Every run has the same 1,266-entry source SHA-256 map and 40-query inventory, zero extraction errors and warnings, and a completed analysis. The whole #245 native job took 91 s less than main and 250 s more than #244. Other stages and machine speed varied substantially. This evidence supports a manifest-stage gain. It does not determine the end-to-end workflow reduction or the macOS result.

## Separate CI dependencies

The [main](https://github.com/billlza/q-periapt/actions/runs/49406454452/job/152107860769) and [#242](https://github.com/billlza/q-periapt/actions/runs/49407136481/job/152120223487) Android minimum-version jobs each recorded 15 Maven HTTP 429 lines in each of three attempts. These counts are lines in Gradle diagnostics, not distinct network requests. The native Swift result above is independent of these failures.

## Reproduction

`artifacts.json` records GitHub identities and digests. All eight downloaded ZIPs matched the reported SHA-256 digests. The two Swift archives are retained unchanged. `jobs.json` provides the job identity and timestamp fields plus the step lists. `observations.zip` contains the original extract.stdout, extract.json, analyze.json, Metrics.json and QUERY_INVENTORY.json for each Linux native run, plus the filtered Android HTTP 429 lines. `native.json` includes source-map hashes (sorted JSON keys), counts, metrics and query inventory digests projected from each verified native result. The raw workflow logs and unrelated packaging outputs are excluded.

Run `sha256sum -c SHA256SUMS` and `python3 -I -B report.py.txt | cmp - summary.txt` from this directory.
