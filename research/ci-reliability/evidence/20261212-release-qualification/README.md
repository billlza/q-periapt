# Release recovery qualification, 12 December 2026

The combined implementation passed **595 unique tests** with Python warnings treated as errors: no failures, errors, skips, expected failures, or unexpected successes. The single execution took 32.2205 seconds in a standalone Git checkout without shared alternates. The test receipt includes all selected test IDs, duplicate selections, source identity before and after execution, and toolchain versions.

The measured local commit is `bfd43d15f2a8b1983661aa3f3616a713ad7166c2`. Its tree is `7f25f4b43bcaa858f1a25260a1100adacb0e5143`. Published commit `550bbc8e2c0c2fe8ea6f4e09a60e7cce6fef2c65` has exactly that tree. `PUBLIC-SOURCE-MAP.json` preserves the local identities and gives published commits for the independently measured component trees. The original records are unchanged.

## Qualification coverage

| Selected group | Count before deduplication |
| --- | ---: |
| All CodeQL tests and six workflow contracts | 504 |
| Rust retry and adjacent contracts | 20 |
| Android SDK and AGP adjacent modules | 72 |
| Instrumentation output retention | 5 |
| Duplicate workflow selections removed | -6 |
| Unique tests executed once | 595 |

The combined source integrates the reviewed CI action update, retained C peer diagnostics, bounded signature-verification reuse, CodeQL 2.27.6 and same-run build reuse, the complete six-category Rust type census, fixed-origin Rust installation retries, bounded Maven Central 429 retries before product tasks, and retained nonzero instrumentation output. The independent review found no blocking issue. Cargo manifests and lockfiles, canonical toolchain pins, and Kotlin and Android dependency versions are unchanged from the main-branch base.

## Records and reproducibility

`combined-tests.json` and the decompressed `combined-tests.log.gz` are the original run records. `independent-review.json` records the separate read-only review. `materialized-paths.nul.gz` preserves the exact sparse-checkout prerequisites. Gzip files retain their original decoded bytes; they use a zero timestamp. `SHA256SUMS` covers every other file in this directory.

`combined-source.bundle` preserves the original local source commit graph. Its prerequisite is the existing CodeQL qualification branch ancestry. Restore that prerequisite in a separate clone, import the bundle, and check out the measured local commit before using `run-combined-validation.py`. Run the script from the checkout with `python3 -W error`, keep the script and its output directory outside that checkout, and provide the Cargo and JDK tools recorded in the receipt. The script requires an independent `.git` directory, exact source identity, and a clean worktree.

The original Windows timeout and Android system-service crash still require fresh hosted qualification. The local tests validate the diagnostic and failure-preservation behavior. They do not supply a Windows or Android runtime success receipt. CodeQL analysis and the full cross-platform release gates will run on the published combined branch. These CI records are retained here as engineering evidence; the manuscript is unchanged.
