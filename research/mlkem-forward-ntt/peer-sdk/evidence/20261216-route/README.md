# Prepared peers after restoring the SDK publication graph

[Review](https://github.com/billlza/q-periapt/pull/253) · [Head](https://github.com/billlza/q-periapt/commit/856a79a18f419a0f4afcc0761f3dd2e7797045c9) · [Test merge](https://github.com/billlza/q-periapt/commit/04a6566105bd4d95ac2ef11c4dd9d0a8cb1a7816) · [Earlier run](https://github.com/billlza/q-periapt/tree/79848e9d0e22d9662bd40b8f922f189aa4f210b9/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-pr253/)

The SDK now reaches the safe prepared primitives through q-periapt-backends. The closed publication graph test reproduced the original extra dependency and passed after removing that edge. Both Linux jobs passed all 115 profile and packaging checks, the default and prepared Rust tests, Clippy, the C99 UBSan and O3 checks, and 120,064 comparisons per host. The two table modes ran in separate comparisons against ordinary ContextBound encapsulation. Each pair used the same public fixtures and compared both ciphertext components and the combined secret. Input generation and OS entropy acquisition were outside the timed regions.

Latency savings are the range of two per-seed medians of paired differences divided by the time of the ordinary call. Positive numbers mean lower latency. The four numbered rows include preparation and destruction. Warm measurements exclude setup.

| Calls | x86-64 Compact | x86-64 Full | ARM64 Compact | ARM64 Full |
|---|---:|---:|---:|---:|
| 8 | 25.24–26.58% | −88.65 to −87.09% | 31.58–31.74% | −104.60 to −104.55% |
| 32 | 34.64–35.01% | 14.22–14.60% | 41.00% | 13.34–13.37% |
| 128 | 36.75–36.86% | 40.52–40.53% | 43.21–43.25% | 42.74–42.78% |
| 512 | 37.41–37.46% | 46.93–46.97% | 43.84–43.87% | 50.13–50.15% |
| Warm | 37.65–37.97% | 48.98–49.07% | 44.12–44.14% | 52.69% |

Compact saved more time at 8 and 32 uses on both hosts. At 128 uses the ordering on ARM64 changed from the earlier run, so the crossover depends on the host. Full saved more time at 512 uses on both hosts. The explicit modes use 20 and 30 KiB of X25519 table payload respectively.

- [Linux ARM64 with native ML-KEM](https://github.com/billlza/q-periapt/actions/runs/49768537091/job/153321068960) · [Archive](https://github.com/billlza/q-periapt/actions/runs/49768537091/artifacts/16983094303) SHA-256 `f36431ca1d7a1894d563b25d4e0cceadd42bdade12b7eca338d43555803ac2d9`
- [Linux x86-64 with portable ML-KEM](https://github.com/billlza/q-periapt/actions/runs/49768537091/job/153321068434) · [Archive](https://github.com/billlza/q-periapt/actions/runs/49768537091/artifacts/16984856909) SHA-256 `933483d4fdf4e2ed6fd6875df304058288eb889c7d6043163e70ff311b209f3f`

The measurements here were extracted from the job logs. The archive identities above are those reported by the upload steps. Run from each Linux subdirectory to verify the extracted rows and reproduce all four CI summaries.

```sh
shasum -a 256 -c SHA256SUMS
for mode in compact full; do
    python3 -I -S -B ../../../replay.py "$mode" | diff -u "$mode-summary.txt" -
done
```

## Local controls

The M1 Max compilation tests used Apple Clang 21. The six freestanding targets are compile-only observations on the unchanged portable C unit. Run `python3 -I -S -B local/portable-compile.py CHECKOUT` from this directory. Paths affect object digests. The workflow fixtures exercise 15 synthetic worker and evidence states, including failure, partial rerun and stale evidence. Run `local/route-check.py` with the checked-out source under a working directory named `contract`.

The Rust test log covers the opt-in and default profiles on 1.98.1 and the opt-in profile on 1.90.0 with warnings denied. These local builds used cached fips204 0.5.0 and redb 4.3.0. Hosted builds used the tracked lockfile. One additional local publication test that creates a temporary directory in the account home could not run under local filesystem restrictions. The topology test itself ran on the repository manifests. No publication was performed.
