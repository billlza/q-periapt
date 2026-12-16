# Prepared peers on the PR 253 integration tree

[Review](https://github.com/billlza/q-periapt/pull/253) · [Head](https://github.com/billlza/q-periapt/commit/7aa905412ecbdb9f3a04d178aaf3bc3ddec26549) · [Tested merge](https://github.com/billlza/q-periapt/commit/6306fee5b35ce845a122b754bf2b1746e3216fc5) · [Method and controls](../20261216-table-choice/) · [Pre-PR validation](../20261216-inverse-sdk/)

The test merge and the reviewed head differ in zero files. Each Linux job passed 114 packaging and profile checks, the default and opt-in Rust suites, eight enabled doctests, Clippy, strict C99 O3 and UBSan tests, and 120,064 paired SDK comparisons across the two table choices. The x86 job also tested opt-in dispatch. The measurements used portable C on x86-64 and native ML-KEM arithmetic on ARM64. The fixed recipient and deterministic input buffers isolate SDK computation from OS entropy acquisition.

Each cell is a range of median paired latency reductions over seeds 203040 and 203041. Numbered rows include both setup costs and peer destruction. The warm row excludes setup. Every timed pair compared both ciphertext components and the combined secret.

| Calls | x86-64 Compact | x86-64 Full | ARM64 Compact | ARM64 Full |
|---|---:|---:|---:|---:|
| 8 | 26.24–27.98% | −86.71 to −83.99% | 30.66–31.08% | −96.25 to −95.76% |
| 32 | 35.98–36.94% | 14.95–15.08% | 40.05–40.23% | 16.17–16.23% |
| 128 | 38.29–38.35% | 40.16–40.22% | 42.10–42.23% | 43.82–43.83% |
| 512 | 38.67–38.69% | 46.46–46.47% | 42.83–42.86% | 50.84% |
| Warm | 39.02–39.25% | 48.60–48.79% | 43.26–43.36% | 53.33–53.47% |

In this experiment Compact had the larger savings at 8 and 32 uses. Full led at 128 and 512 uses. Table selection stays explicit. The runs do not establish an exact crossover or binary side-channel qualification.

- [Linux arm64](https://github.com/billlza/q-periapt/actions/runs/49766273768/job/153313411924) · [Artifact](https://github.com/billlza/q-periapt/actions/runs/49766273768/artifacts/16983891609) · ZIP SHA-256 `bb8ea0e481150fcb205fcea6b70483d8158436b858110ce737faa899b71e2ee6`
- [Linux x86_64](https://github.com/billlza/q-periapt/actions/runs/49766273768/job/153313412601) · [Artifact](https://github.com/billlza/q-periapt/actions/runs/49766273768/artifacts/16983741713) · ZIP SHA-256 `59c2f5e94a79df3250cb96412fcb6287a9bda477ab62c5508b3b709c05d9b287`

Run these commands from either platform subdirectory.

```sh
shasum -a 256 -c SHA256SUMS
for mode in compact full; do
    python3 -I -S -B ../../../replay.py "$mode" | diff -u "$mode-summary.txt" -
done
```
