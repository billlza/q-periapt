# Prepared peers after the portable inverse transform change

[Code](https://github.com/billlza/q-periapt/commit/b4d7fc3e0f8eb71832985d7165f7ff1da1e3e9f4) · [Source and feature profile](https://github.com/billlza/q-periapt/commit/34aa4c9d0b59abe031622006be82e4cb42cab683) · [Review](https://github.com/billlza/q-periapt/pull/253) · [Timing protocol](../20261216-table-choice/)

The 64-bit portable prepared path now centers inverse sums after stages three and six. Both Linux runners also built the portable translation unit explicitly at O3 and with UBSan. The normal Linux ARM64 runtime selected native arithmetic, and x86-64 selected portable C. The additional x86 dispatch feature test passed. Both runners used the repository lock. Results in each column are median paired reductions against ordinary encapsulation. They use the same deterministic recipient and two order seeds. The eight- and 512-call figures charge construction and destruction. The warm case excludes both.

| Platform | Table | 8 calls | 32 calls | 512 calls | Warm |
|---|---|---:|---:|---:|---:|
| [Linux x86-64](x86_64/) | Compact | 26.19–27.02% | 34.74–34.91% | 37.48–37.50% | 37.65–37.84% |
| Linux x86-64 | Full | −88.30 to −85.87% | 14.42–14.48% | 46.88–46.91% | 48.87–48.99% |
| [Linux ARM64](arm64/) | Compact | 31.46–31.57% | 40.96–41.05% | 43.81–43.84% | 44.16–44.19% |
| Linux ARM64 | Full | −104.95 to −104.46% | 13.29–13.36% | 50.12–50.16% | 52.73–52.74% |

Both hosts checked 120,064 pairs each. These comparisons measure complete SDK calls. The isolated transform's benefit is assessed in the separate [same-host experiment](https://github.com/billlza/q-periapt/tree/fb6448b24819f73b392fed81cf2d30b4155f0347/research/mlkem-forward-ntt/prepared-public/evidence/20261216-transforms). Comparing unrelated shared runner jobs would confound the change with host variation.

From either host folder, verify the hashes and regenerate the two summaries.

```sh
shasum -a 256 -c SHA256SUMS
for mode in compact full; do
    python3 -I -S -B ../../../replay.py "$mode" | diff -u "$mode-summary.txt" -
done
```

The local C checks are in [invcheck.log](invcheck.log). The [external client](type-final/check.py) compiled ten cases in each configuration and both README examples with rustc 1.98.1. Run `python3 -I -S -B research/mlkem-forward-ntt/peer-sdk/evidence/20261216-inverse-sdk/type-final/build.py` from the repository root. Local Rust compilation used the available offline snapshot (fips204 0.5.0, redb 4.3.0). The [profile run](profile-final.log) checked the locked development files in a separate staging tree with the branch manifests. The review adds executable rustdoc examples and the PR workflow to the tested implementation. Binary side-channel qualification remains open.
