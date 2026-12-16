# ML-KEM implementation comparisons in one SDK

[PR head](https://github.com/billlza/q-periapt/commit/1be47b3777436bdfae42868ffa9b7629512a768d) · [Tested merge](https://github.com/billlza/q-periapt/commit/07b7fdfd8c1f1ba4290df3f9510b2a722851586e) · [ARM64](https://github.com/billlza/q-periapt/actions/runs/49905853067/job/153805320615) · [x86-64](https://github.com/billlza/q-periapt/actions/runs/49905853067/job/153805321196) · [Method and source](https://github.com/billlza/q-periapt/tree/1be47b3777436bdfae42868ffa9b7629512a768d/research/mlkem-forward-ntt/peer-sdk/provider-comparison)

The two Linux jobs used Rust 1.98.1 and the registry lock. Each of the three builds ran a release consumer on 16 generated recipients, with 512 Compact and 256 Full round trips. The three releases passed 2,304 round trips in total. The x86-64 dispatch build selected AVX2 on this runner. Its build flag alone does not establish that the processor used AVX-512.

## Median paired elapsed-time reduction

Both comparison implementations run within the same fixture. The direct SDK rows change the ML-KEM implementation while holding X25519, policy, digest and wire processing fixed. Positive values favour Q-Periapt. Each cell pools 64 blocks, split equally between the two execution orders.

| Operation | Comparison | Linux arm64 | Linux x86-64 portable | Linux x86-64 AVX2 |
| --- | --- | ---: | ---: | ---: |
| ML-KEM-768, encoded key | RustCrypto ml-kem 0.3.8 | 57.69% | −26.05% | 53.38% |
| ML-KEM-768, encoded key | libcrux-ml-kem 0.0.8 | 62.81% | −65.96% | 38.31% |
| ContextBound, one shot | RustCrypto | 15.45% | −5.99% | 13.14% |
| ContextBound, one shot | libcrux | 18.25% | −12.87% | 7.48% |
| Prepared, ordinary X25519 | RustCrypto | 11.11% | 0.68% | 11.24% |
| Prepared, Compact | RustCrypto | 17.10% | 1.09% | 16.47% |
| Prepared, Full | RustCrypto | 19.24% | 1.47% | 19.40% |

Portable C lost all 64 blocks against each comparison for encoded-key ML-KEM and one-shot ContextBound on x86-64. For the three prepared cases the portable effect changes sign across timing orders. AVX2 won 64/64 and 63/64 one-shot blocks against RustCrypto and libcrux. The ARM64 backend won all 64 in each one-shot comparison. The two x86 profiles ran sequentially on the same worker. The paired comparisons are within each build.

## Replay

Each directory retains the release receipt, 448 timing blocks, summary, original job and archive links, and the action-reported SHA-256 digest of the ZIP. These rows came from stdout. The original ZIP includes the input and executable hash records. The release consumer and the timing fixture are separate executables. The three builds cover 1,344 blocks and 221,184 timed operations. The original verifier labels the 18,432 workload inputs per build as unique. That count refers to workload and input combinations. Several workloads deliberately use the same input bytes.

```sh
set -eu
for mode in linux-arm portable dispatch; do
  (cd "$mode" && shasum -a 256 -c SHA256SUMS)
  python3 -ISB ../verify.py "$mode" "$mode" | diff -u "$mode/summary.txt" -
done
```

[Separate balanced comparison of the Compact column change](https://github.com/billlza/q-periapt/tree/2b4ca84548b8b207d80342b7102f576f3bef2c9b/research/mlkem-forward-ntt/peer-sdk/compact-balanced). The performance comparisons here measure encapsulation only and supply no binary side-channel verdict.
