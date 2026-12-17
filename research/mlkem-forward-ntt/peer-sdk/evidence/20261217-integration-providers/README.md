# Linux provider comparison on the Compact point-write revision

Both [Linux SDK jobs](https://github.com/billlza/q-periapt/actions/runs/50035422490) passed on the integration commit 4e9d5cfc. Its tree a12d4c54 equals the tree of ec2aeb68 in [#264](https://github.com/billlza/q-periapt/pull/264). The two archives in sources.json were checked against their GitHub SHA-256 digests before extraction. The CI records include the release and comparison executable hashes. No executable or key material is included.

## One-shot ContextBound

Each comparison changes only the ML-KEM-768 provider inside one SDK harness. Each number is the median paired reduction in elapsed time across 64 blocks. Positive values mean Q-Periapt's selected provider took less time. Both orders and both seeds agree on the sign for all six comparisons.

| Active backend | RustCrypto ml-kem 0.3.8 | Wins | libcrux-ml-kem 0.0.8 | Wins |
| --- | ---: | ---: | ---: | ---: |
| x86-64 chained AVX-512 | 11.48% | 64/64 | 8.93% | 64/64 |
| Linux ARM64 native arithmetic and scalar FIPS 202 | 15.36% | 64/64 | 18.12% | 64/64 |
| x86-64 portable C | −7.95% | 1/64 | −11.97% | 0/64 |

The portable and opt-in dispatch builds ran on the same x86-64 worker. Portable C also took 35.96% and 59.56% longer for the isolated ML-KEM operation. These observations compare providers at a fixed integration revision. They measure neither complete competing protocols nor the change in Compact setup between revisions. The one-shot case does not use the Compact table. Timing excludes entropy generation. The separate release receipt exercises the real random path for 768 round trips per profile.

Run `python3 -ISB check.py` to check all three internal manifests and replay all provider and batch summaries. [Original harness and method](https://github.com/billlza/q-periapt/tree/ec2aeb68033bcb68e76f1efeb7fbc0b702da4504/research/mlkem-forward-ntt/peer-sdk/provider-comparison). The original method description is included in METHOD.md.
