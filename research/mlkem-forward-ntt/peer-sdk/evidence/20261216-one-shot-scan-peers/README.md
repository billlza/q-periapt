# One-shot SDK with single-decode public key validation

[Measurement sources](https://github.com/billlza/q-periapt/tree/c7d8447ebfed72bc599ebaf64e47874417a3ce50/research/mlkem-forward-ntt/peer-sdk/scan-peers) · [Linux comparison](https://github.com/billlza/q-periapt/actions/runs/49933929317) · [Public API measurement](https://github.com/billlza/q-periapt/tree/e74337f6d64e8fac7c3297284c0988ff37c9dd13/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-one-shot-scan)

The candidate uses the exact C header from the single-decode SDK release jobs. An isolated comparator exercises the same ContextBound SDK with the same policy, inputs, X25519 and coins. A private bridge selects this header or the upstream portable C entry point in the same translation unit. Two other adapters select independent implementations. The test verifies matching ciphertexts and secrets and applies four timing passes to every block. Each configuration has two seeds, 2,048 timed keys, 64 warm-up keys, 192 paired blocks and 24,576 timed encapsulations.

The table reports the median paired reduction in elapsed time relative to each column. Negative values are slower. The candidate uses portable C on every platform. The two independent providers use the features enabled by the comparison manifest.

| Host and compiler | Stock portable C | RustCrypto 0.3.8 | libcrux 0.0.8 |
| --- | ---: | ---: | ---: |
| Linux x86-64 GCC | 6.1905% | −5.8733% | −8.4793% |
| Linux x86-64 Clang | 7.7383% | −4.5390% | −7.0524% |
| Linux arm64 GCC | 5.9420% | 7.0683% | 20.2378% |
| Linux arm64 Clang | 6.1530% | 7.3352% | 20.4621% |
| Apple arm64 Clang | 9.0793% | 5.1189% | 2.9751% |

In the four Linux configurations, all 256 blocks against stock portable C favored the candidate. On Linux x86-64, all 256 blocks against the two independent providers favored those providers. Both native Linux ARM64 and x86-64 AVX-512 results use [separate jobs](https://github.com/billlza/q-periapt/tree/51f664bd418216d05bfd5b8fb8969e513fa0922f/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-native-512). The Apple trial is local and used the fips204 0.5.1 source override. One execution per host and compiler is recorded here. Do not compare absolute timings across hosts or combine these percentages with the independent public API measurements.

For each subfolder D run `python3 -ISB replay.py D/pairs.log` and compare to D/summary.txt. Each summary row records a provider label, seed or aggregate, two median times in microseconds, paired reduction in percent, order-specific reductions, faster blocks and total blocks. Linux origin records give the original archive digest and the compiler, source, binary and input identities. All five trials use the header with SHA-256 643ad2033d812db9cc941e84d1653f5266d6fd68e7aff0edb32a336bbc2ef361.
