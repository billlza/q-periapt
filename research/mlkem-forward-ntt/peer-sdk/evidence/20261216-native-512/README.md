# Provider comparisons in the ContextBound fixture

[Build and tests](https://github.com/billlza/q-periapt/actions/runs/49929501634) · [Comparison implementation](https://github.com/billlza/q-periapt/tree/bb9d16f51d13fa99d7378b2f6160e989bf219243/research/mlkem-forward-ntt/peer-sdk/provider-comparison)

The two completed Linux workers used the same SDK fixture, changing the ML-KEM implementation. The dispatch job selected x86_64-chained-avx512. The portable row uses stock portable C. All three omit the new `portable-one-shot` flag. The SDK timed using that flag is measured separately against stock in the public API experiment.

| One-shot SDK mode | Reduction vs RustCrypto 0.3.8 | Reduction vs libcrux 0.0.8 |
| --- | ---: | ---: |
| Linux arm64 native | 15.4234% | 18.1483% |
| Linux x86-64 AVX-512 | 14.1639% | 13.9336% |
| Linux x86-64 stock portable | −15.1977% | −15.3004% |

The reference denominator is the comparison provider. For each of the three modes, 768 release round trips preceded the fixture. The archived files preserve 1,344 timing blocks across seven comparisons with 221,184 timed operations. For D equal to linux-arm, dispatch or portable, run `python3 -ISB verify.py D D` and compare against D/summary.txt. The direct_rc and direct_lc rows describe one-shot calls. Each origin file references the original uploaded archive by SHA-256.
