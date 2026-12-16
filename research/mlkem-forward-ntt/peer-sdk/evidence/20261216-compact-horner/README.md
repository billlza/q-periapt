# Compact X25519 paired results on three hosts

The [paired workflow](https://github.com/billlza/q-periapt/actions/runs/49891106004) completed on native [Linux x86-64](https://github.com/billlza/q-periapt/actions/runs/49891106004/job/153752056718) and [Linux arm64](https://github.com/billlza/q-periapt/actions/runs/49891106004/job/153752056092). Both variants passed 30 SDK tests and 8 doctests on each Linux architecture, release Clippy with warnings denied, and formatting. The local macOS arm64 rows are from the isolated release driver. The [build scripts, candidate patches and macOS inputs](https://github.com/billlza/q-periapt/tree/57c490e7b944cad5e2f8a3a9e5ef3aa201e157f0/research/mlkem-forward-ntt/peer-sdk/compact-horner) are kept at the tested revision.

Each variant includes 384 paired blocks per host. The hot sample uses an existing table. The other two samples include construction and two or eight products. Each cell reports a median of per-block time reductions. A negative value indicates a regression.

| Host | Update hot | Update + 2 | Update + 8 | Reuse hot | Reuse + 2 | Reuse + 8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Apple arm64 | 1.8730% | 1.1092% | 1.6857% | 3.9445% | 1.7857% | 3.1707% |
| Linux x86-64 | 2.2119% | 1.3421% | 2.2370% | −0.7840% | −0.4936% | −0.2872% |
| Linux arm64 | 2.8896% | 1.3473% | 2.2444% | 3.9285% | 1.8475% | 3.0347% |

Select only the column update for SDK qualification. It kept the existing per-digit guard and had positive paired medians in all nine samples. The Linux x86-64 two-product comparison was sensitive to order. Its pooled AB and BA reductions were 2.0321% and 0.2217%. Scratch reuse changed the zeroization schedule and regressed across all three x86-64 samples. This record measures the Compact point operations. Full SDK latency and binary side-channel claims require separate measurements.

The two Linux text files contain selected job log lines with timestamp prefixes removed, including every raw timing block and both summaries. The archive digests in source.json are the GitHub artifact metadata matched to each upload log. Run `shasum -a 256 -c SHA256SUMS` and `python3 -I -S -B verify.py | diff -u summary.txt -` in this directory. The verifier checks exact block membership, order and batch sizes, recomputes the results for all three hosts and compares all 108 hosted summary lines.
