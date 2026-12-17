# Direct comparison on the declared Rust minimum

[Linux CI](https://github.com/billlza/q-periapt/actions/runs/50040864161) · [Baseline 2b290343](https://github.com/billlza/q-periapt/commit/2b2903437ac7fdcafa3ef1ef6bdde864d504c400) · [Candidate ec2aeb68](https://github.com/billlza/q-periapt/commit/ec2aeb68033bcb68e76f1efeb7fbc0b702da4504) · [Measurement sources](https://github.com/billlza/q-periapt/tree/04716d1bf7c299fe5f4807e81b87b47ab4fded18/research/mlkem-forward-ntt/peer-sdk/compact-stack)

Both jobs selected rustc 1.90.0 explicitly over the repository toolchain file. They verified the declared minimum and the actual compiler release. The SDK compiled with warnings denied. Each host ran 31 SDK tests and eight doctests successfully. Three independent corpora per host were measured with identical public inputs for the two release executables, balanced ABBA and BAAB blocks and fresh system randomness. Each executable checked 32 round trips per corpus.

| Linux host | First Compact setup before | After | Stack saved | Setup time saved | Setup and eight encapsulations time saved |
| --- | ---: | ---: | ---: | ---: | ---: |
| EPYC 9V45 | 60,320 B | 7,520 B | 87.53% | 1.5535% | 0.5241% |
| Neoverse N2 | 61,664 B | 8,896 B | 85.57% | 2.4795% | 0.4430% |

This comparison includes both the row construction in #263 and the direct point writes in #264. Each side has 24 first-setup observations per host with no variation. The observed high-water marks include pthread overhead. The time columns are medians of three paired medians per host. The measured time differences are small and depend on the workload. Initial peer preparation is excluded. The Full table and one-shot paths are separate.

The first attempt stopped at its version guard when the repository selected Rust 1.98.1. Only [the corrected run](https://github.com/billlza/q-periapt/actions/runs/50040864161) contributes measurements. Both artifact hashes, the executable digests, source identities and six timing summaries were verified. Run `python3 -ISB replay.py` to recompute them from the original timing rows. The manifest includes the exact workflow text and each archive ID is recorded in sources.json.
