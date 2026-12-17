# Compact table point writes

[Control 243b0380](https://github.com/billlza/q-periapt/commit/243b0380bd352711c60263bfd172c44e80d1c560) prepares an eight-point row on the stack. [Candidate ec2aeb68](https://github.com/billlza/q-periapt/commit/ec2aeb68033bcb68e76f1efeb7fbc0b702da4504) reserves space for the same 128 public points and pushes one point at a time. The multiplication routine takes eight-point slices over this allocation. It visits all eight entries of each row for each digit. Table payload and default feature selection are unchanged.

[Linux job pair](https://github.com/billlza/q-periapt/actions/runs/50034286157). Both jobs passed formatting, Clippy with warnings denied, 31 SDK tests and 8 doctests. Each job used three distinct public corpora, 64 timing blocks per workload per corpus and 32 round trips per release executable per corpus. The first-installation figures are observed high-water marks on separate guarded pthread stacks. All 24 observations per binary per host matched.

| Host | Before | After | Reduction | Setup time saved | Setup and eight calls time saved |
| --- | ---: | ---: | ---: | ---: | ---: |
| EPYC 7763 | 9,136 B | 7,344 B | 19.61% | 0.4974% | −0.2542% |
| Neoverse N2 | 10,592 B | 8,832 B | 16.62% | 0.8545% | −0.3899% |

Time reductions are the medians of three per-corpus paired medians. Positive values indicate faster execution. The eight-call results changed sign across runs on both hosts. This candidate improves first-use stack consumption. A throughput improvement remains unconfirmed. The measurement excludes initial peer preparation and includes fresh OS randomness for each encapsulation. Duration and stack values include platform overhead.

Run `python3 -ISB replay.py` to verify all six summaries against the original timing rows and `sha256sum -c SHA256SUMS` to verify this directory. The mappings to the original CI downloads and their SHA-256 digests are in `sources.json`. The CI workflow and exact helper sources are available at [7af7bbfd](https://github.com/billlza/q-periapt/tree/7af7bbfdbfde080f001449fba2769b8d61eaba92/research/mlkem-forward-ntt/peer-sdk/compact-stack).
