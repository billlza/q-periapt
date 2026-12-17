# Portable C, Compact and installed macOS checks

This record accompanies [PR 266](https://github.com/billlza/q-periapt/pull/266).
The baseline is ec2aeb68. The proposed headers are in c83c9d2d.
Each Linux job forces 64-bit portable C, including on ARM.

| Phase | Source | Purpose |
| --- | --- | --- |
| prun | 69e807de | Initial candidate including Clang regressions |
| scrun | 76706a0a | Five alternatives, with wide selected |
| hrun | d7bf2389 | Independent seed domain, 96 blocks |

Each row in paired.csv contains four durations for batches of 64 calls,
in the recorded order. A is the current implementation, B is the candidate.
Mode 0 is one-shot encapsulation and mode 1 uses an existing prepared peer.
For each block take 100 times one minus the ratio of the B and A sums.
Report the median over blocks. These are within-host comparisons.
Expected output hashes use the screen prefix for prun and scrun,
and confirm for hrun. The raw CI artifacts include compiler and CPU
details. See artifacts.json for their run, source and SHA-256 bindings.

The strict Compact experiment 50051609388 failed on both architectures.
All 64 public comparisons matched per architecture. attribution.json counts
the checked arithmetic handlers targeted by the reported conditions.
Neither the diagnostic profile nor the separate Fiat experiment changes
the release profile. The installed macOS summary contains historical
release timings and interleaving checks only. New wall times are pending.

This snapshot includes 3 of the four confirmation jobs. See [the confirmation run](https://github.com/billlza/q-periapt/actions/runs/50052263380) for current status.
