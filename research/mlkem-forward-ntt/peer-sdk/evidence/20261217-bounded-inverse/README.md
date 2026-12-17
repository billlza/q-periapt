# 64-bit portable ML-KEM-768 and Compact arithmetic, 17 December 2026

The candidate in [#266](https://github.com/billlza/q-periapt/pull/266) is 7d07a3fd. This directory contains public benchmark data for review. There are no changes to shipping code in this evidence commit.

## Comparing portable kernels

Run `python3 -ISB replay.py` and compare the output with `medians.txt`. The columns after the CPU name are one-shot and prepared latency reductions in percent. Each job uses 96 paired blocks after four warm-ups. Each of four measurements in a block processes 64 inputs. For each mode the statistic is the median of 100 × (1 − candidate time / baseline time) over matched blocks. Each JSON record includes the original timed rows, compiler and source digests, check transcript and CPU identification. The ZIP digests in artifacts.json refer to the originals on GitHub Actions.

- [Initial change](https://github.com/billlza/q-periapt/actions/runs/50052263380) compares c83c9d2d with ec2aeb68.
- [Bounded first inverse layer](https://github.com/billlza/q-periapt/actions/runs/50062932596) compares the next implementation with c83c9d2d.
- [Reversed object loading](https://github.com/billlza/q-periapt/actions/runs/50064758331) uses the same two source variants as the second comparison, with a new input domain. CPU models differ on x86. The two incremental changes cannot be added. The three earlier screens share one other input domain and are excluded here.

Both architectures force generic C. The single-use test enables the optional one-shot path. AArch64 Clang retains wider arithmetic. Machine-code layout can still differ.

## SDK provider comparisons

The sdk subdirectory retains the timing pairs and release evidence for the [portable-first](https://github.com/billlza/q-periapt/actions/runs/50066974822) and [opt-in-first](https://github.com/billlza/q-periapt/actions/runs/50067402228) runs. For each ID in sdk/manifest.json, run `python3 -ISB sdk/verify.py sdk/ID/MODE MODE`, with MODE equal to portable or opt. Compare with the corresponding summary.txt. A minus sign indicates greater Q-Periapt latency. Both configurations compare against RustCrypto ml-kem 0.3.8 and libcrux-ml-kem 0.0.8. Each provider comparison uses paired passes. The two feature builds are sequential on each host, so cross-build ratios are descriptive. Full SDK rows use the same ContextBound implementation with the indicated ML-KEM provider changed. The separate release log covers 768 round trips per profile.

## Other checks

- sites.json retains the reported locations from two pinned [Linux probes](https://github.com/billlza/q-periapt/actions/runs/50051609388). Both exit 97. Keep the zero-report criterion in force.
- entry.log and bounds.log are from the [source model](https://github.com/billlza/q-periapt/actions/runs/50066606678). The source model covers the lift, table and serial arithmetic. It gives no binary timing verdict.
- mac.json contains the six historical groups of policy and credential transitions used to assess scheduling. These timings precede the new concurrency setting.
- native.json records the native Linux Rust CodeQL [paired run](https://github.com/billlza/q-periapt/actions/runs/50033919871) and [standalone run](https://github.com/billlza/q-periapt/actions/runs/50042324008). Timings cover extraction only.
