# Prepared ML-KEM on Linux, 16 December 2026

These are the baselines before the new direct encoder. They measure deterministic ML-KEM encapsulation in isolation. The signed-policy SDK and X25519 table have separate measurements. The 270 per-cell summaries in these CSVs come from the public job logs. The [source manifest](sources.json) preserves each commit, CPU, Clang version, job and uploaded ZIP checksum.

## Both keys expanded

[Linux x86-64](https://github.com/billlza/q-periapt/actions/runs/49739490689/job/153224525989) · [Linux ARM64](https://github.com/billlza/q-periapt/actions/runs/49739490689/job/153224526520) · [Workflow](https://github.com/billlza/q-periapt/blob/633023ae4402a71865068236d68a8fe1f89cf437/.github/workflows/measure-prepared-interop.yml)

The values below are medians of RustCrypto 0.3.8 time divided by Q-Periapt time within paired blocks for ML-KEM-768. Each row spans two seeds with 32 blocks of 256 calls per seed. The native-release profile enables Rust CPU tuning and disables release overflow checks in the experiment. The other three profiles are retained in both paired CSVs.

| Host | Q-Periapt backend | Ratio | Q-Periapt faster blocks |
|---|---|---:|---:|
| Xeon 6975P-C | Portable control | 0.300–0.321 | 0/64 |
| Xeon 6975P-C | AVX2 | 1.219–1.228 | 64/64 |
| Xeon 6975P-C | Chained | 1.534–1.561 | 64/64 |
| Neoverse N2 | Portable control | 0.887 | 0/64 |
| Neoverse N2 | Native ARM | 1.864–1.865 | 64/64 |

The original portable path on x86-64 is the largest deficit in these runs. [The direct-packing comparison](https://github.com/billlza/q-periapt/actions/runs/49744626318) is separate.

## Reuse against the ordinary implementation

[Linux x86-64](https://github.com/billlza/q-periapt/actions/runs/49737634358/job/153218451366) · [Linux ARM64](https://github.com/billlza/q-periapt/actions/runs/49737634358/job/153218451023)

Each comparison uses the same implementation on both sides. Uses=0 cycles over already expanded keys. Uses=1, 2, 4 or 8 charges a new preparation per group. In the warm ML-KEM-768 comparison, time fell by 66.41–66.56% for chained x86-64 and 60.82–60.83% for native ARM. This ARM run used a Neoverse V3. The N2 result above comes from another runner and must be compared within its own job.
