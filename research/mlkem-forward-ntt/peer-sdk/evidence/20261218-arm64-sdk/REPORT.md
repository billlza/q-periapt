# Q-Periapt 0.3.0 · Portable Arm, SDK and compiled checks

[Product PR #274](https://github.com/billlza/q-periapt/pull/274) · [Six paired jobs](https://github.com/billlza/q-periapt/actions/runs/50191155193) · [C checks](https://github.com/billlza/q-periapt/actions/runs/50190852166) · [Prepared peer CI](https://github.com/billlza/q-periapt/actions/runs/50191563573) · [Broader CI](https://github.com/billlza/q-periapt/actions/runs/50191563525)

See METHODS.md for the commit identities, workload definitions and replay commands. This snapshot preserves all timing blocks. Positive values denote lower elapsed time. The two architecture experiments have different baselines. Each row compares two builds on the same machine.

## Arm musl · #274 arithmetic versus #273

| CPU, compiler | Direct | Prepared | Compact | Full |
| --- | ---: | ---: | ---: | ---: |
| Neoverse N2, GCC 11.4 | 2.18% | 2.42% | 4.35% | 4.57% |
| Neoverse V3, GCC 13.3 | 1.67% | 1.87% | 3.21% | 3.35% |

These are the matched medians for complete ContextBound encapsulation with the RustCrypto provider control. The second direct workload with a libcrux provider control improved 2.16% on N2 and 1.62% on V3. Across the five complete workloads and both jobs, 1,278 of 1,280 blocks favored the new build. Every seed, repetition and outer order median improved in each workload. The alternative process comparisons were also positive for all 80 combinations of build pair, repetition, CPU and workload. The N2 and V3 jobs differ in compiler, operating system and hardware, so the difference in their gains cannot be assigned solely to the CPU.

The portable C experiment on N2 has larger effects. Across GCC 11.4 and 13.3 and Clang 14.0 and 18.1, one-shot ML-KEM reductions ranged from 6.06% to 12.80% with 767 of 768 winning blocks. Prepared encapsulation ranged from 14.62% to 29.83% with 768 of 768 winning blocks. The public matrix and key expansion controls stayed within 0.31% of their baseline medians by paired reduction.

## x86-64 · #273 sampler versus #272

All four completed CI jobs reported AMD EPYC 9V74. Keep the CPU model count at one for this subset. The six-job workflow passed correctness and replay. Performance is evaluated from the recorded timings.

| Compiler and job | ML-KEM | Direct | Prepared | Compact | Full |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clang 18, 1 | 1.66% | 0.31% | 0.39% | 0.53% | 0.66% |
| Clang 18, 2 | 1.62% | 0.33% | 0.35% | 0.72% | 0.63% |
| Clang 23, 1 | 1.35% | −0.30% | 0.00% | −0.88% | −0.39% |
| Clang 23, 2 | 1.34% | 0.20% | 0.14% | 0.23% | 0.27% |

In Clang 23 job 1, the Compact paired reduction was −1.78% on the first repetition and +0.31% on the second. Two processes of the identical candidate binary differed by 3.65% in the first repetition and 0.04% in the second. The raw regression is retained. Attribution to the sampler alone remains unresolved. The separate early offline replays include Intel Xeon Platinum 8573C and Xeon 6975P-C. Neither replicates the earlier Xeon 6973P-C configuration.

## Executed checks

The release ML-KEM boundary uses separate positive controls and 25 public ACVP cases each for direct and prepared encapsulation. The compiled archive, public SDK consumer and probe digests matched between the ARM N2 research build and V3 merge preview for each provider. Compact tests also reproduced the same digest on x86-64 and Arm across 1,024 public fixtures and checked 128 rejected inputs per architecture. The x86 GCC and Clang 23 archive checks also passed on the merge preview. All 12 artifact hashes matched the respective research builds. See integrated_binary.csv for per-profile identities. The separate Binary CT jobs for AArch64 native and x86-64 portable passed composition and all six platform/parameter-set checks across ML-KEM-512, 768 and 1024. The positive controls fired exactly once each. The test paths had zero reported errors or suppressions. See decapsulation.csv. These are scoped dataflow checks, with no blanket claim about physical side channels or every SDK code path.

For the independent provider comparison in native_providers.csv, the GNU native Arm SDK used 15.39% less time in direct_rc and 18.14% less in direct_lc than the same SDK substituting RustCrypto and libcrux ML-KEM respectively. The two provider controls use the same SDK composition. This comparison is separate from the changes to the portable backend.
