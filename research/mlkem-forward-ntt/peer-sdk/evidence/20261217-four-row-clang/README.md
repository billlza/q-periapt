# Compiler and sampler timings

## Release SDK follow-up

[Clang 23.1.8 Cargo qualification](https://github.com/billlza/q-periapt/actions/runs/50179476636/job/154748268207) passed on tree `4700ad2abd7f94a7dc539f223e27d77b49243213`. Checks included 65,536 byte pairs at 64 word offsets, 25 ACVP vectors, 12,800 three-way outputs, 25 noncanonical keys, 62 Rust unit test executions and eight doctests. The [timing job](https://github.com/billlza/q-periapt/actions/runs/50179554618) compares #272 at `5ef46f98` with #273 at `53d13397`. [The timing commit](https://github.com/billlza/q-periapt/compare/53d133970739b3e00c47201d49ad02711e801219...5d7f864980591fc63d9c9932815c0a6ddf838583) adds only the workflow and two harness files. Of the three measured headers, only prepared_peer.h changes. Its SHA-256 matches the packaged sampler.

Each cell is a percentage reduction in elapsed time. The two C columns give AB / BA load order medians. The last three columns use the complete ContextBound SDK direct_rc case, its paired RustCrypto control, and the per-block Q-Periapt to control ratio. Negative values indicate higher time or a higher ratio.

| Compiler, replica and processor | One-shot C | Prepared C | SDK | Control | Normalized SDK |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clang 18, replica 1, AMD EPYC 7763 | 1.63% / 1.63% | 5.13% / 5.15% | 0.753% | 0.475% | 0.296% |
| Clang 18, replica 2, Xeon 6973P-C | 2.89% / 3.02% | 6.36% / 6.74% | -7.274% | -5.816% | -0.025% |
| Clang 23, replica 1, AMD EPYC 9V45 | 0.76% / 0.76% | 3.74% / 3.89% | -0.271% | -0.671% | 0.258% |
| Clang 23, replica 2, AMD EPYC 7763 | 1.42% / 1.48% | 4.18% / 3.21% | 0.218% | -0.111% | 0.342% |

All four jobs passed. The candidate won 687 of 768 one-shot C blocks and 734 of 768 prepared C blocks. Median reductions range from 0.76 to 3.02% and 3.21 to 6.74%, respectively. Both within-block timing orders favoured the candidate in all eight load-order cells for each task. For direct_rc, both EPYC 7763 jobs improved and the other two jobs slowed down. Compact normalized reductions ranged from 0.34 to 1.04%, with one raw regression in the four jobs. On Xeon 6973P-C with Clang 18 replica 2, Q-Periapt rose from 67.449 to 72.355 µs and the control rose from 70.674 to 74.784 µs. The raw time increased in both execution orders. The normalized difference was only −0.025%. These estimators use different aggregation orders. The simultaneous variation of the control complicates attribution. The other Clang 18 job ran on a different CPU model. The SDK result remains mixed. Keep the sampler in draft.

The replay command for this directory is `python3 -B replay.py`. See `processes.csv` for every SDK timing slot and reference median.

## Clang noise sampler, workflow fix and compiler study

The first eight archives describe [#272](https://github.com/billlza/q-periapt/pull/272). Three additional [scheduling archives](https://github.com/billlza/q-periapt/actions/runs/50177827556) compare each isolated change with that exact C implementation. The [second Clang 23 qualification](https://github.com/billlza/q-periapt/actions/runs/50179120728/job/154747049818) is the workflow correction on 5ef46f98. The original run and the corrected run produced identical archive and consumer SHA-256 values.

Run `python3 -B replay.py` from this directory. It checks the archives in `manifest.json`, reproduces the process summaries byte for byte, checks the C results and rebuilds `sdk.csv`, `c.csv` and `provider-strata.csv`. The latter lists each seed and slot separately, with both internal execution orders. The `wins` field counts paired blocks faster than the named reference. Each block uses public deterministic inputs, so repetitions measure timing variation. The release and benchmark executables are identified separately. Positive percentages indicate lower time for the candidate.

## Choosing the new sampler

The screen at f6fb31d1 keeps the compiler constant inside each A/B comparison. Both C variants were run against 3fda9c19. The `cbd` variant packs the eight eta=2 input bits per byte into two signed coefficients using SSE2. The `pair` variant processes two Keccak states together across the rounds. The latter increased one-shot time on every host. The sampler reduced Clang one-shot time by 1.86–3.23% and prepared encapsulation by 4.45–6.56%. GCC one-shot time increased by 0.26–0.34%. Therefore [#273](https://github.com/billlza/q-periapt/pull/273) gates the sampler on Clang and the existing portable Linux x86-64 SSE2 guard. It retains the original permutation and GCC implementation. This C screen is independent of the four-row change, and their gains must not be summed.

The local script `sh local/test.sh` runs the isolated arithmetic controls at -O3 and with undefined-behavior sanitization. Its Keccak check compares the two schedules. Its sampling oracle reads each bit. The hosted comparison also checks against upstream encryption and all 25 test vectors. The `fix` folder retains the two-line patch and the output of a focused replay of the repository's launcher checks. The local check used the original test methods with the affected workflow in isolation.

## Provider comparisons

For the original five four-row jobs, select the `products-sdk` series in `provider-strata.csv` and the four B slots per job. For ordinary ML-KEM encapsulation the candidate was faster than RustCrypto in 1,280/1,280 paired blocks and faster than libcrux in 1,275/1,280. Each of the 80 host, slot, seed and timing-order medians per reference was positive. The normalized ratios describe repeated measurements with those fixture versions, enabled features and hosts.

## Original four-row data


* The [compiler comparison](https://github.com/billlza/q-periapt/actions/runs/50174704206) compares Clang 18.1.3 with 23.1.8 on the same b1bea18d production code. ea95d09e only adds its measurement workflow. The flags select the optional Linux x86-64 portable peer path.
* The [product comparison](https://github.com/billlza/q-periapt/actions/runs/50174711241) compares b1bea18d with bdbbb95c on the same host and compiler per job. The three measured headers match [PR 272 at 3fda9c19](https://github.com/billlza/q-periapt/pull/272) byte for byte. The changes include the GCC inverse loop directive. See the exact build and test trees inside each archive.
* The [Clang 23 Cargo archive test](https://github.com/billlza/q-periapt/actions/runs/50174861091/job/154732208537) is a separate PR merge build. It checked 25 ACVP vectors and 25 noncanonical keys for each of the two operations. This tests functional correctness. Binary timing qualification is tracked separately.

## What the timings measure

In `c.csv`, each row represents 96 blocks with four passes and 64 operations per pass. The two shared library load orders AB and BA use distinct public test data. Each block alternates ABBA or BAAB timing order. The saving is the median of 100 × (1 − B/A) over paired blocks. The two order columns separate that median by timing order. For the five four-row product jobs, all 960 prepared encapsulation blocks favoured B. The ten placement medians ranged from 14.55% to 22.77% for application of a prepared peer, and 2.65% to 8.34% for one-shot encapsulation.

In `sdk.csv`, A and B denote builds. Each independent process compares its own Q-Periapt path with the reference on the same public inputs. The two preliminary A and B checks are replayed and excluded from timing estimates. The eight timed processes follow ABBA then BAAB. Each process has 448 paired blocks and 73,728 timed operations across seven workloads. For each workload, take the median Q-Periapt time per process across both seeds and the average of the four medians per build. The reduction is 100 × (1 − mean_B/mean_A). The order columns repeat this separately for the two groups of four. The normalized column applies the same rule to within-block ratios to the reference. The last two columns average each build's four process medians of the percentage saving versus its reference. Host and order sensitivity matter. These are shared workers, with two Clang 18 replicas on the same CPU model.

The `kem` cases measure encapsulation from encoded public keys. `direct` uses the same ContextBound SDK and changes only its ML-KEM provider. `warm`, `compact` and `full` exclude setup. The suffixes `rc` and `lc` refer to RustCrypto ml-kem 0.3.8 and libcrux-ml-kem 0.0.8 using its x86 simd256 feature. See the [comparison harness](https://github.com/billlza/q-periapt/tree/bdbbb95ca48157fb65668b48fa9e5ac62087f949/research/mlkem-forward-ntt/peer-sdk/provider-comparison). The two references are providers inside a controlled harness.

## Observations

Across the five product trials, `kem_rc` saved 4.90–8.29% and `direct_rc` saved 0.83–2.67% relative to A. Both outer schedules favoured B in all five trials for both cases. In the `kem_lc` cells the mean of the four candidate medians was 4.09–17.30% below libcrux. On EPYC 9V45 the mean moved from 1.70% slower to 4.09% faster. Verify the host-specific rows before extrapolating.

The compiler-only `direct_rc` reductions were 1.08% on Xeon 6975P-C and 1.06% on EPYC 7763. The latter host's `kem_rc` orders disagreed (+4.30%, −2.02%). No change to the global compiler default follows from those two observations. Do not add the compiler and source percentages.
