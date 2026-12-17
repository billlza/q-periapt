# Four-row products and the Clang 23 comparison

The raw GitHub Actions ZIPs are kept unchanged under `archives/`. Run `python3 -B replay.py` here to check each archive against `manifest.json`, reproduce all 70 SDK summaries byte for byte and rebuild the two CSVs. The replay script is offline. It reads the archives as data. The provider verifier is the repository version with the same opt-in profile entry as the measurement job.

## Source binding

* The [compiler comparison](https://github.com/billlza/q-periapt/actions/runs/50174704206) compares Clang 18.1.3 with 23.1.8 on the same b1bea18d production code. ea95d09e only adds its measurement workflow. The flags select the optional Linux x86-64 portable peer path.
* The [product comparison](https://github.com/billlza/q-periapt/actions/runs/50174711241) compares b1bea18d with bdbbb95c on the same host and compiler per job. The three measured headers match [PR 272 at 3fda9c19](https://github.com/billlza/q-periapt/pull/272) byte for byte. The changes include the GCC inverse loop directive. See the exact build and test trees inside each archive.
* The [Clang 23 Cargo archive test](https://github.com/billlza/q-periapt/actions/runs/50174861091/job/154732208537) is a separate PR merge build. It checked 25 ACVP vectors and 25 noncanonical keys for each of the two operations. This tests functional correctness. Binary timing qualification is tracked separately.

## What the timings measure

In `c.csv`, each row represents 96 blocks with four passes and 64 operations per pass. The two shared library load orders AB and BA use distinct public test data. Each block alternates ABBA or BAAB timing order. The saving is the median of 100 × (1 − B/A) over paired blocks. The two order columns separate that median by timing order. All 960 prepared encapsulation blocks favoured B. The ten placement medians ranged from 14.55% to 22.77% for application of a prepared peer, and 2.65% to 8.34% for one-shot encapsulation.

In `sdk.csv`, A and B denote builds. Each independent process compares its own Q-Periapt path with the reference on the same public inputs. The two preliminary A and B checks are replayed and excluded from timing estimates. The eight timed processes follow ABBA then BAAB. Each process has 448 paired blocks and 73,728 timed operations across seven workloads. For each workload, take the median Q-Periapt time per process across both seeds and the average of the four medians per build. The reduction is 100 × (1 − mean_B/mean_A). The order columns repeat this separately for the two groups of four. The normalized column applies the same rule to within-block ratios to the reference. The last two columns average each build's four process medians of the percentage saving versus its reference. Host and order sensitivity matter. These are shared workers, with two Clang 18 replicas on the same CPU model.

The `kem` cases measure encapsulation from encoded public keys. `direct` uses the same ContextBound SDK and changes only its ML-KEM provider. `warm`, `compact` and `full` exclude setup. The suffixes `rc` and `lc` refer to RustCrypto ml-kem 0.3.8 and libcrux-ml-kem 0.0.8 using its x86 simd256 feature. See the [comparison harness](https://github.com/billlza/q-periapt/tree/bdbbb95ca48157fb65668b48fa9e5ac62087f949/research/mlkem-forward-ntt/peer-sdk/provider-comparison). The two references are providers inside a controlled harness.

## Observations

Across the five product trials, `kem_rc` saved 4.90–8.29% and `direct_rc` saved 0.83–2.67% relative to A. Both outer schedules favoured B in all five trials for both cases. In the `kem_lc` cells the mean of the four candidate medians was 4.09–17.30% below libcrux. On EPYC 9V45 the mean moved from 1.70% slower to 4.09% faster. Verify the host-specific rows before extrapolating.

The compiler-only `direct_rc` reductions were 1.08% on Xeon 6975P-C and 1.06% on EPYC 7763. The latter host's `kem_rc` orders disagreed (+4.30%, −2.02%). No change to the global compiler default follows from those two observations. Do not add the compiler and source percentages.
