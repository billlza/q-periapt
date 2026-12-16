# Q-Periapt 0.3 prepared-peer measurements · 16 December 2026

The raw observations are grouped by machine and experiment. No samples were removed after timing. The Linux files retain the measurement lines from the jobs below with GitHub timestamps and unrelated setup and cleanup output removed. All measurements are local comparisons against a control on the same host. Do not add percentages across tables.

## Public SDK operations

[Source](https://github.com/billlza/q-periapt/tree/a235ad8b8a05fb523d406a8afbd754a5b66b7f39/research/mlkem-forward-ntt/peer-sdk/public-client) · [x86-64](https://github.com/billlza/q-periapt/actions/runs/49770279440/job/153326989049) · [ARM64](https://github.com/billlza/q-periapt/actions/runs/49770279440/job/153326988546)

Each host completed 143,424 round trips. In each block all four arms use the same fresh recipient and independent OS randomness. The timer includes preparation, optional X25519 table setup, encapsulation and peer destruction. Key generation and verification by decapsulation are outside the timer. Each seed visits all 24 permutations of the four arms at each batch size. The two numbers per cell are median paired latency reductions relative to ordinary SDK calls, in seed order 203044 and 203045.

| Uses and option | Linux x86-64 | Linux ARM64 |
| --- | ---: | ---: |
| 2, ML-KEM only | 9.632%, 9.442% | 8.727%, 8.399% |
| 8, Compact | 26.83%, 25.875% | 30.879%, 30.773% |
| 512, Full | 46.705%, 46.438% | 50.436%, 50.432% |

The Mac public-client run is an earlier local observation with an offline dependency snapshot. It is retained separately. Each public.log identifies the backend. The counts in the summary are reconstructed from the rows. Equality checks ran in the original Rust test.

## Fixed fixtures for the SDK

[Source](https://github.com/billlza/q-periapt/commit/3f5da1ffe99655efc452712d01a3c87f4194d3f1) · [x86-64](https://github.com/billlza/q-periapt/actions/runs/49835352452/job/153554154970) · [ARM64](https://github.com/billlza/q-periapt/actions/runs/49835352452/job/153554155530)

The compact and full logs are deterministic paired measurements, 60,032 pairs per mode per host. The jobs ran Compact and then Full and printed two seeds for each. Each mode has a separate ordinary-call control. The nine workloads include individual components and batch sizes. OS entropy acquisition is excluded. The direct timing files contain the QP_ROW lines in their original order. Each summary row gives seed, workload, uses, the two median times in microseconds per call, median paired saving in percent, savings by execution order, and win count out of 32.

## Portable C experiments

[Four-way source](https://github.com/billlza/q-periapt/tree/6796f73c057594ff49c400aecc2ce7873b614a3b/research/mlkem-forward-ntt/peer-sdk/fold) · [x86-64](https://github.com/billlza/q-periapt/actions/runs/49769182012/job/153323261776) · [ARM64](https://github.com/billlza/q-periapt/actions/runs/49769182012/job/153323261275)

Each fold.log compares the control, first-layer fold, 32-bit compression split and both changes. Each of two seeds has 48 paired blocks with all 24 execution orders twice and 256 applications per arm. The harness checks ciphertext and shared-secret equality. Only the first-layer fold improved both Linux cohorts. The split increased Linux latency and was excluded. The Mac bounds.log is an exploratory check of the four-way experiment's generated arithmetic.

[Integrated source](https://github.com/billlza/q-periapt/commit/b911a4408a966a8e302d682c27cb34d4de674093) · [Harness](https://github.com/billlza/q-periapt/tree/d1a39f89bf19e8a093e788296db07ed12ea84e50/research/mlkem-forward-ntt/peer-sdk/pair) · [Linux run](https://github.com/billlza/q-periapt/actions/runs/49837391369)

The integrated header reuses the upper half of the existing table. Its SHA-256 differs from the pilot. Both sources are pinned in the two-arm harness. Each integrated.log has 64 measured blocks per seed, 32 per execution order, 512 prepared applications per arm per block. The comparison checks all 1,120 output bytes per application. The timer excludes preparation, operating-system randomness, X25519 and the hybrid combiner. Each RESULT reports the seed, implementation, median microseconds per application, median percentage latency reduction, wins and total blocks. The checks use public fixtures and do not measure leakage.

## Independent checks of the integrated source

The Mac run verified all 182 relevant source blobs against [47dc6311](https://github.com/billlza/q-periapt/commit/47dc63113b5e5a846f072eac0fea76dab309c3c1). This set covers the native-sys src and vendor directories, the ML-KEM-768 vector file and both check files. The portable C check passed at O2 with undefined-behaviour instrumentation and at O3 on Apple Silicon. The same check also passed with Apple Clang's `-arch x86_64` under Rosetta. The translated run is a correctness check only. The six object hashes in cross-check.log are compile-only checks of the isolated inverse header with Apple Clang 21, C99, O3 and freestanding targets.

On the Mac, 93 of 128 matched blocks favoured the integrated candidate. In each of the two seeds the median saving remained positive in both execution orders. The order.txt rows separate control-first (01) and candidate-first (10) blocks. These are descriptive observations for this build and host.

The integrated Linux run completed on [arm64](https://github.com/billlza/q-periapt/actions/runs/49837391369/job/153561414466) and [x86-64](https://github.com/billlza/q-periapt/actions/runs/49837391369/job/153561415245). Arm64 won 127/128 paired blocks with median reductions of 2.092% and 1.987%. x86-64 won 124/128 with reductions of 1.618% and 1.760%. Across the three hosts, all twelve host/seed/order strata had positive median reductions. Both Linux jobs passed the release SDK builds and arithmetic checks. Each integrated-ci.txt links to the corresponding job and artifact and includes selected result lines. The SHA-256 printed by the upload action refers to its archive.

## Replay

Run `sh verify.sh` from this directory with Python 3.11 or later and shasum. The script verifies stored checksums and recomputes the summaries from their observations. The four workloads are distinct. The runs use small host samples and do not establish a universal switching threshold.
