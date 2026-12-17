# Q-Periapt 0.3.0 ARM64 evidence, 17 December 2026

This snapshot accompanies [#262](https://github.com/billlza/q-periapt/pull/262), stacked on [#261](https://github.com/billlza/q-periapt/pull/261). The default provider is unchanged. The new Cargo feature `aarch64-one-shot` applies to AArch64 Linux GNU and macOS. The change keeps the native assembly and checks all 768 public coefficients during one decode. Android and iOS keep the original implementation.

## What reached the public SDK

Median paired reductions in wall time. A positive value favors the candidate. The timings describe work on these machines only.

| Platform | ML-KEM-768 encapsulation | Public signed-policy ContextBound encapsulation | Public blocks won |
| --- | ---: | ---: | ---: |
| Linux ARM64 Neoverse-N2, GCC | 2.2760% | 0.2719% | 61/64 |
| Linux ARM64 Neoverse-N2, Clang | 2.3418% | 0.2107% | 59/64 |
| Local Apple ARM64, Clang | 3.0430% | 0.2735% | 401/512 |

The primitive measurement uses the same native provider with or without one public decode in a C fixture. The public call uses separate release executables, the ordinary caller API, platform randomness, X25519 and the existing combiner. It excludes policy admission at startup, key generation and decoding the outer 1,216-byte recipient representation. Each release executable completed 128 round trips before timing. Each sequence uses 64 timed groups of 64 different recipients, with a further 64 warm-up recipients. Recipients repeat within each matched comparison. Each process receives the same input order. No key material is required to replay the timings.

The first Apple sequence had opposite order estimates (-1.239% and +1.862%). Eight additional sequences alternated the starting order using the same 4,160-recipient corpus. The table pools only these repeats. The two order medians were +0.277% and +0.269%. The original series is included separately. A further four runs also changed the combiner implementation, with a smaller 0.164% reduction versus default. This last variant is excluded from the candidate. These measurements use one local machine and hosted runners. Blocks from one machine are dependent observations.

## How to replay

Use Python 3.11 or later from the unpacked directory.

```sh
python3 -ISB verify.py
```

The script checks every path and SHA-256 digest in the manifest, replays the raw timing blocks and requires exact agreement with the stored summaries and `results.csv`. Source receipts identify the hosted jobs and artifact digests. The raw log extracts omit runner timestamps and unrelated setup text. The manifest checks file integrity within this package. The hosted run URLs and Git commit IDs provide the independent reference. Rebuilding uses the listed Git revisions and their existing toolchains. The archive contains sources and logs for these experiments, without the third-party toolchains or full project history.

The CSV reports separate medians for each arm, then the median of paired percentage reductions. For each four-batch block the reduction is 100 times one minus the candidate sum divided by the control sum. The two time medians need not give the same ratio. The order columns split outer and inner candidate placement. Timings are in microseconds per operation.

## Experiments and controls

| Directory | Source | Interpretation |
| --- | --- | --- |
| arm | [49974227629](https://github.com/billlza/q-periapt/actions/runs/49974227629) | Portable C, two public SHAKE states with and without sample compaction. The ordinary NEON pair regressed on Neoverse-V3. The SHA3-enabled pair with compaction saved 5.41–5.90% there. |
| linear | [49975181733](https://github.com/billlza/q-periapt/actions/runs/49975181733) | Portable C, scalar SHAKE for ordinary NEON or two states with SHA3. Compare compaction alone and compaction with vector decode. |
| native | [49975749324](https://github.com/billlza/q-periapt/actions/runs/49975749324) | Native arithmetic and assembly. The selected decode keeps the upstream matrix. Replacing it increased time by 9.50–9.93% on N2. |
| sdk | [49975340232](https://github.com/billlza/q-periapt/actions/runs/49975340232) | Portable candidate in a disposable SDK fixture. It lost to the native default by 5.05–5.49% on N2. |
| native-sdk | [49975840818](https://github.com/billlza/q-periapt/actions/runs/49975840818) | Fixed-input SDK fixture, 2,048 timed recipients and 64 warm-ups, two seeds. The direct C control isolates the native change. The default control uses the usual SDK backend. |
| real | [49976524705](https://github.com/billlza/q-periapt/actions/runs/49976524705) | Independently linked executables and signed-policy public API. The x86 job is a compatibility check. |

The portable control is the single-decode C implementation in #261 with SHA-256 `643ad2033d812db9cc941e84d1653f5266d6fd68e7aff0edb32a336bbc2ef361`. Local first-stage runs preceded the POSIX include-order adjustment for Linux. The generated C additions have the same hashes across the matching local and hosted layouts. In the C experiments AB and BA reverse function definition order. Each layout contains 64 groups per comparison. `relative` takes the first experiment variant as control and the second as candidate. Each O2 UBSan and O3 build checks the 25 bundled ACVP encapsulation examples, 12,800 paired inputs, 25 malformed keys and 2,048 public matrices. The first study additionally checks 1,024 permutation pairs. Later studies check all 768 positions at 0, 3328, 3329 and 4095.

The peer measurements swap only the ML-KEM implementation inside one SDK test. They use RustCrypto ml-kem 0.3.8 and libcrux-ml-kem 0.0.8 with simd128. The context, deterministic inputs, X25519 and hash remain common. In the native fixture the measured reductions against these adapters were 15.73–15.78% and 20.28–20.30%. These figures cover this configuration and these versions. The default-control comparison includes different FFI adapters. Within the matched direct C adapter the reductions were 0.249% and 0.263%.

## Source and CI

The implementation patch in `real` applies to 105697bc0cfb07b3fb472841e163d20841ab9c42. Its 12 output files were checked against 2b2903437ac7fdcafa3ef1ef6bdde864d504c400. The seven build, feature, test and C inputs in the release trial are identical to the corresponding files of this PR. The 132 Linux source and publication tests used e32f807bdf0181bd3472452695b8de131f0b62ed. The subsequent commits changed the sys README and x86 CI scheduling only. The Mac offline build used a local source tree for fips204 0.5.1. Linux Cargo jobs used the committed lockfile without a dependency override. The Apple rebuild after synchronizing the inactive x86 header reproduced the same executable.

The `ci` folder includes the original #258 errors and targeted checks on 72949d4605921650959527ce4e5f2ebe62026823, plus the #261 Linux qualification. The PR status snapshot records completed and outstanding checks separately. The experimental native option has no default promotion or new binary timing qualification in this package. A cumulative stack bound remains outstanding.

The [original x86 job](https://github.com/billlza/q-periapt/actions/runs/49977615742/job/154050782607) passed all three AVX2 comparisons. Its three Chained tests stopped at the CPU and OS prerequisite. The [ARM64 Linux job](https://github.com/billlza/q-periapt/actions/runs/49977615742/job/154050782390) passed. The [updated workflow](https://github.com/billlza/q-periapt/actions/runs/49979215915) checks three hosted x86 CPU configurations. It requires at least one native runner to pass all six differential tests and the SDK round trip. A failed admitted job still fails the aggregate. The offline gate test covers all 32 status and output combinations. On the test merge of 2b2903437ac7fdcafa3ef1ef6bdde864d504c400, two Xeon 6975P-C runners and one Xeon Platinum 8573C each completed the 37 sys tests and 7 prepared-peer SDK tests. See the three dispatch logs in `ci`. The gate can be replayed separately using `python3 -ISB ci/test_dispatch.py` on a machine with Bash.

## CodeQL quality-stage measurements

[The hosted comparison](https://github.com/billlza/q-periapt/actions/runs/49976058330) used three retained Rust databases and independent profile receipts from [49552975832](https://github.com/billlza/q-periapt/actions/runs/49552975832). The workflow pins both input archives for each target. Each arm unbundled its own copy, cleared caches and ran the same three extraction coverage checks under CodeQL CLI 2.27.7 with four threads and 14,000 MB. A runs three queries. B collects the three result sets in one query. Each duration includes running, decoding and parsing these results.

| Rust target | Order | Rows including duplicates | Separate (s) | Combined (s) | Reduction |
| --- | --- | ---: | ---: | ---: | ---: |
| Linux native | AB | 46,081 | 516.851 | 407.445 | 21.17% |
| Windows | BA | 36,621 | 512.289 | 480.482 | 6.21% |
| Wasm | AB | 38,350 | 500.271 | 380.128 | 24.02% |

The hosted job compared complete row multisets against the original profile, including occurrence counts. The offline check verifies counts, multiset digests, order and elapsed-time arithmetic in the receipts. One comparison per target supports a stage-specific observation. The dataset creation, full analysis suite and publication stages are outside the timing interval. The three profiles normally run in parallel.

The patch `ci/258.patch` applies to 72949d4605921650959527ce4e5f2ebe62026823 and yields the four changed files at 2a9c9b77f77c008da9900ff5436ee090ebeaf031. This revision extends the macOS collection strategy to the three targets above and limits online Gradle consumer builds to one worker. The previous Android preparation hit HTTP 429 in three attempts. The offline jobs still use the same-run verified seed. See the [PR workflow](https://github.com/billlza/q-periapt/actions/runs/49978713898) for live device status and the [dedicated Linux checks](https://github.com/billlza/q-periapt/actions/runs/49978668447) for the tooling tests. The per-target runs use retained source inventories and leave the production query suite intact.


[Linux verification](https://github.com/billlza/q-periapt/actions/runs/49978668447/job/154054196358) checked out 2a9c9b77 and passed 501 CodeQL tooling tests and 328 Android tests with Python 3.14.7 and warnings promoted to errors. [The separate cold classpath check](https://github.com/billlza/q-periapt/actions/runs/49978668447/job/154054195882) ran Gradle help with a fresh home in 44 seconds and reused it offline in 6 seconds. The two commands exercise different conditions. They check dependency availability. On 72949d46, both [Rust 1.90.0](https://github.com/billlza/q-periapt/actions/runs/49974698047/job/154041170743) and [Rust 1.98.1](https://github.com/billlza/q-periapt/actions/runs/49974698047/job/154041170640) passed all 408 selected enrollment tests.
