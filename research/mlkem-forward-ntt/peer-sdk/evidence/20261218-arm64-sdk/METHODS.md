# Q-Periapt 0.3.0 · Arm and complete SDK verification

## Replay

On Linux with Python 3.11 or newer, run the following commands from the directory containing this file. Run the integrity check first. The Python replay rewrites derived tables locally. No package installation, archive extraction or remote access is required. The last command needs GCC with UBSan. The controller tests use case-sensitive temporary filenames.

```sh
sha256sum -c --strict --quiet SHA256SUMS
python3 -B -W error stability.py
python3 -B -W error model/test.py
sh local/run.sh
```

The ZIP files in `archives` are original GitHub Actions downloads. `manifest.json` binds each to its artifact ID, run, harness commit, download size and GitHub SHA-256. `runs.json` is a snapshot. A run may have several jobs with different outcomes. Read `incomplete` and `replayed_offline` before interpreting the counts. No result is imputed for a queued, interrupted or incomplete job. The outer ZIP keeps case-sensitive raw log names inside each archive. Replay consumes them directly.

## Revisions

- [#272](https://github.com/billlza/q-periapt/pull/272) at `5ef46f986971e15002765699925d75e06de04ded` is x86 A.
- [#273](https://github.com/billlza/q-periapt/pull/273) at `53d133970739b3e00c47201d49ad02711e801219` is x86 B and Arm A. The Clang x86 sampler change is a separate experiment.
- [#274](https://github.com/billlza/q-periapt/pull/274) tests Arm B at `50d7a926cd903528a60af1a1bad2cd0a7e4e56e6`. The extra commit `3c18977a0661d449d45ab868d57b6d7f2a1feece` adds the release archive check to prepared-peer CI. Original headers are under `inputs/original`, final Arm headers under `local`. The portable implementation is selected on Linux little-endian optimized AArch64 portable builds. GNU native and Apple native selection are unchanged.
- The initial Arm candidate `3faea8c15ae512dc3eb82275ba8da7e4539c40c1` used signed low products. GCC 13 UBSan reported signed overflow. See `inputs/excluded` and the [first run](https://github.com/billlza/q-periapt/actions/runs/50188544882). The fix performs low products modulo 65536 in unsigned lanes. Results for this first Arm variant are excluded regardless of outcome. Other architectures and native GNU Arm did not compile that conditional block. Check each release profile against its actual harness revision.
- The repository is the source of the full build. Harness snapshots are under `screen`, `paired` and `flow`. The provider fixture is preserved under `inputs/provider`. Use the matching workflow from the recorded Git revision for online reproduction. Hosted image changes and scheduler selection may change CPUs and timings.

## Paired SDK experiment

[Paired CI](https://github.com/billlza/q-periapt/actions/runs/50191155193) uses Rust 1.98.1, locked builds and explicit portable-one-shot plus prepared-peer. Run the public API receipt on each release first, then the independent fixture. Use a temporary copy of the test harness for synchronization. The timed operations are unchanged. The timings belong to the comparison executables. The public release receipt separately verifies 768 calls and the selected provider.

A job compares two builds on the same pinned logical CPU. Four processes, A and a from the baseline and B and b from the candidate, exchange tickets outside the timing intervals. Two repetitions use two public seeds with a warm-up and 32 retained blocks per workload. ABba, BAab, abBA and baAB balance the builds independently of the inner order with the alternative provider. Each workload has 128 matched blocks. The two seeds, four orderings, and two repetitions overlap. They are descriptive checks and do not represent eight independent hosts.

`kem_rc` and `kem_lc` isolate ML-KEM. `direct_rc` and `direct_lc` execute ContextBound SDK encapsulation, including X25519 and the application context. The suffix indicates the RustCrypto or libcrux comparison. `warm_rc`, `compact_rc` and `full_rc` execute the complete prepared peer path with no X25519 table, a Compact table or a Full table respectively. Public-key preparation and table installation occur outside the timed interval. The same SDK combines the reference ML-KEM implementation with the remaining suite. Every timed block compares the returned ciphertext and secret.

`matched.csv` records elapsed microseconds per operation averaged across the two processes for each build, the matched percent saving, the independent provider shift, and the shift in the average within-process SDK to provider time ratio. A positive saving means lower elapsed time. `sdk.csv` gives the median of these block savings and each order. It also reports the separate latency medians. Their ratio can differ from the median paired saving. AA and BB compare processes of the same executable. `spread.csv` records the lowest and highest group medians by order, repetition and seed. Its p95 columns use the inclusive 95th percentile of block averages. They describe variation between batches. `groups.csv` gives the range across job medians without pooling hosts, with a separate subset for CI-verified runs. A runner OS label does not identify a CPU model.

The early Rust libtest serial format puts the test prefix on the first BOUND line and prints a separate ok. Some jobs finished all measurements but failed the original parser. Those complete raw logs are labeled replay-only. The revised check requires exactly one named passing test, both provider bindings, 462 READY tickets, 14 warm-up acknowledgments, 448 PAIR rows, the correct order, and strictly positive durations in each process. Offline replay verifies the original and synchronized test results separately. Only jobs with complete CI summaries can enter the CI-only group.

## Primitive and release archive checks

[Primitive CI](https://github.com/billlza/q-periapt/actions/runs/50190852166) runs GCC and Clang at -O2 with UBSan and at -O3. Test inputs cover Montgomery identities, forward and inverse layers, all four public products, 25 ACVP vectors, 12,800 three-way comparisons and noncanonical keys. Each compiler uses two load orders. Each order covers 96 retained blocks of 64 calls per pass with ABBA or BAAB inside each block. Direct and prepared output bytes are compared with the existing independent upstream path. Matrix and key expansion are kept as distinct control workloads. Units in `primitive.csv` are nanoseconds per call.

[Archive profiles](https://github.com/billlza/q-periapt/actions/runs/50189409786) and the [corrected Arm musl build](https://github.com/billlza/q-periapt/actions/runs/50190852188) use the exact static archive from the public API release build. The test harness links the archive into a glibc driver, including for a musl archive. It marks 32 public fixture coin bytes with Memcheck, verifies propagation into each shared-secret byte, releases output marks for comparison, and checks all 1,120 bytes. The positive control deliberately triggers one client check with exit 99. Both real paths require 25 ACVP matches, zero diagnostics and zero suppressions. `binary.csv` records SHA-256 of each archive, release consumer and driver. This is an executed-path ML-KEM dataflow regression. It does not test physical leakage, all inputs, decapsulation or the entire linked Rust SDK. The release archive checks retain logs and hashes. The separate pre-existing Compact job's raw ZIP includes its public test probe and build objects. Offline replay only hashes these binaries and never runs them.


## Integration on the pull request

[SDK qualification](https://github.com/billlza/q-periapt/actions/runs/50191563573/job/154789951923) and [Compact and both archive profiles](https://github.com/billlza/q-periapt/actions/runs/50191563573/job/154789951904) passed on the PR merge preview `c1e99bd8daf9fe73d23f97e84c64bc32084b333b`. Its tree `922a973cfd63d06469b1a5319d3e9ec22c31959e` equals the PR head tree. Replay matches the hashes of each release archive, receipt executable and dataflow driver across the N2 research builds and V3 merge preview for the same profile. Compare `binary.csv` and `integrated_binary.csv`.

`native_providers.csv` reports a separate comparison on GNU native Arm. The same Q-Periapt SDK workload uses alternative ML-KEM providers. Lower elapsed time here compares provider choices within one build. It does not quantify the NEON change or compare complete competing SDK products. The SDK job does not record a CPU model. Do not infer one from a separate job.

`compact.csv` covers the bounded Compact arithmetic probe. Its test builds and marked boundary are described in the repository under `compact-dataflow`. Replay checks the active control and zero-error result, hashes the archived probe, and recomputes 1,024 unique public point/scalar results on 64 points using the independent integer reference. The separate functional test checks 1,024 matches and 128 unchanged rejected outputs. This scope excludes the Full table and the rest of the application.

## Additional checks

`processes.csv` exposes four process pairings for each repetition and workload. Each pXY column is the median matched reduction for baseline process X and candidate process Y. The last two columns report their minimum and maximum. They help distinguish a process-specific variation from a repeatable change. These pairings reuse blocks. No rows were discarded or reweighted after observing their timing.

`decapsulation.csv` rechecks the separately maintained PR Binary CT artifacts. The replay requires a matching merge-preview tree, active provider, exact recorded scope, a successful composition log and a working positive control for each of the three ML-KEM parameter sets. It checks both valid and invalid ciphertext test records. The [x86 GCC and Compact](https://github.com/billlza/q-periapt/actions/runs/50191563573/job/154789951499), [Clang 23](https://github.com/billlza/q-periapt/actions/runs/50191563573/job/154789951843), [Arm Binary CT](https://github.com/billlza/q-periapt/actions/runs/50191563525/job/154789953207) and [x86 Binary CT](https://github.com/billlza/q-periapt/actions/runs/50191563525/job/154789953550) artifacts are included. The file `flow/ctstats-excerpt.log` records the separate three-test CI command for implicit rejection and statistical helper tests. Those tests ran as unit tests. No new timing leakage experiment is inferred from them.
