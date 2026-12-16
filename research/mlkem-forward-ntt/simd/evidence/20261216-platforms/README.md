# ML-KEM 0.3.0 platform comparisons, 16 December 2026

## What to run

The Rust feature `linux-x86_64-avx512` in [PR 252](https://github.com/billlza/q-periapt/pull/252) enables the chained implementation on admitted hosts. It leaves the default build unchanged. On AArch64 retain the shipping native implementation. The production control won every paired comparison against the full replacement on the Linux Arm machine.

## Rust sys API

[Direct Rust comparison](https://github.com/billlza/q-periapt/actions/runs/49715667611) measures complete calls from the safe sys interface through the actual dispatcher. Each executable contains the candidate and AVX2-only Rust builds linked to the same Cargo release archive. Two seeds × three parameter sets × three operations give 18 paired medians per host. Each median uses 31 blocks of 512 calls per tier. Both builds produced identical outputs for all 32 deterministic fixtures per level.

| Host | Runtime choice | Latency reduction vs AVX2-only | Lower latency blocks |
| --- | --- | ---: | ---: |
| EPYC 9V45 | Chained | 26.50–36.90% | 558/558 |
| Xeon 6975P-C | Chained | 26.83–37.30% | 558/558 |
| EPYC 7763 | AVX2 | −0.21–0.09% | 237/558 |

The first two hosts won all 1,116 paired blocks. On EPYC 7763 both Rust builds selected AVX2. The observed change ranged from a 0.21% increase to a 0.09% reduction in median latency. The [complete results](rust-pairs.csv) give control and candidate medians in ns/call. The timed Rust API includes the embedded key check in decapsulation. Protocol and SDK session performance are outside this measurement.

The original ZIPs, Rust driver, pinned archive, all three linked executable images and independent offline replays are in `rust-safe-api.tar.xz`. In the three timed executables, 27 of 27 operator bodies and all referenced constants match the Cargo archive. The same full-path binary assurance limitation described below applies.

## Same archives across hosts

[First run](https://github.com/billlza/q-periapt/actions/runs/49713994790) and [second run](https://github.com/billlza/q-periapt/actions/runs/49714684519) used the same Cargo and standalone archives, two randomized order seeds, 31 paired blocks per cell and 512 calls per block. Each cell measures key generation, encapsulation or decapsulation for one parameter set, host allocation and seed. The reported reduction is 100 × (1 − median of paired candidate / AVX2 latencies). The C bridge measurements include a common Python FFI boundary. All 108 medians for each archive favored the chained implementation. These observations cover six hosted allocations across four CPU models. Blocks on a single allocation share machine conditions.

| CPU | Cargo reduction | Winning blocks | Standalone reduction | Winning blocks |
| --- | ---: | ---: | ---: | ---: |
| Xeon 6973P-C | 13.44–26.77% | 558/558 | 15.39–25.60% | 558/558 |
| Xeon 6975P-C | 16.78–34.03% | 1,116/1,116 | 16.91–34.13% | 1,116/1,116 |
| Xeon 8370C | 27.67–38.28% | 558/558 | 29.11–37.90% | 558/558 |
| Xeon 8573C | 23.02–35.34% | 1,115/1,116 | 22.10–37.34% | 1,116/1,116 |

Each Rust executable also returned the active chained tier and validated 32 public fixtures per level. Each C tier passed 180 ACVP operations, 75 valid and 75 noncanonical public key checks. The [per-operation table](x86-operations.csv) preserves the build, binary hashes and individual observations. The different Ubuntu labels identify runners. The CPU records identify the hardware.

[Earlier AMD run](https://github.com/billlza/q-periapt/actions/runs/49690520103) measured the standalone archive on EPYC 9V45, with 23.34–35.76% lower latency across 18 cells and 558/558 paired wins. The other two allocations on EPYC 7763 stopped at the old AVX-512 admission test, before timing. The new workflow verifies AVX2 on those hosts and still requires a complete native AVX-512 worker.

## Build effects and the smaller 9V74 gain

[The two production-build workers](https://github.com/billlza/q-periapt/actions/runs/49715221746) at b4bb211 passed the dispatcher, object checks, SDK and FFI tests. Both ran 188 tests in the four-package command, including 35 sys tests. Rebuilding with GCC 15.2 on EPYC 9V74 yielded 2.58–13.53% lower median C-bridge latency versus AVX2. GCC 13.3 on Xeon 8370C yielded 28.30–38.67%. Each candidate won 557/558 blocks.

We then pinned both archives on one Xeon 8573C with a shared adapter design. All four measured paths passed the 180 ACVP cases. The GCC 15 archive yielded 23.61–34.84% reductions, the GCC 13 archive 25.62–36.95%. The smaller advantage seen on 9V74 did not follow the GCC 15 archive to this third host. The two archives still need a paired comparison on the same 9V74 before attributing the difference to hardware or compiler. See [paired medians](release-builds.csv) and `release-builds.tar.xz` for original artifacts, scripts, CPU data, individual samples and linked images.

## Separate operator comparisons

The following changes are incremental and use different controls from the complete tier comparison. Do not sum the gains. The original workers and a replay of the actual aggregation code are in `x86-qualification.tar.xz`.

| Source | CPU | Change | Latency reduction | Wins |
| --- | --- | --- | ---: | ---: |
| [250](https://github.com/billlza/q-periapt/actions/runs/49714954716) | EPYC 9V74 | Chained layout vs matched codec | 1.19–2.15% | 270/279 |
| 250 | Xeon 6975P-C | Chained layout vs matched codec | 3.02–4.48% | 272/279 |
| [251](https://github.com/billlza/q-periapt/actions/runs/49714953554) | Xeon 8370C | Chained layout vs matched codec | 2.71–5.32% | 275/279 |
| 251 | Xeon 8370C | Public VBMI sampler vs matched chained layout | 2.22–7.20% | 549/558 |

The other [worker on PR 251](https://github.com/billlza/q-periapt/actions/runs/49714953554/job/153144307493) reported EPYC 7763. It completed the supported AVX2 UBSan job. Its evidence is excluded from all AVX-512 measurements.

## Linked binary evidence

[Code and constant identity](LINKED_IDENTITY.md) passed for all 108 comparisons across 12 retained images. Eight fixed-schedule operators per image correspond to the earlier schedule review. The ninth samples the public matrix. The actual timed shared libraries from the second run have the same hashes as the first run for each Ubuntu label and archive. The compiled Rust executables also match. The prior AVX2 binary CT receipt is in `ci-receipts.tar.xz`. Full binary constant-time qualification of the complete active AVX-512 decapsulation path remains open.

## AArch64

[Production control](https://github.com/billlza/q-periapt/actions/runs/49714461872) holds Keccak, sampler and codecs fixed. On Linux Arm part 0xd49 the research forward transform alone increased median latency by 2.03–5.00%. Replacing all six arithmetic hooks increased it by 5.45–10.43%. The production control won 558/558 blocks against each alternative. The two seeds are from the same host. The earlier Linux and Apple measurements in `neon-previous.tar.xz` use a different control which already had the research forward transform. They answer a different question. No Apple comparison against the shipping native bridge was available in this data cut.

[Selective replacements](https://github.com/billlza/q-periapt/actions/runs/49715242523) retained the shipping forward and inverse NTT on a second Linux Arm host, part 0xd84. The production library digest matches that on part 0xd49. All seven profiles passed 180 ACVP cases each plus 252 direct product checks in total, with zero fallback calls. Comparing the two cache formulas over 128 indices × 65,536 signed inputs gave zero differences modulo 3329 and 983,800 differences in signed representation.

Among 96 active combinations of profile, operation and seed, 90 were slower. The largest improvement was 0.096% for ML-KEM-768 key generation. The 12 inactive controls varied from −0.226% to +0.046%. There is no reproducible advantage here to justify changing the shipping implementation. The raw data, counters, CPU identity, coefficient tables and replay are in `arm-selective.tar.xz`.

## CI elapsed time

[Job timestamps](codeql-times.csv) cover 33 successful CodeQL jobs. All times are UTC. Wait runs from job creation to start. Execution runs from start to completion. Workflow duration also includes setup and handoff. For #244 and #247 the final dependency chain comprised macOS Rust preparation, Linux analysis of that database and publication. For #249 Swift completed last.

| PR | Wall time | Wait on final path | Work on final path |
| --- | ---: | ---: | ---: |
| [244](https://github.com/billlza/q-periapt/actions/runs/49554497270) | 3:49:17 | 3:01:23 | 0:47:52 |
| [247](https://github.com/billlza/q-periapt/actions/runs/49553731478) | 1:18:45 | 0:33:18 | 0:45:24 |
| [249](https://github.com/billlza/q-periapt/actions/runs/49629040971) | 6:18:00 | 5:53:43 | 0:23:42 |

Queue time accounts for 2:28:05 of the 2:30:32 difference between #244 and #247. Increasing archive parallelism further could only affect part of execution time.

## Offline replay

Extract the original artifacts and verify all stored SHA-256 values. Python scripts use the standard library. They read binaries without launching them.

```sh
set -eu
sha256sum -c SHA256SUMS
for f in *.tar.xz; do tar -xJf "$f"; done
for p in host4 host5 ct_receipts3 arm3 arm4 arm5 new-ci rustdata release-ci report_host3; do
  (cd "$p" && sha256sum -c SHA256SUMS)
done
for p in host4 host5 report_host3; do
  (cd "$p" && python3 -IB replay.py.txt | cmp - replay.json)
done
python3 -IB linked_identity.py.txt host5 | cmp - linked_identity.json
python3 -IB summary.py.txt | cmp - x86-operations.csv
python3 -IB arm3/replay_arm.py
python3 -IB arm4/replay_native.py
python3 -IB arm5/replay_selective.py
python3 -IB arm5/cache_equivalence.py
python3 -IB new-ci/replay.py.txt | cmp - new-ci/results.txt
python3 -IB rustdata/replay.py.txt | cmp - rust-pairs.csv
python3 -IB rustdata/identity.py.txt | cmp - rustdata/identity.json
python3 -IB release-ci/replay.py.txt | cmp - release-builds.csv
```
