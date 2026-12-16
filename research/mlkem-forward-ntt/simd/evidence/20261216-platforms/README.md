# ML-KEM 0.3.0 platform comparisons, 16 December 2026

## What to run

The Rust feature `linux-x86_64-avx512` in [PR 252](https://github.com/billlza/q-periapt/pull/252) enables the chained implementation on admitted hosts. It leaves the default build unchanged. On AArch64 retain the shipping native implementation. The production control won every paired comparison against the full replacement on the Linux Arm machine.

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

## Linked binary evidence

[Code and constant identity](LINKED_IDENTITY.md) passed for all 108 comparisons across 12 retained images. Eight fixed-schedule operators per image correspond to the earlier schedule review. The ninth samples the public matrix. The actual timed shared libraries from the second run have the same hashes as the first run for each Ubuntu label and archive. The compiled Rust executables also match. The prior AVX2 binary CT receipt is in `ci-receipts.tar.xz`. Full binary constant-time qualification of the complete active AVX-512 decapsulation path remains open.

## AArch64

[Production control](https://github.com/billlza/q-periapt/actions/runs/49714461872) holds Keccak, sampler and codecs fixed. On Linux Arm part 0xd49 the research forward transform alone increased median latency by 2.03–5.00%. Replacing all six arithmetic hooks increased it by 5.45–10.43%. The production control won 558/558 blocks against each alternative. The two seeds are from the same host. The earlier Linux and Apple measurements in `neon-previous.tar.xz` use a different control which already had the research forward transform. They answer a different question. No Apple comparison against the shipping native bridge was available in this data cut.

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
for p in host4 host5 ct_receipts3 arm3 arm4 report_host3; do
  (cd "$p" && sha256sum -c SHA256SUMS)
done
for p in host4 host5 report_host3; do
  (cd "$p" && python3 -IB replay.py.txt | cmp - replay.json)
done
python3 -IB linked_identity.py.txt host5 | cmp - linked_identity.json
python3 -IB summary.py.txt | cmp - x86-operations.csv
python3 -IB arm3/replay_arm.py
python3 -IB arm4/replay_native.py
```
