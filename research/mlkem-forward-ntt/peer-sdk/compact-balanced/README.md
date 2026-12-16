# Compact ABBA remeasurement

The [previous two-pass study](https://github.com/billlza/q-periapt/tree/cd736508d6805b3a85902e42fd674791427580e3/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-compact-integrated) found a strong order effect for short x86-64 batches. This rerun preserves the exact old and new SDK source hashes, two layout variants, seeds and five workloads. Each of the 640 blocks now executes both orders on the same worker. A fifth direct pass supplies the reference ciphertext and secret for all four timed passes.

Each QP_QUAD row gives the seed, workload, call count, block ID, new-first flag and four durations in nanoseconds. A true flag places the candidate in slots 1 and 4. A false flag places it in slots 2 and 3. The verifier sums both passes for each implementation before taking the paired percentage reduction. It then reports workload, layout, seed, two median times per call in microseconds, median paired reduction, old-outer reduction, new-outer reduction, positive blocks and total blocks. The two-call order contrast remains visible even when pooled.

Each host performs 380,928 timed encapsulations and 95,232 untimed direct calls. The test fixture supplies deterministic bytes. Warm uses an existing table and the other cases include setup and drop. Run `python3 -ISB verify.py <artifact-directory>` to recompute all summaries.

The apple directory retains the local Rust 1.98.1 run with the upstream fips204 v0.5.1 path override described in the previous study. Its five median paired reductions range from 0.89% to 1.28%. The hosted jobs use the unchanged registry lock.

## Hosted comparison · 16 December 2026

[Both Linux jobs](https://github.com/billlza/q-periapt/actions/runs/49902120638) passed. Each row covers 380,928 timed calls. Entries give the median paired reduction in elapsed time per SDK call. Each entry pools 128 blocks across two seeds and two placements.

| Platform | Warm | 8 uses | 32 uses | 128 uses | 512 uses |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux arm64 | 1.26% | 1.17% | 1.23% | 1.05% | 1.01% |
| Apple arm64 | 1.28% | 0.89% | 0.93% | 1.25% | 1.10% |
| Linux x86-64, portable C ML-KEM | 0.68% | 0.56% | 0.70% | 0.50% | 0.96% |

On each Arm host the improvement remains positive in all 20 workload, placement and order combinations after pooling seeds. On Linux x86-64, the 8-use case gives +3.26% with the control in the outer slots and −3.12% with the candidate in those slots. Changing the code placement also changes the sign in four of five pooled cases on this host. The measured x86-64 effect depends on placement and execution order. The data support the Arm improvement and leave a consistent x86-64 gain unresolved.

The Linux records preserve the timing rows, job summaries, compiler and build identifiers from the job logs. Each origin.txt links to the job and its original Actions ZIP, including the archive digest reported by the upload action. SHA256SUMS covers the extracted files in each folder. The original ZIP also contains the runner CPU report. To reproduce the three job summaries from this directory, run the following commands.

```sh
set -eu
for host in apple linux-arm64 linux-x86_64; do
  (cd "$host" && shasum -a 256 -c SHA256SUMS)
  python3 -ISB verify.py "$host" | diff -u "$host/summary.txt" -
done
```
