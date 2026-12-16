# Compact ABBA remeasurement

The [previous two-pass study](https://github.com/billlza/q-periapt/tree/cd736508d6805b3a85902e42fd674791427580e3/research/mlkem-forward-ntt/peer-sdk/evidence/20261216-compact-integrated) found a strong order effect for short x86-64 batches. This rerun preserves the exact old and new SDK source hashes, two layout variants, seeds and five workloads. Each of the 640 blocks now executes both orders on the same worker. A fifth direct pass supplies the reference ciphertext and secret for all four timed passes.

Each QP_QUAD row gives the seed, workload, call count, block ID, new-first flag and four durations in nanoseconds. A true flag places the candidate in slots 1 and 4. A false flag places it in slots 2 and 3. The verifier sums both passes for each implementation before taking the paired percentage reduction. It then reports workload, layout, seed, two median times per call in microseconds, median paired reduction, old-outer reduction, new-outer reduction, positive blocks and total blocks. The two-call order contrast remains visible even when pooled.

Each host performs 380,928 timed encapsulations and 95,232 untimed direct calls. The test fixture supplies deterministic bytes. Warm uses an existing table and the other cases include setup and drop. Run `python3 -ISB verify.py <artifact-directory>` to recompute all summaries.

The apple directory retains the local Rust 1.98.1 run with the upstream fips204 v0.5.1 path override described in the previous study. Its five median paired reductions range from 0.89% to 1.28%. The hosted jobs use the unchanged registry lock.
