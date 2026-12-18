# Fused Keccak θ with upstream single-state AVX-512

This local research cohort uses one shared AMD EPYC 9V74 Linux host, CPU 8,
GCC 14.2.0 and Python 3.12. The fused profile keeps all mixed-profile
arithmetic, x1 assembly and layout controls. In each x4 round it applies
three-input XOR directly to a lane, the preceding column parity and the
rotated next parity. This removes five explicit XORs per round while
retaining fixed public indices. The production backend is unchanged.

The raw reports identify an isolated local subset commit. SOURCE.json maps
it to the upstream base, with original Git blob IDs for the 162 harness,
implementation and vector inputs. Apply the archived patch once to that
base to reconstruct the measured sources. The reports include the patched
SHA-256 manifests. Run these commands from the patched repository root.

```sh
i=0
for mode in ubsan benchmark benchmark; do
  i=$((i+1))
  taskset -c 8 python research/mlkem-backend-comparison/compare.py \
    --schedule --x1-schedule --"$mode" > "$i-$mode.json" 2> "$i-$mode.stderr"
done
```

Both benchmark processes use the same seeded order schedule. Each complete
KEM operation has 31 randomized paired blocks of 512 calls, including
Python ctypes overhead. Each permutation block contains 4096 x4 calls in C.
Run `python summarize.py` here to reproduce summary.json. The statistic is
the median across blocks of 100 × (1 − fused time / control time).
Positive values indicate reduced latency. The 10th and 22nd order
statistics give a pointwise 97.06% median interval under independent
continuous paired observations. These are descriptive on a shared host.
There is no multiplicity or serial-correlation adjustment. The local
cohort does not establish performance on other CPUs or compilers.

## Median latency reductions (%)

| Operation | vs mixed 1 | vs mixed 2 | vs upstream x1+x4 1 | vs upstream x1+x4 2 |
|---|---:|---:|---:|---:|
| x4 | 9.06 [8.01, 12.07] | 9.13 [8.02, 9.75] | 15.00 [14.05, 16.90] | 14.37 [13.61, 15.02] |
| 512-keyGen | 3.02 [2.30, 5.05] | 2.72 [2.20, 3.25] | 2.72 [1.03, 3.33] | 3.13 [2.70, 3.56] |
| 512-encap | 1.61 [-1.72, 5.94] | 1.58 [-1.24, 5.23] | -0.03 [-3.81, 3.95] | -0.84 [-3.23, 3.38] |
| 512-decap | 1.38 [0.48, 2.51] | 1.64 [0.75, 3.77] | 0.84 [-1.11, 1.70] | 3.01 [1.88, 3.72] |
| 768-keyGen | 2.21 [-1.80, 3.63] | 2.42 [-2.37, 4.47] | 2.51 [0.02, 3.39] | 2.35 [-1.42, 4.21] |
| 768-encap | 1.72 [0.25, 3.48] | 1.61 [0.08, 3.15] | 1.52 [0.75, 2.17] | 1.68 [0.10, 4.01] |
| 768-decap | 1.74 [-2.64, 4.53] | 1.26 [0.05, 2.15] | -0.11 [-2.43, 2.12] | 1.47 [0.64, 2.16] |
| 1024-keyGen | 3.15 [2.29, 5.51] | 3.30 [-1.30, 6.45] | 3.69 [3.12, 4.97] | 2.97 [1.16, 7.43] |
| 1024-encap | 3.49 [2.67, 5.32] | 2.66 [0.20, 6.44] | 4.25 [2.84, 4.68] | 4.28 [1.14, 6.65] |
| 1024-decap | 1.83 [0.09, 2.85] | 3.64 [0.76, 5.08] | 2.74 [0.61, 4.27] | 2.91 [0.89, 5.26] |
