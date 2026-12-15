# Chained butterfly layouts on AVX-512BW

[Source 821e28bf](https://github.com/billlza/q-periapt/commit/821e28bf6dc294252018e5b25f52a6f8239a22b0) · [PR 250](https://github.com/billlza/q-periapt/pull/250) · [Native qualification 49629734149](https://github.com/billlza/q-periapt/actions/runs/49629734149)

The four small stages of a 64-coefficient tile previously restored natural order after each layer. To pass directly to the next layer, the generator labels each coefficient by its index and takes the inverse of the preceding storage permutation on the next desired order. Every pair consists of an even index and its adjacent odd index. A dword shuffle therefore moves the pair together. The wide layers use the same arithmetic with constant widths. The inverse traverses the opposite sequence and keeps the original reductions at 8 and 64. This is a research profile. The SDK selection and external encoding remain unchanged.

## Hosted Intel Xeon 6975P-C · Linux x86-64 · GCC 13.3.0

[Native job 152847228711](https://github.com/billlza/q-periapt/actions/runs/49629734149/job/152847228711) measured 31 paired blocks per operation with 512 calls per profile per block. The median forward transform took 36.54 ns with the chained layout and 74.08 ns with matched-codec, including the 512-byte input copy. The paired speedup was 2.038× with 31 wins. Median paired latency fell 50.93% (pointwise interval 50.66% to 51.05%).

Both complete-operation controls share the candidate's x1/x4 Keccak register schedule. The matched-codec control uses the prior tile schedule with the same sampling and byte codec. The upstream column compares with the vendored AVX2 arithmetic and its codec. Each reported time is the candidate's median, including the common Python call boundary. Percentages use within-block ratios.

| ML-KEM operation | Median (µs) | vs matched-codec | Wins | vs upstream AVX2 | Wins | Upstream interval (%) |
|---|---:|---:|---:|---:|---:|---:|
| 512 key generation | 5.029 | 3.98% | 31/31 | 4.10% | 30/31 | 2.91 to 4.87 |
| 512 encapsulation | 5.790 | 3.30% | 31/31 | 2.69% | 27/31 | 1.94 to 3.42 |
| 512 decapsulation | 7.372 | 4.72% | 31/31 | 1.74% | 22/31 | 0.14 to 2.13 |
| 768 key generation | 7.528 | 3.04% | 31/31 | 3.31% | 31/31 | 2.35 to 3.63 |
| 768 encapsulation | 8.310 | 3.17% | 31/31 | 2.73% | 31/31 | 2.26 to 3.72 |
| 768 decapsulation | 10.682 | 4.25% | 31/31 | 2.84% | 28/31 | 1.65 to 3.64 |
| 1024 key generation | 9.940 | 3.35% | 31/31 | 3.74% | 31/31 | 3.38 to 4.44 |
| 1024 encapsulation | 10.971 | 3.13% | 30/31 | 3.41% | 31/31 | 2.76 to 3.92 |
| 1024 decapsulation | 13.950 | 4.24% | 31/31 | 4.12% | 31/31 | 3.74 to 4.58 |

The 10th and 22nd order statistics of 31 paired reductions give nominal 97.06% pointwise intervals. All 18 lower endpoints are positive on this host. The intervals assume independent, continuous samples and have no multiplicity adjustment. The mixed local results below matter for dispatch decisions. No production dispatch changes follow from this experiment.

The archived native AVX-512, general x86-64 and Linux Arm ZIPs match the GitHub artifact digests and carry merge commit 284d270c49b7c5383006f13660e7112a37622ac0 with tree 0ff5466bf5238b9bf90e18cf6b3e8fed38b6c505. The Linux Arm run is a regression control for the NEON path. macOS was still queued when this packet was assembled. A separate Rust packaging check flagged the pinned ML-DSA dependency. The follow-up dependency revision is outside the measurements here.

## Intel Xeon Platinum 8573C · Linux x86-64 · GCC 14.2.0 · Python 3.12.16

Each local timing run was pinned to logical CPU 8 in a shared virtualized environment. All results include the input copy for the standalone transform and the Python call boundary for complete operations. The two initial runs shuffled eight profiles over 31 blocks of 512 calls per operation. Each standalone timing block contains 4,096 forward transforms. The forward microbenchmark uses its own fixed order seed 203030 in each run.

| Local comparison | Median speedup | Wins |
|---|---:|---:|
| Forward vs same-build matched-codec, run 1 | 2.199× | 31/31 |
| Forward vs same-build matched-codec, run 2 | 2.038× | 30/31 |
| Forward vs original #248 executable library | 2.028× | 23/31 |
| Wide specialization alone vs loop control | 1.073× | 23/31 |
| Chained pair shuffles alone vs loop control | 1.812× | 30/31 |
| Both changes vs loop control in the same ablation | 2.026× | 30/31 |

The ablation checked 512 inputs per direction for bit equality across all four builds. In the local compiler output, the two-table permutation count in each transform fell from 64 to 32 and each transform lost one static division instruction. The refactored control differs from the parent in the argument order of two commutative word additions. The follow-up removes this source of variation by requiring exact binary matches for both libraries.

### Complete operations

Positive numbers below denote lower latency. Each entry is the median across blocks of 100 × (1 − candidate/control). The first two columns use the same-build matched-codec control. The 101-block follow-up uses 256 calls per operation in randomized order with seed 203032. It compares the exact libraries from the unmodified parent, the candidate and the upstream AVX2 arithmetic with the register Keccak schedule held fixed. Both wall time and thread time are retained. The table uses wall time throughout.

| ML-KEM operation | Run 1 (%) | Run 2 (%) | Exact #248 (%) | Wins / 101 | Pointwise interval (%) | Upstream AVX2 (%) |
|---|---:|---:|---:|---:|---:|---:|
| 512 key generation | 8.73 | 5.73 | 3.56 | 58 | −0.94 to 7.50 | 0.32 |
| 512 encapsulation | 3.18 | 4.54 | 1.69 | 56 | −1.72 to 5.23 | −0.39 |
| 512 decapsulation | 1.75 | 1.74 | 2.72 | 60 | −0.19 to 6.34 | −0.62 |
| 768 key generation | 3.27 | −8.23 | 4.84 | 66 | 1.86 to 9.78 | 2.80 |
| 768 encapsulation | 2.19 | −0.10 | 3.76 | 61 | 0.14 to 6.70 | 2.56 |
| 768 decapsulation | 3.65 | 5.20 | 2.79 | 58 | −0.88 to 5.36 | −1.25 |
| 1024 key generation | 10.59 | 8.71 | 7.15 | 65 | 4.20 to 9.06 | 2.18 |
| 1024 encapsulation | 11.73 | 2.95 | 5.36 | 70 | 2.85 to 7.77 | 2.11 |
| 1024 decapsulation | 6.61 | 3.16 | 1.57 | 53 | −4.07 to 4.90 | 0.50 |

The 41st and 61st ordered differences give a nominal 95.40% interval for each median under independent, continuous sampling. The shared machine and repeated blocks can introduce dependence. There is no adjustment for multiple comparisons. Four lower bounds exceed zero. The 768 key generation reversal in run 2 is retained. The follow-up is exploratory. It provides a direct binary comparison without erasing either initial run.

The checked build passed 324 forward and 292 inverse polynomials, 108 cached products, 36 negacyclic ring cases, all 512 endpoint witnesses, 4,096 codec rows and 180 complete ACVP vectors per profile. The maximum absolute forward output was 16,117. The three public schedule inputs cover instrumented source behavior. No timing leakage conclusion is drawn from these throughput measurements.

## Reproduction

Run the offline check in this evidence directory with Python 3.11 or later. It verifies SHA-256 entries, library identities and batch permutations and recomputes ratios and intervals. The two local reports and any hosted reports use separate populations.

```sh
python3 replay.py > /tmp/chained-summary.json
```

For a new run on a supported native Linux host, point EVIDENCE at this directory outside the source worktree. Use the source commit above and specify an allowed logical CPU. The local inputs were materialized individually from GitHub and checked against the 184 blob IDs recorded in sources.json. The merge revision and PR head have the same Git tree.

```sh
git show 194154cae036ed146f54ede2367b25ca138332b4:research/mlkem-forward-ntt/simd/arithmetic.c > /tmp/qpn-parent.c
target=research/mlkem-forward-ntt/simd/matched/compare_aux.py
taskset -c 8 python3 -B "$target" --ubsan
taskset -c 8 python3 -B "$target" --benchmark --seed 203030
taskset -c 8 python3 -B "$target" --benchmark --seed 203031
taskset -c 8 python3 -B "$EVIDENCE/parent_pair.py" /tmp/qpn-parent.c
taskset -c 8 python3 -B "$EVIDENCE/ablation.py"
work=$(mktemp -d)
mkdir "$work/original"
cp /tmp/qpn-parent.c "$work/original/arithmetic.c"
python3 -B "$EVIDENCE/objects.py" "$work"
```

baseline.json was generated from unmodified 194154ca with the matched benchmark and seed 203030. screening.json retains an early standalone screening run before the harness integration. All quantitative comparisons in the tables use the final sources.
