# Direct comparison with the vendored AVX-512 permutations

This follow-up keeps the AVX2 arithmetic identical in all four builds. It
compares the existing AVX2 four-state Keccak, the research AVX-512F/VL
four-state implementation, the unchanged upstream AVX-512 four-state assembly,
and the unchanged upstream AVX-512 single-state plus four-state assembly.
The original [ten-profile cohort](../mlkem-forward-ntt/evidence/20261209-operators/README.md)
remains intact.

| Profile | Arithmetic | Single-state Keccak | Four-state Keccak |
|---|---|---|---|
| `upstream-avx2` | Upstream AVX2 | Upstream scalar | Upstream AVX2 |
| `upstream-arith-keccak-avx512` | Upstream AVX2 | Upstream scalar | Research AVX-512F/VL |
| `upstream-avx512-x4` | Upstream AVX2 | Upstream scalar | Upstream AVX-512F/VL/DQ |
| `upstream-avx512-x1-x4` | Upstream AVX2 | Upstream AVX-512F/VL/DQ | Upstream AVX-512F/VL/DQ |

The `x4` control isolates the four-state implementation on the same host. The
`x1-x4` control measures the complete available upstream permutation profile.
The wrapper checks CPU/OS support before either library is invoked. The C
bridge keeps the original baseline flags; ISA flags apply to the separately
assembled upstream permutation sources. The upstream assembly bytes are
unchanged and their hashes are retained.

## Complete KEM timings

Both runs use the same shared AMD EPYC 9V74 Linux host, GCC 14.2.0 and CPU 8
as the ten-profile cohort. Each of 31 randomized-order blocks performs 512
calls per backend. The denominator below is the research four-state
implementation with unchanged upstream AVX2 arithmetic. A ratio below one
means the named official AVX-512 control is faster. Values are medians of
paired block ratios.

| Complete operation | Official x4 / research, run 1 | Official x4 / research, run 2 | Official x1+x4 / research, run 1 | Official x1+x4 / research, run 2 |
|---|---:|---:|---:|---:|
| 512-keyGen | 0.974 | 0.975 | 0.901 | 0.922 |
| 512-encap | 0.985 | 0.987 | 0.912 | 0.915 |
| 512-decap | 0.957 | 0.992 | 0.890 | 0.915 |
| 768-keyGen | 0.963 | 0.967 | 0.904 | 0.904 |
| 768-encap | 0.969 | 0.978 | 0.913 | 0.913 |
| 768-decap | 0.977 | 0.979 | 0.900 | 0.901 |
| 1024-keyGen | 0.954 | 0.956 | 0.905 | 0.905 |
| 1024-encap | 0.960 | 0.961 | 0.910 | 0.912 |
| 1024-decap | 0.971 | 0.972 | 0.904 | 0.903 |

The official four-state assembly is faster in all nine median comparisons in
both runs. For ML-KEM-768, the research candidate takes approximately 2–4% more
time than that `x4` control. Enabling the official single-state permutation as
well reduces time by approximately 9–10% relative to the research profile.
The latter comparison includes the additional single-state optimization.

The improvement relative to the existing AVX2 profile is reproduced in this
cohort. Its AVX2/research ratios for ML-KEM-768 are 1.086, 1.088, 1.065 in the first run and
1.090, 1.084, 1.064 in the second. The research
code supplies an independent intrinsics implementation with the stated F/VL
target. These measurements support the specific improvement over AVX2, while
the pinned upstream AVX-512 implementations retain the lower measured times.

## Verification and retained evidence

Every build matches all 180 pinned ACVP cases byte for byte and passes 154
SHAKE128/SHAKE256 length combinations. Both official AVX-512 wrappers also
match 1634 independent four-state FIPS 202 evaluations. The UBSan run records
actual four-state calls in every complete KEM operation and separate
single-state call counts for the `x1-x4` profile. The same-ISA comparison and
the original cohort share compiler-input manifest
`76726633e86fcf1d0eedf3dd4803286cde767ab59f32b577959e3d23648ffe6d`.
The comparison's additional files have their own hashes in each report.
Compiled library hashes match between the two timing runs.

- [UBSan and correctness report](evidence/20261209/ubsan.json)
- [First paired timing run](evidence/20261209/benchmark-1.json)
- [Second paired timing run](evidence/20261209/benchmark-2.json)

Reproduce from the repository root on a supporting Linux x86-64 host:

```sh
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --ubsan
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --benchmark
```

Select an allowed CPU number on another machine. The reports record that
choice. An unsupported feature set is rejected. SDK backend selection is
unchanged by this research comparison.

## Fixed-index transfers and in-place round schedule

`--schedule` retains the four profiles above and adds three explicit research
profiles: a 4-by-4 state-I/O transpose, an in-place round schedule, and their
combination. Each theta delta is consumed before the next; rho/pi follows the
fixed 24-position cycle; chi retains only the first two original row values.
The round constants, 24-round count, SHAKE boundaries and arithmetic remain
unchanged. The original x4 implementation remains a control.

The [matched schedule cohort](evidence/20261212-schedule/README.md) binds the
compiler and harness inputs to commit
`14c3508bf84fe0b893a3daf2d91a14ba0c8824a7` (tree `30c90adb44b0938ad95c20d18df8d8357af7e381`). Two repetitions use identical
binaries, CPU affinity, compiler flags and 31 randomized blocks. The native
four-state permutation gives original/scheduled ratios of 1.1158 and 1.1572.
For complete ML-KEM-768 encapsulation, the original-research/scheduled ratios
are 1.0401 and 1.0644; the same-single-state upstream-x4/scheduled ratios are
1.0282 and 1.0430. Both comparisons have paired 95% intervals above one in both
repetitions. The upstream x1+x4 profile keeps lower complete-KEM times.

All seven profiles pass 180 ACVP cases and 154 SHAKE boundary combinations under
UBSan. The original research profile, all three ablations and both upstream x4
profiles each pass 1634 independent scalar permutation checks. Raw blocks,
paired intervals, all nine complete-KEM operations, exact binary hashes and
compiled instructions are retained in the cohort.

```sh
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --schedule --ubsan
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --schedule --benchmark
```

## Completing the single-state profile

`--schedule --x1-schedule` adds `research-scheduled-upstream-x1`: unchanged
AVX2 arithmetic and upstream AVX-512 single-state Keccak combined with the
research transpose/in-place four-state permutation. The seven original
comparison profiles remain present. This profile uses the same CPU/OS
admission as the upstream x1+x4 control.

The [matched single-state cohort](evidence/20261213-x1-schedule/README.md)
contains two repetitions with identical binaries on AMD EPYC 9V74 / GCC
14.2.0. For complete ML-KEM-768, scheduled/mixed time ratios are
1.0429–1.0701 for key generation, 1.0722–1.0826 for encapsulation and
1.0931–1.1111 for decapsulation. All six paired 95% intervals exceed one.
The upstream complete x1+x4 control has point ratios near one against the
mixed profile, and their paired intervals overlap one. All eight profiles
pass the existing ACVP, SHAKE and sanitizer qualification; complete KEM
instrumentation confirms the selected single-state and four-state calls.

```sh
python3 research/mlkem-backend-comparison/compare.py --schedule --x1-schedule --ubsan
python3 research/mlkem-backend-comparison/compare.py --schedule --x1-schedule --benchmark
```
