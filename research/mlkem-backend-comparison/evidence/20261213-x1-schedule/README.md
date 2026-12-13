# Scheduled four-state Keccak with native single-state Keccak

The mixed profile retains the existing AVX2 arithmetic and the research
transpose/in-place four-state permutation. It replaces the scalar single-state
permutation with the unchanged vendored AVX-512 assembly. The four-state
operator bytes, absorption, domain separation, squeezing and complete KEM
routines are preserved. This separates the remaining single-state cost from
the four-state schedule comparison.

Both timing repetitions use AMD EPYC 9V74, GCC 14.2.0, CPU 8, identical
compiler inputs and identical shared-library bytes. Each of 31 randomized
blocks contains 512 complete calls per profile. All seven previous profiles
remain in each block alongside `research-scheduled-upstream-x1`.

The table gives paired median reference/mixed time ratios. Values above one
favor the mixed profile. The two columns within each group are separate
repetitions.

| Complete operation | Scheduled / mixed, 1 | Scheduled / mixed, 2 | Upstream x1+x4 / mixed, 1 | Upstream x1+x4 / mixed, 2 |
|---|---:|---:|---:|---:|
| 512-keyGen | 1.102697 | 1.057158 | 1.028921 | 1.004199 |
| 512-encap | 1.058437 | 1.062673 | 1.016375 | 1.001788 |
| 512-decap | 1.071666 | 1.073850 | 1.021285 | 1.007481 |
| 768-keyGen | 1.042919 | 1.070051 | 1.003426 | 0.991789 |
| 768-encap | 1.072210 | 1.082626 | 0.996522 | 1.020519 |
| 768-decap | 1.111066 | 1.093145 | 0.991950 | 0.995364 |
| 1024-keyGen | 1.036862 | 1.075275 | 0.986931 | 1.003861 |
| 1024-encap | 1.052092 | 1.041923 | 0.981584 | 1.007701 |
| 1024-decap | 1.074789 | 1.069355 | 1.005881 | 1.012766 |

For ML-KEM-768 the scheduled/mixed ratios are 1.0429–1.0701 for key
generation, 1.0722–1.0826 for encapsulation and 1.0931–1.1111 for
decapsulation. All six paired bootstrap 95% intervals lie above one. The
mixed profile reduces these complete-call times by approximately 4.1–6.5%,
6.7–7.6% and 8.5–10.0%, respectively. Against the existing AVX2 profile,
the time ratios are 1.1927–1.2011, 1.1730–1.2249 and 1.1863–1.1931.

The upstream x1+x4 control and the mixed profile are close in these
ML-KEM-768 observations: their point ratios are 0.9918–1.0034,
0.9965–1.0205 and 0.9919–0.9954, with all six paired intervals spanning one.
These observations concern this shared AMD host and the stated compiler.

## Correctness and source binding

All eight builds pass 180 pinned ACVP cases and 154 SHAKE length-boundary
cases under UBSan. Every research four-state build, including the mixed
profile, passes 1634 independent scalar FIPS 202 evaluations. The two upstream
AVX-512 controls pass the same permutation checks. Instrumented complete KEM
calls confirm that the mixed and full upstream profiles execute identical
single-state call counts, while the mixed and scheduled profiles execute
identical four-state call counts for all nine operations. Compilation treats
warnings as errors. The three retained stderr files are empty.

`summarize.py` independently checks all 126 complete-KEM paired medians and
win counts against the raw blocks, checks source and binary identity, and
computes 20,000-resample paired percentile intervals with seed 20261213.
`SOURCE.json` binds the measured parent, exact gzip-compressed implementation patch and
163 input files in `source-bundle.tar.gz`. The patch and archived input bytes
identify the measured implementation independently of a later publication
commit. The upstream assembly and original four-state operator are retained
unchanged.

- [Sanitizer and correctness report](ubsan.json)
- [First paired timing repetition](benchmark-1.json)
- [Second paired timing repetition](benchmark-2.json)
- [Independent recomputation](summary.json)
- [Exact source mapping](SOURCE.json)

Reproduce the mixed comparison on a supporting Linux x86-64 CPU:

```sh
python3 research/mlkem-backend-comparison/compare.py --schedule --x1-schedule --ubsan
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --schedule --x1-schedule --benchmark
python3 research/mlkem-backend-comparison/evidence/20261213-x1-schedule/summarize.py
```

Choose an allowed CPU on another host. The mixed profile requires the
existing AVX2 prerequisites and AVX-512F/VL/DQ CPU/OS admission. Its build
keeps baseline x86-64 C flags and isolates the upstream assembly ISA flags.
The native workflow runs this explicit profile with all existing controls.
