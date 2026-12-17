# Matched operator measurements, 9 December 2026

The two retained runs use the same ten compiled libraries on one shared Linux
x86-64 host reporting an AMD EPYC 9V74 80-Core Processor. GCC 14.2.0 compiles the
C bridge at `-O3 -march=x86-64 -msse2`. The process is pinned to CPU 8. Each of
31 blocks randomizes backend order, and each complete-KEM batch makes 512
calls. The Python/C boundary is included for every backend.

[First run](benchmark-1.json), [second run](benchmark-2.json),
[UBSan and correctness](ubsan.json), [compiled instructions](compiled-instructions.json)
and [the corresponding disassembly](keccak-avx512-disassembly.txt) retain the
source identities, library hashes, inputs and raw measurements. Library hashes
match between the timing runs. The disassembled AVX-512 library has the same
hash as that profile in both timing reports.

The compiler-input manifest SHA-256 is
`76726633e86fcf1d0eedf3dd4803286cde767ab59f32b577959e3d23648ffe6d`.
It covers the research sources, bridge and pinned vendor files. The separately
recorded vector hashes bind the public FIPS 203 cases.

## Replacing only four-state Keccak in the AVX2 profile

The denominator is `upstream-arith-keccak-avx512`: unchanged upstream AVX2
arithmetic with the research four-state AVX-512F/VL permutation. The numerator
is the complete upstream AVX2 profile. A ratio above one favors the research
permutation. All medians are taken from paired block ratios, rather than from
a ratio of independently pooled times.

| Complete operation | Run 1 ratio | Run 2 ratio | Wins in run 1 | Wins in run 2 |
|---|---:|---:|---:|---:|
| ML-KEM-512 key generation | 1.091 | 1.079 | 31/31 | 24/31 |
| ML-KEM-512 encapsulation | 1.075 | 1.061 | 28/31 | 22/31 |
| ML-KEM-512 decapsulation | 1.055 | 1.039 | 29/31 | 25/31 |
| ML-KEM-768 key generation | 1.084 | 1.094 | 27/31 | 28/31 |
| ML-KEM-768 encapsulation | 1.101 | 1.109 | 29/31 | 31/31 |
| ML-KEM-768 decapsulation | 1.066 | 1.078 | 28/31 | 30/31 |
| ML-KEM-1024 key generation | 1.114 | 1.114 | 29/31 | 27/31 |
| ML-KEM-1024 encapsulation | 1.090 | 1.104 | 31/31 | 28/31 |
| ML-KEM-1024 decapsulation | 1.057 | 1.090 | 25/31 | 29/31 |

The vendored source also supplies official AVX-512 permutations. The separate
[same-ISA comparison](../../../mlkem-backend-comparison/README.md) retains both
the official four-state-only and official single-state-plus-four-state
profiles. The table above compares against the existing AVX2 control.

## Contribution of the two research operators

These ratios use the portable bridge as numerator. The first two columns use
`combined-avx512`, with the research Montgomery NTT and research AVX-512
four-state Keccak. The last two use upstream AVX2 arithmetic plus that research
Keccak. The latter therefore includes upstream arithmetic improvements.

| Complete operation | Own NTT + Keccak, run 1 | Own NTT + Keccak, run 2 | AVX2 arithmetic + own Keccak, run 1 | AVX2 arithmetic + own Keccak, run 2 |
|---|---:|---:|---:|---:|
| 512-keyGen | 1.664 | 1.664 | 2.704 | 2.694 |
| 512-encap | 1.399 | 1.439 | 2.860 | 2.881 |
| 512-decap | 1.374 | 1.344 | 2.655 | 2.654 |
| 768-keyGen | 1.639 | 1.613 | 2.737 | 2.723 |
| 768-encap | 1.421 | 1.419 | 3.007 | 3.006 |
| 768-decap | 1.385 | 1.406 | 2.646 | 2.666 |
| 1024-keyGen | 1.625 | 1.598 | 3.525 | 3.466 |
| 1024-encap | 1.452 | 1.430 | 3.514 | 3.498 |
| 1024-decap | 1.486 | 1.485 | 2.810 | 2.847 |

The two-state SSE2 Keccak and all arithmetic-only controls remain in both raw
reports. For ML-KEM-768, the SSE2 combined profile gives portable/candidate
ratios of 1.240, 1.150, 1.160 in the first run and
1.224, 1.148, 1.162 in the second.

## NTT mechanism and verification

The lazy Montgomery product replaces three vector multiplications and four
arithmetic/logical instructions with three multiplications and one subtraction.
Both products give the same residue modulo 3329. The lazy result is bounded by
2496 in magnitude on every signed 16-bit input; the seven-layer transform stays
within 20800 for the original input contract.

The isolated NTT measurement runs 4096 transforms in C per batch, including an
identical 512-byte input copy. Three-layer Shoup/Montgomery paired median ratios
are 1.259 and 1.339. The complete-KEM results above
measure how much of that local improvement survives in the full operation.

Each NTT profile checks 8,323,072 signed twiddle products and 324 independent
polynomial evaluations. Each new Keccak profile checks 1634 four-state inputs
against scalar FIPS 202 rounds. All ten builds pass the same 180 ACVP cases and
154 SHAKE128/SHAKE256 length combinations, including rate boundaries, multiple
blocks and output tails. The SHAKE128 check also verifies released context
bytes. UBSan counts actual selected-kernel calls from all nine KEM operations.

In the inspected GCC binary, the AVX-512 permutation's round body contains 29
`vprolq` and 35 `vpternlogq` instructions, uses registers through `ymm31`, and
has one public round-counter back edge. This is an instruction inspection of
the measured binary. It does not establish a general binary constant-time
proof, and these KEM timings do not measure persistence or application delivery.

Reproduction on a machine supporting the selected instruction sets:

```sh
taskset -c 8 python3 research/mlkem-forward-ntt/verify.py --avx512 --avx2 --ubsan
taskset -c 8 python3 research/mlkem-forward-ntt/verify.py --avx512 --avx2 --benchmark --calls-per-batch 512
```

Choose an allowed CPU number on another host. The reported affinity records
that choice. Requesting an unsupported AVX-512 profile fails explicitly.
