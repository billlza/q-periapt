# Fixed-index state transfers and in-place Keccak rounds

Four independent Keccak states occupy the four 64-bit lanes of each 256-bit
vector. The scheduled profile keeps that representation and changes its register
schedule and boundary transfers. Six 4-by-4 transposes load and store the first
24 words of each state; the last word keeps the scalar transfer. Each transpose
uses fixed unaligned loads, lane unpacking and half-vector permutations.

Within each round, the five column parities are computed before any state word
changes. One theta delta is then applied to its five words at a time. Rho and pi
follow the fixed 24-position cycle, retaining one displaced vector. Chi keeps
the first two vectors of each row while replacing the row in place. The round
constants, all 24 rounds, SHAKE absorption and squeezing, and AVX2 arithmetic
are unchanged. The isolated function still requires AVX-512F/VL. The original
research profile and both individual ablations remain available.

## Source and measurement contract

The compiler and harness inputs match implementation commit
`14c3508bf84fe0b893a3daf2d91a14ba0c8824a7` (tree `30c90adb44b0938ad95c20d18df8d8357af7e381`) byte for byte. The
[source receipt](source-validation.json) checks all 159 inputs against that
tree. The compiler-input manifest is
`8049e785f015ed229a2aaf4c899041c8b74828cdffcb36570d9a489ef45100c0`.
The timing reports retain their checkout parent and every input hash. All seven
compiled-library hashes match between the two repetitions.

Both repetitions use the same AMD EPYC 9V74 host, GCC 14.2.0, CPU affinity 8,
and the existing baseline C flags. ISA attributes apply to the selected
permutation; the upstream arithmetic and assembly controls keep their previous
flags. Each complete KEM operation uses 31 randomized-order blocks of 512
calls per profile. Each permutation block performs 4096 native calls and all
profiles must reach the same final state. The paired ratios divide the reference
time by the scheduled profile's time in the same block; values above one favor
the scheduled profile. The reports include every block.

## Complete ML-KEM-768 calls

Each cell gives the first and second repetition's median paired ratio.

| Reference / scheduled profile | Key generation | Encapsulation | Decapsulation |
|---|---:|---:|---:|
| Existing AVX2 | 1.1305 / 1.1380 | 1.1263 / 1.1441 | 1.0845 / 1.0845 |
| Original research x4 | 1.0033 / 1.0374 | 1.0401 / 1.0644 | 1.0244 / 1.0243 |
| Upstream AVX-512 x4 | 0.9933 / 1.0043 | 1.0282 / 1.0430 | 1.0119 / 1.0069 |
| Upstream AVX-512 x1+x4 | 0.9290 / 0.9473 | 0.9414 / 0.9547 | 0.9356 / 0.9111 |
| Transpose only | 1.0175 / 1.0298 | 1.0173 / 1.0512 | 1.0132 / 1.0130 |
| In-place rounds only | 1.0181 / 1.0401 | 1.0508 / 1.0563 | 1.0201 / 1.0184 |

The scheduled profile improves encapsulation and decapsulation over the original
research profile in both repetitions; their paired 95% bootstrap intervals lie
above one. Its encapsulation ratios against the same-single-state upstream x4
control also have intervals above one. The first key-generation interval against
the original research profile includes one, so the two runs do not establish a
consistent gain for that operation. The upstream x1+x4 profile retains lower
complete-KEM times. It additionally accelerates the single-state permutation,
which the scheduled profile leaves unchanged.

The [summary](summary.json) provides all nine parameter-set/operation pairs,
all six reference profiles, paired win counts and 20,000-resample percentile
intervals. These measurements describe this shared host and the specified
binaries. The scheduled implementation remains an explicit research profile.

## Permutation and compiled instructions

The original research kernel divided by the scheduled kernel gives median
ratios 1.1158 and 1.1572. Their paired 95% intervals are [1.0494, 1.1772] and
[1.1013, 1.2387]. The corresponding ratios for the existing AVX2 kernel are
1.6383 and 1.6367. Transpose-only/scheduled ratios are 1.1011 and 1.0881;
in-place-only/scheduled ratios are 1.1270 and 1.1459.

GCC 14.2 emits 418 instructions for the original function and 329 for the
scheduled function. The round loop has 30 and 17 stack-memory operands,
respectively. Each function retains one conditional branch that advances the
public 24-round loop. These are properties of the recorded binaries; the
instruction inspection does not constitute a general constant-time proof.

## Functional checks

All seven profiles pass the existing 180 ACVP complete-KEM cases and 154 SHAKE
length-boundary combinations under UBSan. The original research profile, three
schedule profiles and both upstream x4 profiles each pass 1634 evaluations
against independent scalar FIPS-202 rounds. The instrumented builds retain
identical x4 call counts for each complete KEM operation; the x1+x4 control also
records its single-state calls. Timing builds omit the counters.

## Reproduce

On a Linux x86-64 CPU with the admitted AVX2 and AVX-512 features, select an
allowed CPU in place of 8 if necessary:

```sh
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --schedule --ubsan
taskset -c 8 python3 research/mlkem-backend-comparison/compare.py --schedule --benchmark
python3 research/mlkem-backend-comparison/evidence/20261212-schedule/summarize.py
```

The existing Forward NTT workflow's explicit AVX-512 mode invokes these schedule
comparisons and retains its reports. The workflow continues to reject unsupported
CPU/OS features through the original admission checks.

- [UBSan and functional results](ubsan.json)
- [First paired timing report](benchmark-1.json)
- [Second paired timing report](benchmark-2.json)
- [Compiled instruction counts](compiled-instructions.json)
- [Original disassembly](original-disassembly.txt)
- [Scheduled disassembly](scheduled-disassembly.txt)
