# Public matrix sampling on Intel Xeon Platinum 8573C

The candidate changes how SampleNTT reads public SHAKE128 output. For each
48-byte piece, a byte permutation forms 32 overlapping words. The odd words
are shifted right four bits, and the low 12 bits of each word give the
candidates in FIPS 203 order. A signed comparison is exact on [0,4095].
Compression preserves the order of all values below 3329. Each of the first
eight pieces can yield at most 32 values. The subsequent tail is limited by
both the input length and the remaining output capacity.

The matched-chained control and matched-vbmi candidate link the same objects
for chained transforms, codec, Keccak and upstream auxiliary operations.
The additional instruction set flags apply only to the sampling object.
Its use requires the matched AVX-512BW profile plus VBMI, VBMI2, BMI2 and
POPCNT. The experiment leaves the released SDK unchanged.

The local source subset was restored from 93f96db9cc9b1548e161cb20a8533757f1ddc583.
Input hashes are recorded in each JSON report. The two optimized builds
produced identical hashes for all nine libraries. The checked build used
UBSan, verified 5,379 sampler cases and passed 180 ACVP cases on every
profile. It counted 1,740 public sampling calls on the candidate during ACVP.

## End-to-end measurements

Each seed gives 31 shuffled blocks of 512 calls per operation and profile.
The harness includes the Python call boundary. The table gives the median
within-block latency reduction relative to matched-chained, computed as
one minus the reciprocal of the median control-to-candidate ratio.
Both runs used CPU 7 on a shared Linux host with GCC 14.2.0.

| ML-KEM | Operation | Seed 203030 | Seed 203031 |
| --- | --- | ---: | ---: |
| 512 | Key generation | 8.90% | 6.78% |
| 512 | Encapsulation | 4.01% | 4.42% |
| 512 | Decapsulation | 3.36% | 3.82% |
| 768 | Key generation | 5.49% | 9.22% |
| 768 | Encapsulation | 9.99% | 3.32% |
| 768 | Decapsulation | 2.20% | 6.04% |
| 1024 | Key generation | 8.10% | 7.50% |
| 1024 | Encapsulation | 7.53% | 5.74% |
| 1024 | Decapsulation | 6.11% | 3.54% |

Per-operation wins range from 19 to 29 of 31 against matched-chained.
The variation across blocks and seeds matters for small gains.
The raw results support a latency improvement on this Intel host.

## Reproduction

From this evidence directory, run `python3 -IB recompute.py.txt` to verify
the paired ratios and regenerate `summary.txt`. To repeat the experiment
from the repository root on a compatible Linux host, select an allowed CPU
and run the following commands.

```sh
script=research/mlkem-forward-ntt/simd/matched/compare_sampler.py
taskset -c 7 sh artifact/python-run.sh "$script" --ubsan
taskset -c 7 sh artifact/python-run.sh "$script" --benchmark --seed 203030
taskset -c 7 sh artifact/python-run.sh "$script" --benchmark --seed 203031
```

The recorded runs used Python 3.12 in isolated mode with warnings treated
as errors. The repository commands above use the project interpreter.
