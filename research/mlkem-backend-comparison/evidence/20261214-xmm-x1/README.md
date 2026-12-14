# Single-state XMM Keccak with the fused four-state schedule

This packet records two local, paired timing repetitions and one UBSan
qualification on an AMD EPYC 9V45, CPU 8, GCC 14.2.0, 14 December 2026.
The [research source](https://github.com/billlza/q-periapt/commit/f85cf6478563e9026f191fcfd217ff9ebc3b209c)
builds on [the fused four-state comparison](https://github.com/billlza/q-periapt/commit/4c024b5abb891e9607904098760093119c9310f5).
The SDK backend and production selection rules are unchanged.

## Paired results

`research-xmm-x1-fused-x4` changes the single-state permutation to one
fixed rho/pi cycle per round with one active 64-bit word per XMM register.
The vendor x1 also uses fused theta and XMM registers. Its assembly unrolls
four rounds and restores register positions at the loop boundary. Both
profiles here keep the AVX2 arithmetic. The comparison with
`research-fused-theta-upstream-x1` from #241 holds x4 fixed and isolates
the x1 implementation. The comparison with `upstream-avx512-x1-x4`
includes both research permutations.

Entries show run 1 / run 2. Positive reductions mean lower latency. Complete
operations include the existing ctypes boundary. A permutation call
processes one state for x1 and four independent states for x4.

| Operation | XMM profile median ns | Reduction vs #241 (%) | Reduction vs upstream x1+x4 (%) |
|---|---:|---:|---:|
| x1 | 197.88 / 188.87 | 17.19 / 17.76 | 17.65 / 16.94 |
| x4 | 198.83 / 199.76 | 0.15 / 0.41 | 15.73 / 15.69 |
| 512-keyGen | 4612.81 / 4298.59 | 4.73 / 6.95 | 10.13 / 10.78 |
| 512-encap | 4916.78 / 4901.65 | 6.54 / 6.34 | 9.67 / 9.88 |
| 512-decap | 6494.74 / 6345.98 | 7.26 / 8.69 | 14.51 / 10.59 |
| 768-keyGen | 6512.50 / 6572.72 | 6.86 / 7.35 | 11.52 / 11.75 |
| 768-encap | 7021.81 / 7095.67 | 6.20 / 6.81 | 10.29 / 10.29 |
| 768-decap | 9280.95 / 9206.19 | 7.95 / 9.02 | 10.37 / 11.71 |
| 1024-keyGen | 8672.56 / 8504.26 | 5.52 / 5.73 | 10.81 / 11.20 |
| 1024-encap | 9428.55 / 9361.09 | 5.31 / 5.65 | 10.58 / 10.52 |
| 1024-decap | 12247.59 / 12154.54 | 7.74 / 7.54 | 11.21 / 11.22 |

Each operation has 31 randomized blocks of 512 complete calls per profile.
Native permutations use 4,096 calls per block after warmup. The order
schedule is fixed across repetitions. For each pair compute
`100 * (1 - candidate / control)`, then take the median across blocks.
The 10th and 22nd ordered values give a nominal 97.055% pointwise interval
under independent continuous observations. All 36 KEM intervals against
the two controls above have positive lower endpoints. For x4 against
#241 both intervals contain zero. These descriptive intervals have no
correction for multiple comparisons, serial dependence or host contention.
This host is separate from the older EPYC 9V74 and hosted Intel cohorts.

## Validation and boundaries

Each of the ten builds passed 180 pinned ACVP cases and 154 SHAKE x4
boundary combinations. The XMM profile and the two controls above each
passed 1,634 four-state tests and 1,634 groups of four serial x1 calls
against the scalar FIPS 202 oracle. All 24 constants are derived
independently by the oracle. UBSan recorded identical x1 and x4 invocation
counts for the candidate and #241 across all nine operations. The original
four- and seven-profile UBSan modes passed separately. Omitting
`--schedule` with `--x1-schedule` still fails argument validation.

The C compiler targets baseline x86-64. The isolated x1 and x4 intrinsics
require AVX-512F/VL. Admission retains the full AVX2, BMI2, POPCNT, SSSE3,
SSE4.1 and AVX-512F/VL/DQ CPU and OS checks. All ten timing libraries
reproduced their SHA-256 identities in a separate rebuild. The retained x4
instruction lists match after removing addresses and relocations. GCC
emitted one x1 loop branch on the public round count and two fixed stack
spill slots at `rsp-0x28` and `rsp-0x18`. These offsets are independent of
the state. The observed code does not explicitly clear those slots. This
observation applies to the recorded compiler and is relevant to a future
zeroization assessment. The measurements provide no formal constant-time
or cross-compiler assurance.

## Source and archive checks

The local `base_commit` fields identify a 167-file verification subset.
`source-binding.json` records the subset commit payloads and reconstructs
both full Git trees from the changed blobs and the other Git tree entries.
The comparison used 156 compiler inputs matching #241, four comparison
inputs and three vector files. The remaining four files in the local
subset are outside compilation. The source tree for #243 is
`737971be5d40c4198052f56737574e3c73ff579c`.

From this directory, verify the archive and recompute every paired estimate
using the Python standard library. Give `verify.py` the repository root
at the recorded source revision to additionally check all 163 input files.

```sh
sha256sum --check SHA256SUMS
python3 verify.py
python3 summary.py | cmp - summary.json
python3 verify.py ../../../..
```

To repeat qualification from the repository root on a supporting Linux
host, select an allowed CPU and preserve each invocation separately.

```sh
out=$(mktemp -d)
echo "$out"
i=0
for mode in ubsan benchmark benchmark
do
    i=$((i + 1))
    taskset -c 8 python3 research/mlkem-backend-comparison/compare.py \
        --schedule --x1-schedule "--$mode" > "$out/$i-$mode.json"
done
```

- `1-ubsan.json`, `2-benchmark.json` and `3-benchmark.json` contain the
  unmodified reports. `summary.json` retains all controls, block wins and
  pointwise intervals.
- `base-ubsan.json` and `schedule-ubsan.json` cover the shorter modes.
- `machine-code.json` records the host, run times, extra gate check,
  rebuild driver, binary hashes and instruction listings.
- `pilots.json` preserves the three preliminary x1 screens in order,
  with source, commands, raw block observations and output hashes. The
  row-packed and diagonal ZMM experiments yielded −8.13% and +2.38%
  reductions respectively. The XMM experiment yielded +16.86%. Only the
  XMM schedule proceeded to complete KEM testing. The pilot fixture and
  final integrated fixture are distinct, and their samples are separate.
