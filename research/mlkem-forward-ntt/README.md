# Forward NTT for baseline x86-64

The original optional research build replaces one arithmetic operation in Q-Periapt's
ML-KEM C bridge. It runs the seven forward number-theoretic transform layers
with signed 16-bit SSE2 lanes. The last two layers share a 16-coefficient
register tile. The implementation consumes the standard-sized input polynomial
and produces the usual bit-reversed order. The inverse transform, base
multiplication, SHAKE, sampling and complete key generation, encapsulation and
decapsulation routines come from the original bridge.

The experimental profile selects the forward NTT through the arithmetic
interface in the pinned mlkem-native 2.1.0 source. Its scope is the Linux
x86-64 research executable. The released SDK and its storage and wire formats
keep their original selections.

## Arithmetic

For modulus 3329 and stage index k, let z be the centered residue of
17 raised to the power obtained by reversing the seven bits of k. The table
stores z and the nearest integer s to 65536z/3329. For each lane x the
signed high product gives h = floor(xs/65536). The residual r = xz − 3329h
lies strictly between −833 and 4162 for all signed 16-bit inputs, since
|s − 65536z/3329| ≤ 1/2. Its low 16 bits determine its signed value.
Subtracting 3329 from lanes above 1664 produces the centered product.
The table indices, memory offsets and layer sizes depend only on position.

Each butterfly adds or subtracts a product of magnitude at most 1664.
The upstream entry contract bounds input magnitude below 3329. After seven
layers the magnitude is at most 3328 + 7 × 1664 = 14976, inside signed 16-bit
range and the upstream output bound. The construction targets the standard
transform under the existing ML-KEM parameters. The upstream assembly verification
covers its own routines. This kernel has the functional checks reported below.

## Reproduce

From the repository root on Linux x86-64, use Python 3 and a GCC-compatible C
compiler with SSE2 intrinsics. The first command compares the portable and
candidate builds. The other two also require the features of the repository's
existing AVX2 backend. Each command emits JSON on stdout and exits on a failed
check. The default compiler is `/usr/bin/cc`. Use `--compiler` or `CC` to
select an installed system driver (`cc`, `gcc` or `clang` under `/usr/bin`).

```sh
python3 research/mlkem-forward-ntt/verify.py
python3 research/mlkem-forward-ntt/verify.py --avx2 --ubsan
python3 research/mlkem-forward-ntt/verify.py --avx2 --benchmark
```

The harness verifies both twiddle tables from their defining integers.
For each of the 127 used twiddles it compares the compiled lane operation with
independent integer modular arithmetic for every signed 16-bit input. It also
evaluates 324 complete polynomials directly in the 128 quadratic factors,
including all 256 monomials, signed limits and fixed random inputs. Each
backend runs the 180 FIPS 203 cases already pinned in
`crates/q-periapt-backends/vectors`, checking exact public keys, expanded
private keys, ciphertexts and shared secrets. The UBSan build additionally
counts calls from each complete KEM operation into the candidate kernel.
Instrumentation is excluded from timing builds.

The [sanitizer run](evidence/ubsan.json) and [raw paired timings](evidence/xeon-8573c.json)
identify the compiler flags, machine, CPU and vector hashes. Each timing batch
performs 64 calls, cycling over the public vectors for the operation. Each of
31 blocks uses seeded randomized backend order. Ratios compare paired batch
means, including the common Python/C call overhead. The portable control
isolates the effect of replacing the forward NTT. The existing AVX2 profile
also accelerates other arithmetic and four-way Keccak, so its comparison
measures complete profiles. The timings cover KEM calls on this shared host.
Application delivery, persistence, implementation side channels and other
processors require their own measurements.

At source `22a98831836c247a968f34e038540ddbad54e7dd`, the retained Xeon
Platinum 8573C run gave the following median paired ratios of complete call times.
A ratio above one favors the candidate.

| ML-KEM-768 operation | Portable / candidate | Upstream AVX2 / candidate |
|---|---:|---:|
| Key generation | 1.073 | 0.476 |
| Encapsulation | 1.017 | 0.422 |
| Decapsulation | 1.049 | 0.490 |

The upstream AVX2 build was faster in all nine parameter-set/operation pairs.
Keep the measured kernel as a baseline-x86 research option.

## Three-layer comparison on the 0.3 development line

Add `--three-layer` to either verification command to include a fourth build.
It keeps the width-eight butterfly in the same 16-coefficient tile as the last
two layers. Both SSE2 builds run the exhaustive signed products, polynomial
evaluations, complete KEM vectors and instrumented call counts. The benchmark
retains the original two-layer build in every randomized block. The ratio
`median_two_over_three_layer` divides its time by the three-layer time.

## Lazy Montgomery products and Keccak permutations

The additional profiles retain the original controls. `--montgomery` includes
both the three-layer Shoup control and a three-layer Montgomery build. With
`R = 65536`, a twiddle `z` is the centered representative of `root * R mod 3329`.
Its second constant is the signed low word of `z * 3329^-1 mod R`. For a signed
lane `x`, let `m` be the signed low word of the product with that constant.
Then `x*z - m*3329` is divisible by `R`; subtracting the two signed high products
computes its exact quotient, congruent to `x*root mod 3329`.

This removes the comparison, mask and final subtraction used to center each
Shoup product. The new product uses three vector multiplications and one
subtraction. Its absolute value is at most 2496 for every signed 16-bit input.
Starting at magnitude 3328, seven butterfly layers therefore stay within
`3328 + 7*2496 = 20800`, below both the signed 16-bit limit and the upstream
`8*3329` output bound. The raw NTT representatives can differ; complete KEM
outputs are compared byte for byte. The implementation uses Montgomery's
standard reduction principle and supplies its own signed-lane constants and
instruction schedule.

`--keccak` also compares a two-state SSE2 permutation alone and together with
the Montgomery NTT. Each pair of states occupies the two 64-bit lanes of an
SSE2 vector. Two calls implement the existing four-state interface. Absorption,
SHAKE domain separation, squeezing, sampling and context release remain in the
pinned bridge.

`--avx512` adds a four-state permutation using 256-bit vectors and the
AVX-512F/VL instruction set. The four states share each vector's four 64-bit
lanes. Constant rotations use one instruction, five-input column parity uses
two ternary XORs, and each chi output uses one ternary-logic instruction. Only
this function has `target("avx512f,avx512vl")`; the C bridge retains
`-march=x86-64 -msse2`. The harness refuses to run the profile unless the
compiler's CPU/OS feature check admits AVX-512F and AVX-512VL.

When both `--avx512` and `--avx2` are selected, the final profile retains the
upstream AVX2 arithmetic and replaces only its four-state Keccak permutation.
Its comparison with `upstream-avx2` isolates the new permutation's contribution
within complete KEM calls. The separate comparison with `portable` includes
the upstream AVX2 arithmetic contribution.

| Profile | Arithmetic | Four-state Keccak |
|---|---|---|
| `portable` | Upstream portable | Upstream portable |
| `candidate` | Two-layer SSE2 Shoup NTT | Upstream portable |
| `three-layer` | Three-layer SSE2 Shoup NTT | Upstream portable |
| `montgomery` | Three-layer SSE2 Montgomery NTT | Upstream portable |
| `keccak-sse2` | Upstream portable | Two pairs of SSE2 states |
| `combined-sse2` | Three-layer SSE2 Montgomery NTT | Two pairs of SSE2 states |
| `keccak-avx512` | Upstream portable | Four states with AVX-512F/VL |
| `combined-avx512` | Three-layer SSE2 Montgomery NTT | Four states with AVX-512F/VL |
| `upstream-avx2` | Upstream AVX2 | Upstream AVX2 |
| `upstream-arith-keccak-avx512` | Upstream AVX2 | Four states with AVX-512F/VL |

On a supporting CPU, the complete comparison is:

```sh
python3 research/mlkem-forward-ntt/verify.py --avx512 --avx2 --ubsan
python3 research/mlkem-forward-ntt/verify.py --avx512 --avx2 --benchmark --calls-per-batch 512
```

The new permutation checks evaluate 1634 four-state inputs against independent
scalar FIPS 202 rounds, including all 1600 bit positions with distinct positions
in the four states. Every profile also checks 154 SHAKE128/SHAKE256 input/output
length combinations against Python's `hashlib`, covering rate boundaries,
multiple blocks and output tails. The SHAKE128 wrapper checks the released
context bytes. Every build runs all 180 existing ACVP cases. The instrumented
build counts each selected kernel's calls from all nine KEM operations.

Reports include the base commit, exact hashes of the research code, bridge,
vendored inputs and vectors, compiler settings, per-profile defines, compiled
library hashes and CPU affinity. The harness rejects changes to compiler inputs
during a run. Kernel timings execute 4096 NTT calls in C per batch, including
the same 512-byte input copy. Complete KEM timings retain the original Python/C
boundary and use the requested batch size; both use 31 randomized-order blocks.

The [December 9 comparison](evidence/20261209-operators/README.md) retains two
complete timing runs, the sanitizer report and a compiled-instruction check.
The SDK selection is unchanged. These checks establish functional conformance
and the measured host behavior; the compiled-instruction check does not supply
a general binary constant-time proof.
