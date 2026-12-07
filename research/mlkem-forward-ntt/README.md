# Forward NTT for baseline x86-64

This optional research build replaces one arithmetic operation in Q-Periapt's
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
