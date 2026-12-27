# SIMD arithmetic for ML-KEM

The research bridge keeps the FIPS 203 bit-reversed order, polynomial degree and modulus. No released SDK or production dispatch table selects these kernels. The build admits the host before loading the ISA object. Only the arithmetic object receives the target flag for AVX2, AVX-512BW or little-endian AArch64 NEON. The optional 12-bit codec has a separate AVX-512BW object.

## Bounds and scheduling

For each butterfly block the inputs to distinct positions depend on disjoint original coefficients. Each child block receives one output per pair, preserving independence within each child. Suppose each input ranges over all integers in [L,U]. Enumerate the public twiddle product on that interval and call its extrema a and b. The output ranges are [L+a,U+b] and [L−b,U−a]. The two endpoint translates cover the entire interval when U−L+1 ≥ b−a, checked for each block. Backtracking these translates produces an input attaining each output endpoint. The verifier compares every coefficient of all 512 witnesses to the compiled result.

| Forward operation | Input | 128 | 64 | 32 | 16 | 8 | 4 | 2 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Shoup control | 3328 | 4992 | 6656 | 8320 | 9984 | 11648 | 13312 | 14976 |
| Montgomery | 3328 | 5030 | 6797 | 8519 | 10373 | 12264 | 14129 | 16117 |

These absolute maxima cover the full input contract. The value 16117 applies only to the direct forward output. A pair sum can exceed the next interface's strict 8q bound. The implementation makes no assumption that such a sum can be passed directly to another routine.

For inverse inputs covering all signed 16-bit values, scaling by 1441 in Montgomery arithmetic bounds each magnitude by 2496. Sum branches can grow by at most three doublings, reaching 19968. Multiplication by Montgomery one at widths 8 and 64 restores the bound. The differences are multiplied by their inverse twiddles at each layer. The last sum is bounded by 4992. The inverse oracle evaluates the inverse interpolation matrix directly, including the factor 65536/128.

Base products use separate signed 32-bit accumulators for the two coordinates of each quadratic residue. The left input is unsigned 12-bit. At rank four the full dot product magnitude is bounded by 8 × 4095 × 32768 = 1073479680. A single Montgomery reduction follows accumulation. Only the low-word products intentionally wrap. Public schedules and fixed offsets are visible in the sources. This experiment supplies functional and range evidence. Side-channel assurance and production dispatch remain separate work.

## Arm revision

The previous dot product emulated an x86 pairwise multiply-add. The NEON kernel deinterleaves eight quadratic residues at each load, widens before accumulating and stores the two reduced coordinates interleaved. The public rank selects a fixed inner count. Low-word multiplication by 62209 takes place in unsigned lanes. The checked build tests every low word with high words −16380, −1, 0 and 16379.

Key generation also reduces two vectors of polynomials and converts one vector to Montgomery form. The new NEON hooks use a rounded multiply-high Barrett quotient with reciprocal 20159 and a Montgomery multiply by 1353. Both are checked over all 65536 signed input values. The comparison uses a common Keccak path and retains separate controls.

| Profile | Arithmetic |
|---|---|
| portable-arithmetic | Portable implementation |
| wide-forward | NEON forward only |
| neon-previous | Original four hooks with the original cache and dot |
| neon-cache | Original four hooks with the new cache |
| neon-dot | Original four hooks with the new dot |
| neon-four | Both new cache and new dot, portable normalization |
| neon | The four revised hooks plus canonical reduction and conversion |

The checked build records only public loop coordinates. An independent schedule checks butterfly widths, group indices, twiddle offsets, cache and dot offsets and, on Arm, normalization offsets. Three public patterns must match. The optimized timing objects omit this instrumentation. These checks cover the indicated schedule at source level. They do not measure timing leakage or establish constant-time execution of the optimized binaries. The existing binary CT jobs cover the provider configurations they build. A separate schoolbook convolution checks all four arithmetic stages together in the quotient ring for each rank.

## Reproduction

Run from the repository root on native Linux with the indicated features, or use the NEON target on native arm64 macOS. Linux measurements pin the process to one allowed processor. macOS records the Apple chip and leaves processor placement to the OS. Repeat benchmark commands with seed 203031 for the second local series.

```sh
target=avx2  # Set to avx512bw or neon on corresponding runners.
sh artifact/python-run.sh research/mlkem-forward-ntt/simd/qualify.py --target "$target" --ubsan
sh artifact/python-run.sh research/mlkem-forward-ntt/simd/qualify.py --target "$target" --benchmark --seed 203030
```

For the x86 host supporting the #246 register schedule and AVX-512BW, run the additional comparison.

```sh
sh artifact/python-run.sh research/mlkem-forward-ntt/simd/matched/compare_aux.py --ubsan
sh artifact/python-run.sh research/mlkem-forward-ntt/simd/matched/compare_aux.py --benchmark --seed 203030
```

The [raw measurements](evidence/20261215/) include both timing series on AMD EPYC 9V45 and the [native Linux Arm run](https://github.com/billlza/q-periapt/actions/runs/49443377592/job/152198176415) at tree a0ff287c58c4a23954f53700a472238f20132df8. Native Arm evidence comes from the first revision with the same arithmetic input manifest. Its artifact ZIP SHA-256 is cb15e89f63a546f4a7942218df21028dd1f0af2b3bd9ac6db9f678d78d48fe4a.

## Original measurements before the Arm revision

Each complete operation uses 31 shuffled blocks of 512 calls per profile with the same Python boundary. The standalone NTT uses a 4096-call C batch including an input copy. Compare medians of paired ratios within each run. AVX2 and NEON use portable Keccak. The AVX-512BW and matched comparisons keep the #246 register x1/x4 Keccak fixed. The forward-only control keeps all other arithmetic portable.

The two x86 runs used CPU 8 and GCC 14.2.0. The isolated AVX2 forward transform was 1.897× and 1.907× as fast as three-layer SSE2 Montgomery. AVX-512BW was 3.408× and 3.417×. Within the AVX-512BW comparison, complete ML-KEM-768 decapsulation with the four arithmetic hooks was 1.417× and 1.418× as fast as the SSE2 forward-only profile.

The matched profile retains the upstream public sampler, reductions, conversion to Montgomery form and compression routines. The matched-codec profile also packs two standard-order 12-bit coefficients into each 24-bit word with a vectorized encoder and decoder. The decoder preserves noncanonical 12-bit values for the existing key checks. Each position sees all 4096 possible values in the differential test. The upstream control uses the same register Keccak and its own AVX2 arithmetic, ordering and byte codec.

| ML-KEM-768 latency reduction vs #246 | Seed 203030 | Seed 203031 |
|---|---:|---:|
| Key generation | 3.15% | 3.77% |
| Encapsulation | 1.76% | 3.09% |
| Decapsulation | 1.78% | 1.21% |

These are shared-host results. The smallest gains have mixed block wins. Native NEON improved ML-KEM-768 versus portable arithmetic in all three operations. Against the NEON forward-only control, key generation took about 2.2% longer in the single hosted run. Preserve both controls when tuning.
