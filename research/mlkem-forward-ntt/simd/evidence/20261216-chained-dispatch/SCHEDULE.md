# Operator schedule review for the standalone GCC 14.2 archive

Scope is the exact x86-64 object set identified in [objects.json](objects.json).
The archive SHA-256 is `bea04abda08a27f1373a32749cc35f8150a1d9258fd700e11a7124a3d141dbaf`.
The inputs are fixed-size arrays, the public ML-KEM parameter set and the public matrix seed.
The checks below concern the emitted control flow and address schedule of the
eight arithmetic, packing and permutation functions. The ninth entry samples a public matrix.

| Entry | Compiled schedule observed in this build |
| --- | --- |
| Forward NTT, inverse NTT and cache | Straight-line SIMD operations. Fixed-displacement coefficient and table operands. The shuffles operate on registers. |
| Encode12 and decode12 | Straight-line operations. Each group covers 32 coefficients and exactly 48 encoded bytes. The memory mask is the immediate constant 0x0fff. |
| Dot | Eight output blocks of 32 coefficients. The only variable inner bound is the public rank 2, 3 or 4. At outer index i and inner index j the element offsets are i + 256j for each input and (i + 256j)/2 for the cache. The zero-rank compiler path is outside the bridge contract. |
| Register Keccak x1 and x4 | Fixed state loads and stores. The single loop in each permutation advances the round pointer by eight bytes until the end of the 24-word constant array. |
| Public SampleNTT | Variable acceptance counts and output offsets depend on the public XOF stream. This function is confined to generation of the public matrix. |

The reviewed arithmetic, codec and Keccak entry points cover 8,836 bytes. Their
layout applies to this compiler and these options. The comparison resolves
relocations under the same layout and binds the text, data and entry point
offsets. A missing sampler object, a changed cache constant and an extra Keccak
instruction each caused the comparison to fail in separate controls.

This review covers the operator schedule under the stated input contract.
The surrounding Rust and C decapsulation path, runtime timing distributions,
microarchitectural leakage and binaries emitted by other toolchains require
separate evidence. A pass for the portable or AVX2 implementation stays scoped
to that implementation.
