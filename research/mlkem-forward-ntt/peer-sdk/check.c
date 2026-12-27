/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Exercise the SDK's 64-bit portable path even on native ARM hosts.
 * All byte strings are deterministic public fixtures.
 */
#include <stdio.h>
#include <string.h>
#include "mlkem_bridge_portable.c"

#define REQUIRE(cond) do { if (!(cond)) { fprintf(stderr, "check failed on line %d\n", __LINE__); return 1; } } while (0)

static int compare_bits(const uint8_t *out, const int16_t p[256], unsigned d)
{
    for (unsigned i = 0; i < 256; ++i) {
        const uint32_t x = (uint32_t)(((int32_t)p[i] % 3329 + 3329) % 3329);
        const uint32_t want = (((x << d) + 1664u) / 3329u) & ((1u << d) - 1u);
        uint32_t got = 0;
        for (unsigned b = 0; b < d; ++b) {
            const unsigned k = d*i + b;
            got |= (((uint32_t)out[k/8] >> (k%8)) & 1u) << b;
        }
        REQUIRE(want == got);
    }
    return 0;
}

/* Rotate every signed coefficient through all eight 16-bit lanes.
 * The odd stride permutes each 256-value interval. Exercise every
 * output alignment modulo 16 and check both sides of each write. */
static int check_compression(void)
{
    int16_t input[256 + 7];
    uint8_t output[16 + 15 + 320 + 16];
    for (int32_t base = -32768; base < 32768; base += 256) {
        for (unsigned off = 0; off < 16; ++off) {
            int16_t *p = input + off % 8;
            uint8_t *buf = output + 16 + off;
            for (unsigned j = 0; j < 256; ++j)
                p[j] = (int16_t)(base + (int32_t)((173*j + off) % 256));
            for (unsigned d = 4; d <= 10; d += 6) {
                memset(output, 0xa5, sizeof(output));
                if (d == 4) qpn_peer_emit_4(buf, p);
                else qpn_peer_emit_10(buf, p);
                REQUIRE(compare_bits(buf, p, d) == 0);
                for (unsigned i = 0; i < 16; ++i) {
                    REQUIRE(output[off + i] == 0xa5);
                    REQUIRE(buf[32*d + i] == 0xa5);
                }
            }
        }
    }
    puts("PASS 65536 signed coefficients x 16 offsets x 2 SDK widths with write guards");
    return 0;
}

static int32_t root(unsigned k)
{
    int32_t z = 1;
    for (unsigned b = 0; b < 7; ++b) {
        z = (z * z) % 3329;
        if ((k >> b) & 1u) z = (z * 17) % 3329;
    }
    return z;
}

static int verify_inverse(const int16_t input[256])
{
    int16_t p[256];
    int32_t ref[256];
    memcpy(p, input, sizeof(p));
    /* 512 * 128 = 2^16. Use the original roots, no Montgomery steps. */
    for (unsigned i = 0; i < 256; ++i)
        ref[i] = ((int32_t)input[i] * 512) % 3329;
    for (unsigned level = 0; level < 7; ++level) {
        unsigned len = 2u << level;
        unsigned k = 256u / len;
        for (unsigned base = 0; base < 256; base += 2 * len) {
            int32_t z = root(--k);
            for (unsigned j = base; j < base + len; ++j) {
                int32_t a = ref[j], b = ref[j + len];
                ref[j] = (a + b) % 3329;
                ref[j + len] = ((b-a)*z) % 3329;
            }
        }
    }
    qpn_peer_inverse_impl(p, 0);
    for (unsigned i = 0; i < 256; ++i) {
        REQUIRE(((int32_t)p[i] - ref[i]) % 3329 == 0);
        const int32_t limit = 5000;
        REQUIRE(-limit < p[i] && p[i] < limit);
    }
    return 0;
}

static int check_inverse(void)
{
    for (int32_t x = -20000; x <= 20000; ++x) {
        int16_t t = qpn_peer_center((int16_t)x);
        REQUIRE(t >= -1664 && t <= 1664 && (t-x) % 3329 == 0);
    }
    for (unsigned i = 0; i <= 128; ++i) {
        const int16_t z = i == 128 ? 1441 : qpn_peer_root[i];
        int32_t factor = i == 128 ? 512 : root(i);
        if (i >= 64 && i < 128) factor = (factor * 512) % 3329;
        REQUIRE(z >= -1664 && z <= 1664);
        const int32_t lo = i < 64 ? -32768 : -65536;
        const int32_t hi = i < 64 ? 32767 : 65536;
        for (int32_t x = lo; x <= hi; ++x) {
            int32_t t = qpn_peer_mont(x, z);
            REQUIRE(t >= -3328 && t <= 3328 && (t-x*factor) % 3329 == 0);
            if (x >= INT16_MIN && x <= INT16_MAX)
                REQUIRE(t > -2500 && t < 2500);
        }
    }
    puts("PASS 40001 centered inputs and 64 x 65536 + 65 x 131073 Montgomery products");
    for (unsigned i = 0; i < 128; ++i) {
        int32_t z = (root(i) * 65536) % 3329;
        if (z > 1664) z -= 3329;
        for (int32_t x = INT16_MIN; x <= INT16_MAX; ++x) {
            int16_t t = qpn_peer_split((int16_t)x, (int16_t)z);
            REQUIRE(t == qpn_peer_mont(x, (int16_t)z));
            REQUIRE(t > -2500 && t < 2500 && (t - x * root(i)) % 3329 == 0);
        }
    }
    puts("PASS 128 x 65536 split Montgomery products");
    uint32_t state = 203040;
    for (unsigned n = 0; n < 4096; ++n) {
        int16_t g[256];
        for (unsigned j = 0; j < 256; ++j) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            g[j] = (int16_t)((int32_t)(state >> 16) - 32768);
            if (n < 3) {
                int hi = n == 2 ? (int)(j & 1u) : (int)n;
                g[j] = hi ? INT16_MAX : INT16_MIN;
            } else if (n == 259 || n == 260) {
                g[j] = ((j >> 1) & 1u) == n-259 ? INT16_MAX : INT16_MIN;
            } else if (n < 259) {
                g[j] = n == j+3 ? 1 : 0;
            }
        }
        REQUIRE(verify_inverse(g) == 0);
    }
    puts("PASS 4096 inverse vectors, including every basis vector");
    /* Compare every admitted first-layer sum and difference for the
     * scale and all 64 roots. Check the schedules at both extrema. */
    const int32_t bound = (6 * 4095 + 3329) / 2;
    REQUIRE(2 * bound <= INT16_MAX);
    for (unsigned i = 64; i <= 128; ++i) {
        const int16_t z = i == 128 ? 1441 : qpn_peer_root[i];
        for (int32_t x = -2*bound; x <= 2*bound; ++x)
            REQUIRE(qpn_peer_split((int16_t)x, z) == qpn_peer_mont(x, z));
    }
    for (unsigned n = 0; n < 4096; ++n) {
        int16_t a[256], b[256], c[256];
        for (unsigned j = 0; j < 256; ++j) {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            int32_t x = (int32_t)(state % (uint32_t)(2*bound + 1)) - bound;
            if (n < 4) x = ((n >> ((j >> 1) & 1u)) & 1u) ? bound : -bound;
            a[j] = b[j] = c[j] = (int16_t)x;
        }
        qpn_peer_inverse_impl(a, 0);
        qpn_peer_inverse_impl(b, 1);
        qpn_peer_inverse(c);
        REQUIRE(memcmp(a, b, sizeof(a)) == 0 && memcmp(a, c, sizeof(a)) == 0);
    }
    puts("PASS 65 x 55797 dot products and 4096 three-way inverse vectors");
    return 0;
}

/* Exhaust all acceptance patterns and tail lengths, including starts
 * close enough to fill the polynomial in the middle of a triple. */
static int check_public_collector(void)
{
    for (unsigned mask = 0; mask < 256; ++mask) {
        uint8_t stream[12];
        int16_t values[8];
        for (unsigned i = 0; i < 8; ++i) {
            values[i] = (int16_t)((mask >> i) & 1u ? 3328u - i : 3329u + i);
        }
        for (unsigned j = 0; j < 4; ++j) {
            const uint32_t u = (uint32_t)values[2*j] | ((uint32_t)values[2*j+1] << 12);
            for (unsigned k = 0; k < 3; ++k) stream[3*j+k] = (uint8_t)(u >> (8*k));
        }
        for (unsigned n = 0; n <= 256; ++n) {
            for (unsigned bytes = 0; bytes <= 12; ++bytes) {
                int16_t dst[258] = {0};
                dst[0] = dst[257] = -3;
                dst[n] = -3;
                const unsigned len = qpn_collect_public(dst+1, n, stream, bytes);
                unsigned ref = n;
                REQUIRE(dst[0] == -3 && dst[257] == -3 && dst[n] == -3);
                for (unsigned i = 0; i < 2*(bytes/3) && ref < 256; ++i) {
                    if ((mask >> i) & 1u) {
                        REQUIRE(dst[1+ref] == values[i]);
                        ++ref;
                    }
                }
                REQUIRE(len == ref);
            }
        }
    }
    /* Rotate the full input domain through both the eight-candidate
     * loop and the two-candidate tail. Compare the accepted prefix. */
    for (unsigned x = 0; x < 4096; ++x) {
        uint8_t stream[12];
        int16_t dst[256];
        for (unsigned j = 0; j < 4; ++j) {
            const uint32_t a = (x + 2*j) & 4095u;
            const uint32_t b = (x + 2*j + 1) & 4095u;
            const uint32_t pair = a | (b << 12);
            for (unsigned k = 0; k < 3; ++k) stream[3*j+k] = (uint8_t)(pair >> (8*k));
        }
        for (unsigned bytes = 3; bytes <= 12; bytes += 9) {
            const unsigned len = qpn_collect_public(dst, 0, stream, bytes);
            unsigned n = 0;
            for (unsigned j = 0; j < 2*(bytes/3); ++j) {
                const unsigned value = (x + j) & 4095u;
                if (value < 3329) {
                    REQUIRE(n < len && dst[n] == (int16_t)value);
                    ++n;
                }
            }
            REQUIRE(len == n);
        }
    }
    puts("PASS 4096 public candidates at every bulk and tail position");
    puts("PASS 256 masks x 257 start positions x 13 byte counts");
    return 0;
}

#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
/* Rotate through all public lanes. Each group of three words sees all
 * 16-candidate acceptance patterns, with distinct values at each offset.
 * Check every tail length and the output write bounds. */
static int check_public_words(void)
{
    static const unsigned starts[] = {
        0, 144, 240, 241, 242, 243, 244, 245, 246, 247,
        248, 249, 250, 251, 252, 253, 254, 255, 256
    };
    const int avx2 = __builtin_cpu_supports("avx2");
    for (unsigned mask = 0; mask < 65536u; ++mask) {
        uint64_t a[25][4] = {{0}};
        uint8_t stream[168];
        int16_t ref[112];
        unsigned accepted = 0;
        const unsigned u = mask % 3u;
        for (unsigned i = 0; i < 112; i += 2) {
            uint32_t pair = 0;
            for (unsigned t = i; t < i + 2; ++t) {
                const unsigned x = ((mask >> (t % 16)) & 1u)
                    ? (mask + 13u*t) % 3329u : 3329u + (mask + 17u*t) % 767u;
                if (x < 3329u) ref[accepted++] = (int16_t)x;
                pair |= (uint32_t)x << (12u * (t - i));
            }
            for (unsigned k = 0; k < 3; ++k) {
                stream[3*(i/2)+k] = (uint8_t)(pair >> (8*k));
            }
        }
        for (unsigned j = 0; j < 21; ++j) memcpy(&a[j][u], stream + 8*j, 8);
        uint64_t before[25][4];
        memcpy(before, a, sizeof(a));
        for (unsigned i = 0; i < sizeof(starts)/sizeof(starts[0]); ++i) {
            int16_t dst[258];
            const unsigned n = starts[i];
            const unsigned count = accepted < 256 - n ? accepted : 256 - n;
            for (unsigned j = 0; j < 258; ++j) dst[j] = -1;
            REQUIRE(qpn_collect_words(dst + 1, n, a, u) == n + count);
            REQUIRE(memcmp(dst + 1 + n, ref, count * sizeof(*ref)) == 0);
            for (unsigned j = 0; j <= n; ++j) REQUIRE(dst[j] == -1);
            REQUIRE(dst[257] == -1);
            if (avx2) {
                for (unsigned j = 0; j < 258; ++j) dst[j] = -1;
                REQUIRE(qpn_collect_wide(dst + 1, n, a, u) == n + count);
                REQUIRE(memcmp(dst + 1 + n, ref, count * sizeof(*ref)) == 0);
                for (unsigned j = 0; j <= n; ++j) REQUIRE(dst[j] == -1);
                REQUIRE(dst[257] == -1);
            }
        }
        REQUIRE(memcmp(before, a, sizeof(a)) == 0);
    }
    puts(avx2 ? "PASS all 65536 public masks at 19 starts on baseline and AVX2" :
                "PASS all 65536 public masks at 19 starts on baseline");
    return 0;
}
#endif

#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
/* Exercise the baseline even on AVX2 hosts. Compare all supported public
 * expansion paths separately with the upstream matrix and digest. */
static int check_public_dispatch(const uint8_t key[1184], const uint8_t reference[6176])
{
    mlk_polymat768 matrix;
    uint8_t digest[32];
    qpn_fill_public(&matrix, digest, key);
    REQUIRE(memcmp(&matrix, reference, 4608) == 0);
    REQUIRE(memcmp(digest, reference + 6144, 32) == 0);
    if (__builtin_cpu_supports("avx2")) {
        memset(&matrix, 0xa5, sizeof(matrix));
        memset(digest, 0xa5, sizeof(digest));
        qpn_public_wide(&matrix, digest, key);
        REQUIRE(memcmp(&matrix, reference, 4608) == 0);
        REQUIRE(memcmp(digest, reference + 6144, 32) == 0);
    }
    if (qpn_public_has_vl()) {
        memset(&matrix, 0xa5, sizeof(matrix));
        memset(digest, 0xa5, sizeof(digest));
        qpn_public_vl(&matrix, digest, key);
        REQUIRE(memcmp(&matrix, reference, 4608) == 0);
        REQUIRE(memcmp(digest, reference + 6144, 32) == 0);
    }
    return 0;
}
#endif

static int check_public_expansion(void)
{
    uint8_t key[1184] = {0}, prepared[6176], reference[6176];
    uint32_t seed = 0x416d32e7u;
    for (unsigned i = 0; i < 1024; ++i) {
        for (unsigned j = 1152; j < 1184; ++j) {
            seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
            key[j] = (uint8_t)seed;
        }
        qpn_reference_expand(reference, key);
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
        REQUIRE(check_public_dispatch(key, reference) == 0);
#endif
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(prepared, key) == 0);
        REQUIRE(memcmp(reference, prepared, 6176) == 0);
    }
    puts("PASS 1024 transposed public matrices and complete prepared records");
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
    if (qpn_public_has_vl()) puts("PASS AVX-512VL public permutations and matrix route");
    puts(__builtin_cpu_supports("avx2") ? "PASS baseline and AVX2 public matrix routes" :
                                          "PASS baseline public matrix route");
#endif
    return 0;
}

/* rho = 4d93 || 0^30 yields only 255, 253 and 251 accepted values
 * after three squeezes at (0,2), (1,0), (2,0), respectively. Each row
 * has to finish a polynomial without disturbing the public-key digest.
 * Change every input byte separately, including each SHA3 rate boundary.
 * One bit in an otherwise zero coefficient always encodes a valid key. */
static int check_public_hash_stream(void)
{
    uint8_t storage[1185] = {0}, prepared[6176], reference[6176];
    uint8_t *key = storage + 1;
    key[1152] = 0x4d;
    key[1153] = 0x93;
    for (unsigned i = 0; i <= 1184; ++i) {
        if (i < 1184) key[i] ^= 1u;
        qpn_reference_expand(reference, key);
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
        REQUIRE(check_public_dispatch(key, reference) == 0);
#endif
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(prepared, key) == 0);
        REQUIRE(memcmp(reference, prepared, sizeof(prepared)) == 0);
        if (i < 1184) key[i] ^= 1u;
    }
    puts("PASS 1184 single-byte changes and three rows with public rejection tails");
    return 0;
}

/* Rotate all 3329 valid values through each public coefficient. Vary
 * input alignment and keep the first two rho bytes at 0xff. For every
 * noncanonical value, probe each position in the final four lanes. */
static int check_public_lanes(void)
{
    uint8_t storage[1184 + 15], prepared[6176], reference[6176];
    for (unsigned x = 0; x < 3329; ++x) {
        uint8_t *key = storage + x % 16;
        memset(key + 1152, 0xff, 32);
        for (unsigned j = 0; j < 384; ++j) {
            const uint32_t a = (x + 2*j) % 3329u;
            const uint32_t b = (x + 2*j + 1) % 3329u;
            const uint32_t pair = a | (b << 12);
            for (unsigned k = 0; k < 3; ++k) key[3*j+k] = (uint8_t)(pair >> (8*k));
        }
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(prepared, key) == 0);
        qpn_reference_expand(reference, key);
        REQUIRE(memcmp(prepared, reference, sizeof(prepared)) == 0);
    }
    memset(storage, 0, sizeof(storage));
    memset(reference, 0xa5, sizeof(reference));
    memset(prepared, 0xa5, sizeof(prepared));
    for (unsigned x = 3329; x < 4096; ++x) {
        for (unsigned j = 0; j < 4; ++j) {
            uint8_t *p = storage + 1146 + 3*(j/2);
            const uint32_t pair = (uint32_t)x << (12*(j%2));
            for (unsigned k = 0; k < 3; ++k) p[k] = (uint8_t)(pair >> (8*k));
            REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(prepared, storage) == -4);
            REQUIRE(memcmp(prepared, reference, sizeof(prepared)) == 0);
            memset(p, 0, 3);
        }
    }
    puts("PASS 3329 values at all 768 public positions and 767 rejections per final lane");
    return 0;
}

/* Probe both nibbles of every coefficient pair. Use 0xff in the
 * matrix seed to detect an accidental extension of the modulus scan. */
static int check_encoded_boundaries(void)
{
    static const unsigned values[] = {0, 3328, 3329, 4095};
    uint8_t key[1184] = {0}, coins[32] = {0}, a[1120], b[1120], peer[6176], previous[6176];
    memset(key + 1152, 0xff, 32);
    for (unsigned i = 0; i < 768; ++i) {
        uint8_t *p = key + 3 * (i / 2);
        for (unsigned j = 0; j < 4; ++j) {
            const unsigned x = values[j] << (12 * (i % 2));
            p[0] = (uint8_t)x;
            p[1] = (uint8_t)(x >> 8);
            p[2] = (uint8_t)(x >> 16);
            const int expected = values[j] < 3329 ? 0 : -4;
            REQUIRE(QPN_MLKEM_INTERNAL(768_enc_derand)(a, a + 1088, key, coins) == expected);
            REQUIRE(QPN_MLKEM_BRIDGE(768_encapsulate_derand)(b, b + 1088, key, coins) == expected);
            memset(peer, 0xa5, sizeof(peer));
            memcpy(previous, peer, sizeof(peer));
            REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(peer, key) == expected);
            if (expected == 0) {
                REQUIRE(memcmp(a, b, sizeof(a)) == 0);
                qpn_reference_expand(previous, key);
            }
            REQUIRE(memcmp(peer, previous, sizeof(peer)) == 0);
        }
        memset(p, 0, 3);
    }
    puts("PASS 768 public coefficient positions x 4 boundary values against upstream");
    return 0;
}

#if defined(QPN_PEER_BYTE_CBD2)
static int check_cbd2_bytes(void)
{
    uint8_t stream[128];
    int16_t p[256];
    /* Cover every 16-bit word at every offset. The SSE2 shifts
     * operate on adjacent bytes, while the oracle reads single bits. */
    for (unsigned v = 0; v < 65536u; ++v) {
        for (unsigned j = 0; j < 128; j += 2) {
            const unsigned word = v + 73u*j;
            stream[j] = (uint8_t)word;
            stream[j+1] = (uint8_t)(word >> 8);
        }
        qpn_peer_cbd2(p, stream);
        for (unsigned i = 0; i < 256; ++i) {
            const unsigned x = (unsigned)stream[i/2] >> (4u * (i%2));
            const int pos = (int)(x & 1u) + (int)((x >> 1) & 1u);
            const int neg = (int)((x >> 2) & 1u) + (int)((x >> 3) & 1u);
            REQUIRE(p[i] == pos - neg);
        }
    }
    puts("PASS 65536 adjacent byte pairs at 64 CBD2 word offsets");
    return 0;
}
#endif

#if defined(QPN_PEER_SSE2) || defined(QPN_PEER_NEON)
static int check_eight_lanes(void)
{
    int16_t a[8], b[8], out[8];
#if defined(QPN_PEER_NEON)
    int16x8_t x, z, y;
    puts("NEON portable peer");
#else
    __m128i x, z, y;
    puts("SSE2 portable peer");
#endif
    for (int32_t v = -20000; v <= 20000; v += 8) {
        for (unsigned j = 0; j < 8; ++j)
            a[j] = (int16_t)(v == 20000 ? v : v + (int32_t)j);
        memcpy(&x, a, sizeof(x));
        y = qpn_peer_center_eight(x);
        memcpy(out, &y, sizeof(y));
        for (unsigned j = 0; j < 8; ++j)
            REQUIRE(out[j] == qpn_peer_center(a[j]));
    }
    /* Each signed input meets every forward and inverse root, and the
     * first sum's scale. Vary the roots within each vector as well. */
    for (unsigned i = 0; i <= 256; ++i) {
        for (unsigned j = 0; j < 8; ++j) {
            unsigned k = (i + 31*j) % 257;
            b[j] = k < 128 ? mlk_zetas[k] : k < 256 ? qpn_peer_root[k-128] : 1441;
        }
        memcpy(&z, b, sizeof(z));
        for (int32_t v = INT16_MIN; v <= INT16_MAX; v += 8) {
            for (unsigned j = 0; j < 8; ++j)
                a[j] = (int16_t)(v + (int32_t)j);
            memcpy(&x, a, sizeof(x));
            y = qpn_peer_eight(x, z);
            memcpy(out, &y, sizeof(y));
            for (unsigned j = 0; j < 8; ++j)
                REQUIRE(out[j] == qpn_peer_mont(a[j], b[j]));
        }
    }
    /* Compare the exact representatives after every forward layer. */
    for (unsigned i = 0; i < 260; ++i) {
        int16_t p[256], ref[256];
        for (unsigned j = 0; j < 256; ++j) {
            int value = i < 256 ? (int)(i == j) : i == 256 ? -2 : i == 257 ? 2 :
                        i == 258 ? (int)(j % 5) - 2 : (int)(j % 2)*4 - 2;
            p[j] = ref[j] = (int16_t)value;
        }
        for (unsigned len = 128; len >= 2; len /= 2) {
            qpn_peer_forward_stage(p, len);
            unsigned k = 128u / len;
            for (unsigned start = 0; start < 256; start += 2*len) {
                const int16_t w = mlk_zetas[k++];
                for (unsigned j = start; j < start + len; ++j) {
                    const int16_t u = ref[j], t = qpn_peer_mont(ref[j+len], w);
                    ref[j] = (int16_t)(u+t);
                    ref[j+len] = (int16_t)(u-t);
                }
            }
            REQUIRE(memcmp(p, ref, sizeof(p)) == 0);
        }
    }
    puts("PASS SIMD: 40001 centered inputs, 257 x 65536 products, 260 x 7 forward layers");
    return 0;
}
#endif

#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
/* Check both halves of each vector independently, including the
 * fourth output, which is stored separately from the three rows. */
static int check_transform_routes(void)
{
    if (!__builtin_cpu_supports("avx2")) {
        puts("No AVX2 on this host; wide transform comparison not run");
        return 0;
    }
    uint32_t state = 203045u;
    for (unsigned n = 0; n < 4096; ++n) {
        mlk_polyvec768 a, b;
        mlk_poly c, d;
        for (unsigned i = 0; i < 3; ++i) {
            for (unsigned j = 0; j < 256; ++j) {
                state = state * 1664525u + 1013904223u;
                int x = (int)(state % 5u) - 2;
                if (n < 768) x = n == 256*i + j ? 1 : 0;
                if (n == 768 || n == 769) x = n == 768 ? -2 : 2;
                a.vec[i].coeffs[j] = (int16_t)x;
            }
        }
        b = a;
        qpn_peer_forward(&a);
        qpn_peer_forward_wide(&b);
        for (unsigned i = 0; i < 3; ++i)
            REQUIRE(memcmp(a.vec[i].coeffs, b.vec[i].coeffs, 512) == 0);
        for (unsigned i = 0; i < 4; ++i) {
            int16_t *p = i < 3 ? a.vec[i].coeffs : c.coeffs;
            for (unsigned j = 0; j < 256; ++j) {
                state = state * 1664525u + 1013904223u;
                int x = (int)(state % 27899u) - 13949;
                if (n < 1024) x = n == 256*i + j ? 13949 : 0;
                if (n >= 1024 && n < 1028)
                    x = ((n >> ((j >> 1) & 1u)) & 1u) ? 13949 : -13949;
                p[j] = (int16_t)x;
            }
        }
        b = a;
        d = c;
        qpn_peer_inverse_wide(&b, &d);
        for (unsigned i = 0; i < 4; ++i) {
            int16_t *p = i < 3 ? a.vec[i].coeffs : c.coeffs;
            const int16_t *q = i < 3 ? b.vec[i].coeffs : d.coeffs;
            qpn_peer_inverse_impl(p, 0);
            REQUIRE(memcmp(p, q, 512) == 0);
        }
    }
    puts("PASS 4096 AVX2 forward triples and inverse quadruples");
    return 0;
}

/* Scalar permutation and bit-level CBD2 oracle. Include every one-bit
 * seed, the all-zero seed and every byte offset within a 32-byte block. */
static int check_noise_routes(void)
{
    uint32_t state = 203040u;
    const int avx2 = __builtin_cpu_supports("avx2");
    for (unsigned trial = 0; trial < 1024; ++trial) {
        uint8_t storage[32 + 31] = {0};
        uint8_t *seed = storage + trial % 32;
        if (trial > 0 && trial <= 256) {
            seed[(trial - 1) / 8] = (uint8_t)(1u << ((trial - 1) % 8));
        } else if (trial > 256) {
            for (unsigned i = 0; i < 32; ++i) {
                state = 1664525u * state + 1013904223u;
                seed[i] = (uint8_t)(state >> 24);
            }
        }
        mlk_polyvec768 r, e;
        mlk_poly e2;
        int16_t ref[7][256];
        for (unsigned nonce = 0; nonce < 7; ++nonce) {
            uint64_t a[25] = {0};
            uint8_t *bytes = (uint8_t *)a;
            memcpy(bytes, seed, 32);
            bytes[32] = (uint8_t)nonce;
            bytes[33] = 0x1f;
            bytes[135] = 0x80;
            qpn_reference_permute(a);
            for (unsigned j = 0; j < 256; ++j) {
                const unsigned x = (unsigned)bytes[j/2] >> (4u * (j%2));
                const int pos = (int)(x & 1u) + (int)((x >> 1) & 1u);
                const int neg = (int)((x >> 2) & 1u) + (int)((x >> 3) & 1u);
                ref[nonce][j] = (int16_t)(pos - neg);
            }
        }
        for (unsigned route = 0; route < (avx2 ? 2u : 1u); ++route) {
            memset(&r, 0xa5, sizeof(r));
            memset(&e, 0xa5, sizeof(e));
            memset(&e2, 0xa5, sizeof(e2));
            if (route == 0) qpn_sample_seven(&r, &e, &e2, seed);
            else qpn_peer_noise_wide(&r, &e, &e2, seed);
            for (unsigned j = 0; j < 3; ++j) {
                REQUIRE(memcmp(r.vec[j].coeffs, ref[j], sizeof(ref[j])) == 0);
                REQUIRE(memcmp(e.vec[j].coeffs, ref[j + 3], sizeof(ref[j])) == 0);
            }
            REQUIRE(memcmp(e2.coeffs, ref[6], sizeof(ref[6])) == 0);
        }
    }
    puts(avx2 ? "PASS 1024 x 7 noise polynomials on baseline and AVX2" :
                "PASS 1024 x 7 noise polynomials on baseline");
    return 0;
}
#endif

int main(void)
{
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
    REQUIRE(check_noise_routes() == 0);
    REQUIRE(check_transform_routes() == 0);
#endif
#if defined(QPN_PEER_SSE2) || defined(QPN_PEER_NEON)
    REQUIRE(check_eight_lanes() == 0);
    REQUIRE(qpn_check_products() == 0);
    puts("PASS 4096 x 4 x 256 exact dot-product coefficients and inverse bounds");
#endif
#if defined(QPN_PEER_BYTE_CBD2)
    REQUIRE(check_cbd2_bytes() == 0);
#endif
#ifdef QPN_BATCH_PUBLIC_MATRIX
    uint64_t seed = UINT64_C(0xde597320f);
    for (unsigned i = 0; i < 2048; ++i) {
        uint64_t batch[25][4];
        uint64_t scalar[4][25];
        for (unsigned j = 0; j < 4; ++j) {
            for (unsigned k = 0; k < 25; ++k) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                scalar[j][k] = batch[k][j] = i == 0 ? 0 : seed;
            }
#if defined(QPN_MLKEM_PEER_BMI)
            uint64_t single[25];
            memcpy(single, scalar[j], sizeof(single));
            qpn_peer_permute(single);
#endif
            qpn_reference_permute(scalar[j]);
#if defined(QPN_MLKEM_PEER_BMI)
            REQUIRE(memcmp(single, scalar[j], sizeof(single)) == 0);
#endif
        }
#if defined(QPN_MLKEM_PEER_BMI)
        if (qpn_public_has_vl()) {
            uint64_t vl[25][4];
            memcpy(vl, batch, sizeof(vl));
            qpn_public_permute_vl(vl);
            for (unsigned j = 0; j < 4; ++j) {
                for (unsigned k = 0; k < 25; ++k) REQUIRE(scalar[j][k] == vl[k][j]);
            }
        }
#endif
        qpn_parallel_permute(batch);
        for (unsigned j = 0; j < 4; ++j) {
            for (unsigned k = 0; k < 25; ++k) REQUIRE(scalar[j][k] == batch[k][j]);
        }
    }
    puts("PASS 2048 batches of complete permutations");
#if defined(QPN_MLKEM_PEER_BMI)
    puts(__builtin_cpu_supports("bmi") ? "PASS 8192 BMI1 permutations" :
          "PASS 8192 baseline permutations on a CPU without BMI1");
#endif
#endif
#ifdef QPN_SCALAR_KECCAK
    uint64_t seed = UINT64_C(0xde597320f);
    for (unsigned i = 0; i < 2048; ++i) {
        uint64_t a[25], b[25];
        for (unsigned j = 0; j < 25; ++j) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            a[j] = b[j] = i == 0 ? 0 : seed;
        }
        qpn_reference_permute(a);
        qpn_scalar_permute(b);
        REQUIRE(memcmp(a, b, sizeof(a)) == 0);
    }
    puts("PASS 2048 scalar complete permutations");
#endif
    REQUIRE(check_inverse() == 0);
    REQUIRE(check_public_collector() == 0);
#if defined(QPN_BATCH_PUBLIC_MATRIX) && defined(QPN_MLKEM_PEER_BMI)
    REQUIRE(check_public_words() == 0);
#endif
    REQUIRE(check_public_expansion() == 0);
    REQUIRE(check_public_hash_stream() == 0);
    REQUIRE(check_public_lanes() == 0);
    REQUIRE(check_encoded_boundaries() == 0);
    REQUIRE(check_compression() == 0);
    int16_t p[256];
    uint8_t buf[320], pk[1184], ctx[6176], m[32], a[1120], b[1120];
    for (int32_t base = -32768; base < 32768; base += 256) {
        for (unsigned off = 0; off < 4; ++off) {
            for (unsigned j = 0; j < 256; ++j)
                p[j] = (int16_t)(base + (int32_t)((j + off) % 256));
            qpn_peer_emit_4(buf, p);
            REQUIRE(compare_bits(buf, p, 4) == 0);
            qpn_peer_emit_10(buf, p);
            REQUIRE(compare_bits(buf, p, 10) == 0);
        }
    }
    puts("PASS 65536 signed coefficients x 4 offsets x 2 SDK widths");
    for (unsigned i = 0; i < 25; ++i) {
        REQUIRE(fread(pk, 1, sizeof(pk), stdin) == sizeof(pk));
        REQUIRE(fread(m, 1, sizeof(m), stdin) == sizeof(m));
        REQUIRE(fread(a, 1, sizeof(a), stdin) == sizeof(a));
        REQUIRE(QPN_MLKEM_BRIDGE(768_encapsulate_derand)(b, b + 1088, pk, m) == 0);
        REQUIRE(memcmp(a, b, sizeof(a)) == 0);
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(ctx, pk) == 0);
        REQUIRE(QPN_MLKEM_BRIDGE(768_apply_peer)(b, b + 1088, ctx, m) == 0);
        REQUIRE(memcmp(a, b, sizeof(a)) == 0);
        /* The prepared record has byte alignment at the public boundary. */
        for (unsigned off = 0; off < 16; ++off) {
            uint8_t storage[6176 + 17];
            uint8_t *record = storage + off + 1;
            memset(storage, 0xa5, sizeof(storage));
            memcpy(record, ctx, sizeof(ctx));
            REQUIRE(QPN_MLKEM_BRIDGE(768_apply_peer)(b, b + 1088, record, m) == 0);
            REQUIRE(memcmp(a, b, sizeof(a)) == 0);
            REQUIRE(memcmp(ctx, record, sizeof(ctx)) == 0);
            REQUIRE(storage[off] == 0xa5 && record[sizeof(ctx)] == 0xa5);
        }
        for (unsigned j = 0; j < 512; ++j) {
            REQUIRE(fread(m, 1, sizeof(m), stdin) == sizeof(m));
            REQUIRE(QPN_MLKEM_INTERNAL(768_enc_derand)(a, a + 1088, pk, m) == 0);
            REQUIRE(QPN_MLKEM_BRIDGE(768_encapsulate_derand)(b, b + 1088, pk, m) == 0);
            REQUIRE(memcmp(a, b, sizeof(a)) == 0);
            REQUIRE(QPN_MLKEM_BRIDGE(768_apply_peer)(b, b + 1088, ctx, m) == 0);
            REQUIRE(memcmp(a, b, sizeof(a)) == 0);
        }
        pk[0] = 1;
        pk[1] = (uint8_t)((pk[1] & 240u) | 13u);
        REQUIRE(QPN_MLKEM_BRIDGE(768_prepare_peer)(ctx, pk) == -4);
        REQUIRE(QPN_MLKEM_BRIDGE(768_encapsulate_derand)(b, b + 1088, pk, m) == -4);
    }
    REQUIRE(fgetc(stdin) == EOF && !ferror(stdin));
    puts("PASS 25 prepared records at all 16 byte alignments");
    puts("PASS 25 ACVP vectors, 12800 three-way outputs and 25 noncanonical public keys");
    return 0;
}
