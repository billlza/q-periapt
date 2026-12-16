/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Only this translation unit uses the selected ISA. All offsets, ranks,
 * shuffles and reduction positions depend exclusively on public indices. */
#include "arithmetic.h"
#include <string.h>
#include <immintrin.h>
#ifndef __AVX512BW__
#error Compile chained arithmetic with AVX-512BW
#endif
#define LANES 32
#include "layout.h"
typedef int16_t vec __attribute__((vector_size(2 * LANES)));
typedef uint16_t uvec __attribute__((vector_size(2 * LANES)));
typedef uint16_t halfvec __attribute__((vector_size(LANES)));
typedef int32_t acc __attribute__((vector_size(2 * LANES)));
typedef uint32_t uacc __attribute__((vector_size(2 * LANES)));

static inline vec load(const int16_t *p)
{
    vec x;
    memcpy(&x, p, sizeof(x));
    return x;
}

static inline void store(int16_t *p, vec x)
{
    memcpy(p, &x, sizeof(x));
}

static inline vec splat(int16_t value)
{
    const vec zero = {0};
    return zero + value;
}

/* Montgomery factors in signed high products are bounded by 3329. */
static inline vec high(vec x, vec factor)
{
    return (vec)_mm512_mulhi_epi16((__m512i)x, (__m512i)factor);
}

static inline vec mont(vec x, vec z, vec c)
{
    vec m = (vec)((uvec)x * (uvec)c);
    return high(x, z) - high(m, splat(3329));
}

static inline vec wide_product(vec y, unsigned k)
{
    return mont(y, splat(wide_z[k]), splat(wide_c[k]));
}

/* Chained tiles take both halves directly from the preceding layer.
 * The generated pair shuffles restore coefficient order at tile exit. */
#define FW_LEFT(w,a,b) FW_##w##_A(a,b)
#define FW_RIGHT(w,a,b) FW_##w##_B(a,b)
#define IV_LEFT(w,a,b) IV_##w##_A(a,b)
#define IV_RIGHT(w,a,b) IV_##w##_B(a,b)
#define LOW(w,x,y) (x)
#define HIGH(w,x,y) (y)
#define RESTORE(dir,a,b) do {                                                 \
    vec first = dir##_END_A(a, b);                                            \
    b = dir##_END_B(a, b);                                                    \
    a = first;                                                                \
} while (0)

/* The forward input is in [-3328,3328]. The largest seven-layer magnitude
 * is 16117. The interval checker also supplies both endpoints at each index. */
static inline void forward_layer(int16_t p[256], unsigned w)
{
    unsigned k = 128 / w;
    for (unsigned base = 0; base < 256; base += 2 * w, ++k) {
        for (unsigned i = base; i < base + w; i += LANES) {
            vec x = load(p + i), t = wide_product(load(p + i + w), k);
            store(p + i, x + t);
            store(p + i + w, x - t);
        }
    }
}

#define FORWARD(W) do {                                                       \
    vec x = FW_LEFT(W, a, b), y = FW_RIGHT(W, a, b);                          \
    vec t = mont(y, load(fw##W##_z + off), load(fw##W##_c + off));            \
    a = LOW(W, x + t, x - t);                                                 \
    b = HIGH(W, x + t, x - t);                                                \
} while (0)

__attribute__((noinline)) int qpn_030_forward_ntt(int16_t p[256])
{
    forward_layer(p, 128);
    forward_layer(p, 64);
    forward_layer(p, 32);
    for (unsigned off = 0; off < 128; off += LANES) {
        vec a = load(p + 2 * off), b = load(p + 2 * off + LANES);
        FORWARD_TILE
        RESTORE(FW, a, b);
        store(p + 2 * off, a);
        store(p + 2 * off + LANES, b);
    }
    return 0;
}
#undef FORWARD

/* The scale 1441 = R^2/128 mod q accepts every signed 16-bit input.
 * Both the scale and all twiddles bound their outputs by 2496. Between
 * reductions at widths 8 and 64, at most three consecutive sums can grow:
 * 2496 * 8 = 19968. A multiply by Montgomery one restores the bound.
 * The last sum has magnitude <=4992. Differences obey the same pre-multiply
 * bound as sums, including in the fused tile. */
static inline vec scaled(vec x)
{
    return mont(x, splat(1441), splat(-10079));
}

static inline vec inverse_sum(vec sum, unsigned width)
{
    return (width == 8 || width == 64) ? wide_product(sum, 0) : sum;
}

static inline void inverse_layer(int16_t p[256], unsigned w)
{
    unsigned k = 256 / w - 1;
    for (unsigned base = 0; base < 256; base += 2 * w, --k) {
        for (unsigned i = base; i < base + w; i += LANES) {
            vec x = load(p + i), y = load(p + i + w);
            store(p + i, inverse_sum(x + y, w));
            store(p + i + w, wide_product(y - x, k));
        }
    }
}

#define INVERSE(W) do {                                                       \
    vec x = IV_LEFT(W, a, b), y = IV_RIGHT(W, a, b);                          \
    vec sum = inverse_sum(x + y, W);                                          \
    vec t = mont(y - x, load(iv##W##_z + off), load(iv##W##_c + off));        \
    a = LOW(W, sum, t);                                                       \
    b = HIGH(W, sum, t);                                                      \
} while (0)

void qpn_030_inverse(int16_t p[256])
{
    for (unsigned off = 0; off < 128; off += LANES) {
        vec a = scaled(load(p + 2 * off)), b = scaled(load(p + 2 * off + LANES));
        INVERSE_TILE
        RESTORE(IV, a, b);
        store(p + 2 * off, a);
        store(p + 2 * off + LANES, b);
    }
    inverse_layer(p, 32);
    inverse_layer(p, 64);
    inverse_layer(p, 128);
}
#undef INVERSE

void qpn_030_cache(int16_t out[128], const int16_t p[256])
{
    for (unsigned i = 0; i < 128; i += LANES) {
        vec odd = ODD(load(p + 2*i), load(p + 2*i + LANES));
        store(out + i, mont(odd, load(cache_z + i), load(cache_c + i)));
    }
}

static inline acc products(vec x, vec y)
{
    return (acc)_mm512_madd_epi16((__m512i)x, (__m512i)y);
}

/* The left input is unsigned 12-bit, right and cache may be full int16.
 * For ranks 2..4 each sum is bounded by 8 * 4095 * 32768 < 2^30.
 * Reduce once after the complete dot product. Packing the low/high halves
 * interleaves the two coefficients of each quadratic residue. */
void qpn_030_dot(int16_t out[256], const int16_t *a, const int16_t *b,
             const int16_t *cached, unsigned rank)
{
    for (unsigned i = 0; i < 256; i += LANES) {
        acc even = {0}, odd = {0};
        for (unsigned j = 0; j < rank; ++j) {
            unsigned pos = i + j * 256;
            vec x = load(a + pos);
            uacc y = (uacc)load(b + pos);
            halfvec h;
            memcpy(&h, cached + pos / 2, sizeof(h));
            uacc z = __builtin_convertvector(h, uacc);
            even += products(x, (vec)((y & 65535u) | (z << 16)));
            odd += products(x, (vec)((y >> 16) | (y << 16)));
        }
        uacc u = (uacc)even, v = (uacc)odd;
        uvec lo = (uvec)((u & 65535u) | (v << 16));
        vec hi = (vec)((u >> 16) | (v & 0xffff0000u));
        vec m = (vec)(lo * (uint16_t)62209);
        store(out + i, hi - high(m, splat(3329)));
    }
}
