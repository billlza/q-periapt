/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Only this translation unit uses the selected ISA. All offsets, ranks,
 * shuffles and reduction positions depend exclusively on public indices. */
#include "arithmetic.h"
#include "schedule.h"
#include <string.h>

#if defined(__AVX512BW__)
#include <immintrin.h>
#define LANES 32
#elif defined(__AVX2__)
#include <immintrin.h>
#define LANES 16
#elif defined(__aarch64__) && defined(__AARCH64EL__)
#include <arm_neon.h>
#define LANES 8
#else
#error This experiment needs AVX2, AVX-512BW or little-endian AArch64 NEON
#endif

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

/* Montgomery factors in signed high products are bounded by 3329. The NEON
 * doubled product cannot saturate, so shifting its high half is exact. */
static inline vec high(vec x, vec factor)
{
#if LANES == 32
    return (vec)_mm512_mulhi_epi16((__m512i)x, (__m512i)factor);
#elif LANES == 16
    return (vec)_mm256_mulhi_epi16((__m256i)x, (__m256i)factor);
#else
    return (vec)vshrq_n_s16(vqdmulhq_s16((int16x8_t)x, (int16x8_t)factor), 1);
#endif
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
#ifdef QPN_CHAINED
#if LANES != 32
#error Chained tiles require AVX-512BW
#endif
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
#else
#define FW_LEFT(w,a,b) LEFT_##w(a,b)
#define FW_RIGHT(w,a,b) RIGHT_##w(a,b)
#define IV_LEFT FW_LEFT
#define IV_RIGHT FW_RIGHT
#define LOW(w,x,y) FIRST_##w(x,y)
#define HIGH(w,x,y) SECOND_##w(x,y)
#define RESTORE(dir,a,b) ((void)0)
#endif

/* The forward input is in [-3328,3328]. The largest seven-layer magnitude
 * is 16117. The interval checker also supplies both endpoints at each index. */
static inline void forward_layer(int16_t p[256], unsigned w)
{
    unsigned k = 128 / w;
    for (unsigned base = 0; base < 256; base += 2 * w, ++k) {
        for (unsigned i = base; i < base + w; i += LANES) {
            qpn_step(1, w, i, k);
            vec x = load(p + i), t = wide_product(load(p + i + w), k);
            store(p + i, x + t);
            store(p + i + w, x - t);
        }
    }
}

#define FORWARD(W) do {                                                       \
    qpn_step(2, W, 2*off, off);                                               \
    vec x = FW_LEFT(W, a, b), y = FW_RIGHT(W, a, b);                          \
    vec t = mont(y, load(fw##W##_z + off), load(fw##W##_c + off));            \
    a = LOW(W, x + t, x - t);                                                 \
    b = HIGH(W, x + t, x - t);                                                \
} while (0)

__attribute__((noinline)) int forward_ntt(int16_t p[256])
{
#ifdef QPN_CHAINED
    forward_layer(p, 128);
    forward_layer(p, 64);
    forward_layer(p, 32);
#else
    for (unsigned w = 128; w >= LANES; w >>= 1) {
        forward_layer(p, w);
    }
#endif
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

int forward_ntt_batch(int16_t out[256], const int16_t in[256], unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        memcpy(out, in, 256 * sizeof(int16_t));
        if (forward_ntt(out) != 0) return -1;
    }
    return 0;
}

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
            qpn_step(3, w, i, k);
            vec x = load(p + i), y = load(p + i + w);
            store(p + i, inverse_sum(x + y, w));
            store(p + i + w, wide_product(y - x, k));
        }
    }
}

#define INVERSE(W) do {                                                       \
    qpn_step(4, W, 2*off, off);                                               \
    vec x = IV_LEFT(W, a, b), y = IV_RIGHT(W, a, b);                          \
    vec sum = inverse_sum(x + y, W);                                          \
    vec t = mont(y - x, load(iv##W##_z + off), load(iv##W##_c + off));        \
    a = LOW(W, sum, t);                                                       \
    b = HIGH(W, sum, t);                                                      \
} while (0)

void qpn_inverse(int16_t p[256])
{
    for (unsigned off = 0; off < 128; off += LANES) {
        qpn_step(5, 0, 2*off, 2*off + LANES);
        vec a = scaled(load(p + 2 * off)), b = scaled(load(p + 2 * off + LANES));
        INVERSE_TILE
        RESTORE(IV, a, b);
        store(p + 2 * off, a);
        store(p + 2 * off + LANES, b);
    }
#ifdef QPN_CHAINED
    inverse_layer(p, 32);
    inverse_layer(p, 64);
    inverse_layer(p, 128);
#else
    for (unsigned w = LANES; w <= 128; w <<= 1) {
        inverse_layer(p, w);
    }
#endif
}
#undef INVERSE

void qpn_cache(int16_t out[128], const int16_t p[256])
{
    for (unsigned i = 0; i < 128; i += LANES) {
        qpn_step(6, LANES, 2*i, i);
#if LANES == 8 && !defined(QPN_OLD_CACHE)
        vec odd = (vec)vld2q_s16(p + 2*i).val[1];
#else
        vec odd = ODD(load(p + 2*i), load(p + 2*i + LANES));
#endif
        store(out + i, mont(odd, load(cache_z + i), load(cache_c + i)));
    }
}

#if LANES == 8 && !defined(QPN_OLD_DOT)
#include "neon_dot.h"
#else
static inline acc products(vec x, vec y)
{
#if LANES == 32
    return (acc)_mm512_madd_epi16((__m512i)x, (__m512i)y);
#elif LANES == 16
    return (acc)_mm256_madd_epi16((__m256i)x, (__m256i)y);
#else
    int16x8_t a = (int16x8_t)x, b = (int16x8_t)y;
    return (acc)vpaddq_s32(vmull_s16(vget_low_s16(a), vget_low_s16(b)), vmull_high_s16(a, b));
#endif
}

/* The left input is unsigned 12-bit, right and cache may be full int16.
 * For ranks 2..4 each sum is bounded by 8 * 4095 * 32768 < 2^30.
 * Reduce once after the complete dot product. Packing the low/high halves
 * interleaves the two coefficients of each quadratic residue. */
void qpn_dot(int16_t out[256], const int16_t *a, const int16_t *b,
             const int16_t *cached, unsigned rank)
{
    for (unsigned i = 0; i < 256; i += LANES) {
        acc even = {0}, odd = {0};
        for (unsigned j = 0; j < rank; ++j) {
            unsigned pos = i + j * 256;
            qpn_step(7, rank, pos, pos / 2);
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

#endif

#ifdef QPN_NORMALIZE
/* Round x*20159/2^26 to the nearest integer. With |x| <= 32768 the
 * reciprocal error in coefficient units is <= 32768*447/2^26 < 1/2.
 * Therefore the integral remainder lies in [-1664,1664]. The product
 * quotient*q may exceed int16, so compute its low word unsigned. */
void qpn_canonical(int16_t p[256])
{
    for (unsigned i = 0; i < 256; i += LANES) {
        qpn_step(8, LANES, i, 0);
        vec x = load(p + i);
#if LANES == 8
        int16x8_t top = vqdmulhq_n_s16((int16x8_t)x, 20159);
        vec quotient = (vec)vrshrq_n_s16(top, 11);
#else
        vec quotient = (high(x, splat(20159)) + splat(512)) >> 10;
#endif
        vec r = (vec)((uvec)x - (uvec)quotient * (uint16_t)3329);
        store(p + i, r + ((r >> 15) & splat(3329)));
    }
}

/* R^2 = 1353 mod q. The low-word correction is 1353/q mod R. */
void qpn_tomont(int16_t p[256])
{
    for (unsigned i = 0; i < 256; i += LANES) {
        qpn_step(9, LANES, i, 0);
        store(p + i, mont(load(p + i), splat(1353), splat(20553)));
    }
}
#endif

/* Exhaust every signed lane for the public multipliers, including the
 * inverse scale and Montgomery one. The reference uses exact division. */
int verify_twiddles(void);
int verify_twiddles(void)
{
    for (unsigned k = 0; k <= 128; ++k) {
        int16_t z = k == 128 ? 1441 : wide_z[k];
        int16_t c = k == 128 ? -10079 : wide_c[k];
        for (int start = -32768; start < 32768; start += LANES) {
            int16_t x[LANES], y[LANES];
            for (int i = 0; i < LANES; ++i) x[i] = (int16_t)(start + i);
            store(y, mont(load(x), splat(z), splat(c)));
            for (int i = 0; i < LANES; ++i) {
                int32_t t = (int32_t)x[i] * z;
                int32_t m = (int32_t)((uint32_t)t * 62209u & 65535u);
                if (m >= 32768) m -= 65536;
                if ((int32_t)y[i] * 65536 != t - m * 3329 ||
                    y[i] < -2496 || y[i] > 2496) return 0;
            }
        }
    }
    return 1;
}
