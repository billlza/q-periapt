/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_SIMD_ARITHMETIC_H
#define QPN_SIMD_ARITHMETIC_H
#include <stdint.h>

int qpn_030_forward_ntt(int16_t p[256]);
void qpn_030_inverse(int16_t p[256]);
void qpn_030_cache(int16_t out[128], const int16_t p[256]);
void qpn_030_dot(int16_t out[256], const int16_t *a, const int16_t *b,
             const int16_t *cached, unsigned rank);
#endif
