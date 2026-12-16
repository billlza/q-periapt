/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_PUBLIC_SAMPLER_H
#define QPN_PUBLIC_SAMPLER_H
#include <stdint.h>
#ifdef QPN_TEST_COUNT_NTT
unsigned long qpn_sample_calls(void);
#endif
unsigned qpn_sample_public(int16_t r[256], const uint8_t *buf, unsigned buflen);
#endif
