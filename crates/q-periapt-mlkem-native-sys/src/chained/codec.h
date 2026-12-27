/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_MATCHED_CODEC_H
#define QPN_MATCHED_CODEC_H
#include <stdint.h>
void qpn_030_encode12(uint8_t out[384], const int16_t p[256]);
void qpn_030_decode12(int16_t p[256], const uint8_t in[384]);
#endif
