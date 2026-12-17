/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#include <stdint.h>
#include <stdlib.h>
#include <valgrind/memcheck.h>

void fixture_mark(uint8_t *p) {
    uint8_t bits[32] = {0};
    if (RUNNING_ON_VALGRIND == 0) abort();
    (void)VALGRIND_MAKE_MEM_UNDEFINED(p, 32);
    if (VALGRIND_GET_VBITS(p, bits, 32) != 1) abort();
    for (unsigned i = 0; i < 32; i++) if (bits[i] != 255) abort();
}

void fixture_result(uint8_t *p) {
    uint8_t bits[32] = {0};
    unsigned any = 0;
    if (VALGRIND_GET_VBITS(p, bits, 32) != 1) abort();
    for (unsigned i = 0; i < 32; i++) any |= bits[i];
    if (any == 0) abort();
    (void)VALGRIND_MAKE_MEM_DEFINED(p, 32);
}

void fixture_control(const uint8_t *p) {
    (void)VALGRIND_CHECK_MEM_IS_DEFINED(p, 32);
}
