/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "check failed at %s:%d: %s\n", __FILE__, __LINE__, #c); exit(2); } } while (0)
enum { KEYS = 25, CALLS = 256, BLOCKS = 32 };
static uint8_t messages[BLOCKS][CALLS][32];
static uint64_t now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}
static unsigned random_order(uint32_t *x) {
    *x ^= *x << 13;
    *x ^= *x >> 17;
    *x ^= *x << 5;
    return *x;
}
static void read_exact(void *p, size_t n) { CHECK(fread(p, 1, n, stdin) == n); }
#include WRAPPER
int main(int argc, char **argv) {
    CHECK(argc == 2);
    uint32_t seed = (uint32_t)strtoul(argv[1], NULL, 10);
    puts("level,uses,block,prepared_first,baseline_ns,prepared_ns,calls,context_bytes");
    qp_run_512(&seed);
    qp_run_768(&seed);
    qp_run_1024(&seed);
    CHECK(fgetc(stdin) == EOF && !ferror(stdin));
    return 0;
}
