#include <arm_neon.h>
/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include "mlkem_bridge_portable.c"
#define REQ(x) do { if (!(x)) { fprintf(stderr, "failed at %d\n", __LINE__); exit(1); } } while (0)
typedef int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
static enc const entries[] = { QPN_MLKEM_BRIDGE(768_encapsulate_derand), qpm2_enc, qpm4_enc };
static uint8_t ek[25][1184], coins[25][512][32], rows[4][64][1120];

static uint8_t fresh[65*64][1184];
static void generate(void)
{
    uint8_t seed[64] = {0}, sk[2400];
    for (unsigned i=0; i<65*64; ++i) {
        seed[0]=(uint8_t)i;
        seed[1]=(uint8_t)(i>>8);
        REQ(QPN_MLKEM_BRIDGE(768_keypair_derand)(fresh[i],sk,seed)==0);
    }
}

static uint64_t now(void)
{
    struct timespec TS;
    REQ(clock_gettime(CLOCK_MONOTONIC, &TS) == 0);
    return (uint64_t)TS.tv_sec * UINT64_C(1000000000) + (uint64_t)TS.tv_nsec;
}

static void check(void)
{
    uint8_t m[32], ref[1120], out[1120], bad[1184];
    for (unsigned i=0; i<25; ++i) {
        REQ(fread(ek[i], 1, 1184, stdin) == 1184);
        REQ(fread(m, 1, 32, stdin) == 32);
        REQ(fread(ref, 1, 1120, stdin) == 1120);
        REQ(fread(coins[i], 1, sizeof(coins[i]), stdin) == sizeof(coins[i]));
        for (unsigned k=0; k<3; ++k) {
            REQ(entries[k](out, out+1088, ek[i], m)==0);
            REQ(memcmp(out, ref, 1120)==0);
        }
        for (unsigned j=0; j<512; ++j) {
            REQ(entries[0](ref, ref+1088, ek[i], coins[i][j])==0);
            for (unsigned k=1; k<3; ++k) {
                REQ(entries[k](out, out+1088, ek[i], coins[i][j])==0);
                REQ(memcmp(out, ref, 1120)==0);
            }
        }
        memcpy(bad, ek[i], sizeof(bad));
        bad[0]=1; bad[1]=(uint8_t)((bad[1]&240u)|13u);
        for (unsigned k=0; k<3; ++k) REQ(entries[k](out,out+1088,bad,m)==-4);
    }
    REQ(fgetc(stdin)==EOF && !ferror(stdin));
    puts("PASS 25 ACVP, 12800 three-way matches, 25 noncanonical keys");
}

static uint64_t run(enc f,unsigned slot,unsigned index)
{
    const uint64_t t=now();
    for (unsigned i=0; i<64; ++i) {
        unsigned k = (i+index)%25;
        uint8_t *out=rows[slot][i];
        REQ(f(out, out+1088, fresh[index*64+i], coins[k][(i+index*64)%512])==0);
    }
    return now()-t;
}

int main(int argc, char **argv)
{
    REQ(qpm_test()==0);
    puts("PASS 2048 nine-entry matrices, 1024 pairs of permutation inputs");

    check();
    if (argc==1) return 0;
    generate();
    REQ(argc==2 && !strcmp(argv[1], "time"));
    for (unsigned i=0; i<=64; ++i) for (unsigned j=0; j<3; ++j) {
        unsigned pair=(i+j)%3;
        unsigned a=(pair==2)?1u:0u, b=(pair==0)?1u:2u;
        unsigned flip=(i+pair)%2;
        uint64_t ns[4];
        for (unsigned s=0; s<4; ++s) {
            unsigned which=((s==0 || s==3) ^ (int)flip)?a:b;
            ns[s]=run(entries[which],s,i);
        }
        for (unsigned s=1; s<4; ++s) REQ(memcmp(rows[0], rows[s], sizeof(rows[0]))==0);
        if (i>0) printf("PORT,%u,%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",a,b,i,flip,ns[0],ns[1],ns[2],ns[3]);
    }
    return 0;
}
