/* Validate the signed-high identities of the Arm code using a separate
 * scalar model. This runs without NEON and is not a compiler test. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include "peer_inverse.h"

static int signed_word(int64_t x) {
    return (int)(((uint64_t)x + 32768u) & 65535u) - 32768;
}

static int floor_div(int x, int r) {
    return x/r - (x%r < 0);
}

static int high2(int x, int z) {
    int h = floor_div(x*z, 32768);
    if (h < INT16_MIN || h > INT16_MAX) abort();
    return h;
}

static int centered(int x) {
    int q = floor_div(high2(x,20159)+1024,2048);
    return x-3329*q;
}

static int product(int x, int z) {
    int t = signed_word((int64_t)x*signed_word(-3327*z));
    int d = high2(x,z)-high2(t,3329);
    if (d%2 != 0 || (int64_t)x*z-(int64_t)t*3329 != (int64_t)d*32768) abort();
    return d/2;
}

static int root(unsigned k) {
    int a=1;
    for (int j=0;j<7;j++) {
        a=(a*a)%3329;
        if ((k & 1u) != 0) a=(a*17)%3329;
        k >>= 1;
    }
    a=(a*65536)%3329;
    return a>1664?a-3329:a;
}

int main(void) {
    for (int x=-20000;x<=20000;++x)
        if (centered(x)!=qpn_peer_center((int16_t)x) || centered(x)<-1664 || centered(x)>1664)
            return 1;
    for (unsigned i=0;i<=256;i++) {
        int z=i<128?root(i):(i<256?qpn_peer_root[i-128]:1441);
        for (int x=INT16_MIN;x<=INT16_MAX;++x)
            if (product(x,z)!=qpn_peer_mont(x,(int16_t)z)) return 2;
    }
    /* The correction is determined entirely by the low word. Check
     * both extremes of the admitted high-word interval for each low word. */
    for (int i=0;i<65536;++i) {
        for (int j=-1;j<=1;j+=2) {
            int a=j*(6*4095*32768);
            int h=floor_div(a-i,65536)+(j<0);
            int x=h*65536+i;
            int t=signed_word(-3327*i);
            int corrected=h-floor_div(high2(t,3329),2);
            if ((int64_t)x-3329*t!=(int64_t)corrected*65536 || abs(corrected)>13949) return 3;
        }
    }
    puts("PASS scalar model: 40001 centered inputs, 257 x 65536 products, 2 x 65536 dot corrections");
    return 0;
}
