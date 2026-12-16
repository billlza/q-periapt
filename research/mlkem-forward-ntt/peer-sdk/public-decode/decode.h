/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Experimental equivalent of canonical re-encoding for public, 12-bit
 * ML-KEM-768 coefficients. Keep the ordinary upstream check as the oracle.
 */
#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLKEM_POLYVECBYTES != 1152
#error ML-KEM-768 only
#endif
static int qp_decode(mlk_polyvec *v, const uint8_t pk[1184])
{
    /* For x in [0,4095], x+767 fits in 13 bits. Bit 12 is set exactly
     * when x >= 3329. OR retains it across the full 768-element pass.
     * The public 32-byte matrix seed is outside this test. */
    unsigned flags = 0;
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 128; ++j) {
            const uint8_t *p = pk + 384*i + 3*j;
            unsigned x = p[0] | (((unsigned)p[1] & 15u) << 8);
            unsigned y = ((unsigned)p[1] >> 4) | ((unsigned)p[2] << 4);
            v->vec[i].coeffs[2*j] = (int16_t)x;
            v->vec[i].coeffs[2*j+1] = (int16_t)y;
            flags |= (x + 767u) | (y + 767u);
        }
    }
    return (flags >> 12) != 0 ? MLK_ERR_INVALID_PK : 0;
}

static int qp_scan(mlk_polyvec *v, const uint8_t pk[1184])
{
    unsigned flags = 0;
    mlk_polyvec_frombytes(v, pk);
    for (unsigned i = 0; i < 3; ++i)
        for (unsigned j = 0; j < 256; ++j)
            flags |= (unsigned)v->vec[i].coeffs[j] + 767u;
    return (flags >> 12) != 0 ? MLK_ERR_INVALID_PK : 0;
}

static int qp_check_decode(void)
{
    uint8_t pk[1184] = {0};
    mlk_polyvec upstream, a, b;
    memset(pk + 1152, 0xff, 32);
    for (unsigned i = 0; i < 768; ++i) {
        uint8_t *p = pk + 3*(i/2);
        for (unsigned j = 0; j < 4096; ++j) {
            unsigned x = j << (12*(i%2));
            p[0]=(uint8_t)x;
            p[1]=(uint8_t)(x>>8);
            p[2]=(uint8_t)(x>>16);
            int expected = j < 3329 ? 0 : MLK_ERR_INVALID_PK;
            if (qp_decode(&a, pk)!=expected || qp_scan(&b, pk)!=expected) return 1;
            if ((unsigned)a.vec[i/256].coeffs[i%256]!=j ||
                (unsigned)b.vec[i/256].coeffs[i%256]!=j) return 2;
            if (i<2 || j==3328 || j==3329 || j==4095) {
                if (mlk_kem_check_pk(pk, NULL)!=expected) return 3;
                mlk_polyvec_frombytes(&upstream, pk);
                if (memcmp(&a,&upstream,sizeof(a)) || memcmp(&b,&upstream,sizeof(b))) return 4;
            }
        }
        memset(p, 0, 3);
    }
    return 0;
}
