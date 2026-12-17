static int qpt_test(void)
{
    for (unsigned i=0; i<128; ++i) {
        const int16_t z=mlk_zetas[i];
        for (int32_t x=-32768; x<=32767; ++x) {
            const int16_t t=(int16_t)x;
            if (qpt_mul(t,z)!=mlk_fqmul(t,z)) return 1;
            if (qpt_mul(t,(int16_t)-z)!=mlk_fqmul(t,(int16_t)-z)) return 2;
        }
    }
    uint32_t rnd=42;
    for (unsigned n=0; n<4096; ++n) {
        mlk_polyvec a, b;
        mlk_polyvec_mulcache x, y;
        int16_t u[256], v[256];
        for (unsigned j=0; j<256; ++j) {
            rnd ^= rnd<<13; rnd ^= rnd>>17; rnd ^= rnd<<5;
            u[j]=(int16_t)((int32_t)(rnd&65535u)-32768);
            if (n<256) u[j]=(int16_t)(j==n ? -32768 : 0);
            for (unsigned i=0; i<3; ++i) {
                int32_t val=(int32_t)((rnd>>(i*8))%5)-2;
                if (n<256) val=(j==n)?(int32_t)i-2:0;
                else if (n<260) val=((j+n)&1u)?3328:-3328;
                else if (n>=2048) val=(int32_t)((rnd>>(i*6))%6657)-3328;
                a.vec[i].coeffs[j]=(int16_t)val;
            }
        }
        memcpy(v,u,sizeof(v));
        qpn_peer_inverse(u);
        qpt_inverse(v);
        if (memcmp(u,v,sizeof(u))!=0) return 3;
        memcpy(&b,&a,sizeof(b));
        mlk_polyvec_ntt(&a);
        mlk_polyvec_mulcache_compute(&x,&a);
        qpt_forward(&b,&y);
        if (memcmp(&a,&b,sizeof(a)) || memcmp(&x,&y,sizeof(x))) return 4;
    }
    return 0;
}
