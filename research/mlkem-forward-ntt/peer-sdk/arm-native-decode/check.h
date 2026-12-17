static int qpm_test(void)
{
    for (unsigned mask=0; mask<256; ++mask) {
        uint8_t sample[16] = {0};
        for (unsigned i=0;i<4;++i) {
            unsigned a=(mask&(1u<<(2*i))) ? 3328u-i : 3329u;
            unsigned b=(mask&(2u<<(2*i))) ? 512u+i : 4095u;
            sample[3*i]=(uint8_t)a;
            sample[3*i+1]=(uint8_t)((a>>8)|(b<<4));
            sample[3*i+2]=(uint8_t)(b>>4);
        }
        for (unsigned n=247;n<=256;++n) for (unsigned len=11;len<=16;++len) {
            int16_t x[258]={0}, y[258]={0};
            x[257]=y[257]=1234;
            unsigned a=qpn_collect_public(x+1,n,sample,len);
            unsigned b=qpa_collect(y+1,n,sample,len);
            QPM_TEST(a==b && b<=256 && !memcmp(x,y,(a+1)*sizeof(int16_t)) && y[257]==1234);
        }
    }
    uint8_t rho[32] = {0};
    mlk_polymat oracle, probe;
    uint64_t state = 13;
    for (unsigned i=0; i<2048; ++i) {
        for (unsigned j=0;j<32;++j) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            rho[j] = (uint8_t)(state >> 32);
        }
        if (i<2) memset(rho,i==0?0:255,sizeof(rho));
        mlk_gen_matrix(&oracle,rho,1);
        qpm2_matrix(&probe,rho);
        QPM_TEST(memcmp(&oracle,&probe,sizeof(probe))==0);
    }
    for (unsigned pos=0;pos<768;++pos) {
        const unsigned tests[4]={0,3328,3329,4095};
        for (unsigned t=0;t<4;++t) {
            uint8_t pk[1184]={0};
            unsigned offset=(pos/2)*3;
            unsigned val=tests[t]<<((pos%2)*12);
            pk[offset]=(uint8_t)val;
            pk[offset+1]=(uint8_t)(val>>8);
            pk[offset+2]=(uint8_t)(val>>16);
            mlk_polyvec expected, actual;
            mlk_polyvec_frombytes(&expected,pk);
            QPM_TEST(qpa_decode(&actual,pk)==(tests[t]<3329));
            QPM_TEST(memcmp(&expected,&actual,sizeof(actual))==0);
            if (t>=2) {
                uint8_t ct[1088],ss[32],coins[32]={0};
                QPM_TEST(qpm4_enc(ct,ss,pk,coins)==MLK_ERR_INVALID_PK);
                QPM_TEST(qpm2_enc(ct,ss,pk,coins)==MLK_ERR_INVALID_PK);
            }
        }
    }
    return 0;
}
