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
        qpm4_matrix(&probe,rho);
        QPM_TEST(memcmp(&oracle,&probe,sizeof(probe))==0);
    }
    for (unsigned i=0;i<1024;++i) {
        uint64_t lanes[25][2], input[25][2], ref[25];
        for (unsigned k=0;k<25;++k) for (unsigned j=0;j<2;++j) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            input[k][j]=state;
            lanes[k][j]=state;
        }
        qpm2_permute(lanes);
        for (unsigned j=0;j<2;++j) {
            for (unsigned k=0;k<25;++k) ref[k]=input[k][j];
            mlk_keccakf1600_permute(ref);
            for (unsigned k=0;k<25;++k) QPM_TEST(ref[k]==lanes[k][j]);
        }
    }
    return 0;
}
