static int qpm_test(void)
{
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
        uint64_t lanes[25][2], lanes4[25][4], ref[25];
        for (unsigned k=0;k<25;++k) for (unsigned j=0;j<4;++j) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            lanes4[k][j]=state;
            if (j<2) lanes[k][j]=state;
        }
        qpm2_permute(lanes);
        for (unsigned j=0;j<2;++j) {
            for (unsigned k=0;k<25;++k) ref[k]=lanes4[k][j];
            mlk_keccakf1600_permute(ref);
            for (unsigned k=0;k<25;++k) QPM_TEST(ref[k]==lanes[k][j]);
        }
        qpm4_permute(lanes4);
        for (unsigned k=0;k<25;++k) for (unsigned j=0;j<2;++j)
            QPM_TEST(lanes4[k][j]==lanes[k][j]);
    }
    return 0;
}
