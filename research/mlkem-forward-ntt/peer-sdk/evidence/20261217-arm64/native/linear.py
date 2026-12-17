"""Native ARM experiment. Keep the fixed platform profile, assembly and NTT."""
from pathlib import Path
import runpy
gen=runpy.run_path(str(Path(__file__).with_name("generate.py")))

def implementation(base,sha3,order):
    start=base.index("static void qpn_public_matrix")
    end=base.index("static int qpn_portable_one_shot")
    text="""
#if !defined(QPN_MLKEM_BUILD_NATIVE_AARCH64) || defined(MLK_USE_NATIVE_NTT_CUSTOM_ORDER)
#error Native AArch64 with standard coefficient order required
#endif
#if MLKEM_K != 3 || MLKEM_N != 256 || MLKEM_Q != 3329 || MLK_XOF_RATE != 168
#error Only ML-KEM-768 is supported
#endif
"""
    if 4 in order:
        text+=base[base.index("static unsigned qpn_collect_public"):start]
        matrix=gen["header"](2,True) if sha3 else base[start:end].replace("qpn_public_matrix","qpm2_matrix")
        text+=gen["collect"]()+matrix.replace("qpn_collect_public","qpa_collect")
    text+="""
/* 48 reads of exactly 24 bytes. All 768 public coefficients contribute
 * to the maximum before validating the encoding. No read touches rho. */
static int qpa_decode(mlk_polyvec *v, const uint8_t pk[1184])
{
    uint16x8_t high = vdupq_n_u16(0);
    for (unsigned i=0; i<3; ++i) {
        for (unsigned j=0; j<256; j+=16) {
            const uint8x8x3_t b = vld3_u8(pk+384*i+3*(j/2));
            const uint16x8_t middle = vmovl_u8(b.val[1]);
            const uint16x8_t a = vandq_u16(vorrq_u16(vmovl_u8(b.val[0]),
                vshlq_n_u16(middle,8)),vdupq_n_u16(4095));
            const uint16x8_t d = vorrq_u16(vshrq_n_u16(middle,4),vshll_n_u8(b.val[2],4));
            int16x8x2_t pair;
            pair.val[0]=vreinterpretq_s16_u16(a);
            pair.val[1]=vreinterpretq_s16_u16(d);
            vst2q_s16(v->vec[i].coeffs+j,pair);
            high=vmaxq_u16(high,vmaxq_u16(a,d));
        }
    }
    return vmaxvq_u16(high)<3329;
}
"""
    for variant in order:
        tail=base[end:].replace("qpn_portable_one_shot",f"qpm{variant}_enc")
        tail=tail[:tail.index("    /* The portable")]+"    if (!qpa_decode(&public_vector,pk)) return MLK_ERR_INVALID_PK;\n"+tail[tail.index("    mlk_memcpy(rho"):]
        call="mlk_gen_matrix(&matrix,rho,1);" if variant==2 else "qpm2_matrix(&matrix,rho);"
        text+="\n"+tail.replace("qpn_public_matrix(&matrix, rho);",call)
    return text
