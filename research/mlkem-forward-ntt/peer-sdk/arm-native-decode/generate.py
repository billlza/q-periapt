"""Paired ARM public SHAKE states. Process two streams with 25 vector variables."""
from pathlib import Path
import runpy

def header(width,sha3):
    if width not in (2,4):
        raise ValueError(width)
    raw=runpy.run_path(str(Path(__file__).with_name("base.py")))["header"](2)
    if width==4:
        # Reuse the identical two-lane permutation. Only public rejection sampling differs.
        matrix=raw[raw.index('static void qpm2_matrix'):]
        return matrix.replace("qpm2_matrix","qpm4_matrix").replace("qpn_collect_public","qpa_collect")
    rot=[0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
    def cycle(x,r):
        if r==0:
            return x
        return f'vsriq_n_u64(vshlq_n_u64({x},{r}),{x},{64-r})'
    def xor(a,b):
        return f'veorq_u64({a},{b})'
    def triple(a,b,c):
        if sha3: return f'veor3q_u64({a},{b},{c})'
        return xor(xor(a,b),c)
    lines=[raw.split("    MLK_ALIGN uint64_t b")[0]]
    put=lines.append
    for i in range(25):
        put(f'    uint64x2_t a{i}=vld1q_u64(a[{i}]);')
    put('    for (unsigned round=0;round<24;++round) {')
    for i in range(5):
        p=triple(f'a{i}',f'a{i+5}',f'a{i+10}')
        put(f'        const uint64x2_t c{i}='+triple(p,f'a{i+15}',f'a{i+20}')+';')
    for x in range(5):
        left,right=f'c{(x+4)%5}',f'c{(x+1)%5}'
        d=f'vrax1q_u64({left},{right})' if sha3 else xor(left,cycle(right,1))
        put(f'        const uint64x2_t d{x}={d};')
        for i in range(x,25,5):
            e=xor(f'a{i}',f'd{x}')
            if sha3 and rot[i]:
                e=f'vxarq_u64(a{i},d{x},{64-rot[i]})'
            else: e=cycle(e,rot[i])
            put(f'        const uint64x2_t b{i//5+5*((2*x+3*(i//5))%5)}={e};')
    for i in range(25):
        k=i-i%5
        a,b,c=f'b{i}',f'b{k+(i+1)%5}',f'b{k+(i+2)%5}'
        e=f'vbcaxq_u64({a},{c},{b})' if sha3 else xor(a,f'vbicq_u64({c},{b})')
        if i==0: e=xor(e,'vdupq_n_u64(rc[round])')
        put(f'        a{i}={e};')
    put('    }')
    for i in range(25):
        put(f'    vst1q_u64(a[{i}],a{i});')
    put('}')
    put(raw[raw.index('static void qpm2_matrix'):])
    return '\n'.join(lines)

def collect():
    rows=[]
    for mask in range(256):
        ids=[j for i in range(8) if (mask>>i)&1 for j in [2*i,2*i+1]]
        rows.append('    {'+','.join(map(str,ids+[255]*(16-len(ids))))+'},')
    return """
/* Public matrix only, little-endian AArch64. Each table lookup depends on
 * public rho. Read 16 bytes only if present and consume the first 12. */
static const uint8_t qpa_shuffle[256][16] = {
"""+'\n'.join(rows)+"""
};
static unsigned qpa_collect(int16_t r[256], unsigned n, const uint8_t *s, unsigned bytes)
{
    const uint8x16_t idx = {0,1,1,2,3,4,4,5,6,7,7,8,9,10,10,11};
    const int16x8_t shift = {0,-4,0,-4,0,-4,0,-4};
    const uint16x8_t weight = {1,2,4,8,16,32,64,128};
    while (bytes >= 16 && n <= 248) {
        uint16x8_t x = vreinterpretq_u16_u8(vqtbl1q_u8(vld1q_u8(s),idx));
        x = vandq_u16(vshlq_u16(x,shift),vdupq_n_u16(4095));
        const uint16x8_t accept = vcltq_u16(x,vdupq_n_u16(3329));
        const unsigned mask = vaddvq_u16(vandq_u16(accept,weight));
        const uint8x16_t packed = vqtbl1q_u8(vreinterpretq_u8_u16(x),vld1q_u8(qpa_shuffle[mask]));
        vst1q_s16(r+n,vreinterpretq_s16_u8(packed));
        n += (unsigned)__builtin_popcount(mask);
        bytes-=12;
        s+=12;
    }
    return qpn_collect_public(r,n,s,bytes);
}
"""
