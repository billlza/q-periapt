"""Generate isolated portable C candidates against the exact prepared header."""
from pathlib import Path
import sys
base = (Path(sys.argv[1])/'crates/q-periapt-mlkem-native-sys/src/prepared_peer.h').read_text()
def replace(s,old,new):
    if s.count(old)!=1: raise ValueError(old)
    return s.replace(old,new)
def cbd(s, bias):
    body = """/* Each byte supplies two consecutive eta=2 coefficients. Adjacent
 * bit sums fit in their original two-bit fields. The two differences
 * lie in [-2,2]. Process independent bytes with no indexed lookups. */
static inline void qpn_peer_cbd2(int16_t p[256], const uint8_t buf[128])
{
    for (unsigned j = 0; j < 128; ++j) {
        const unsigned x = buf[j];
        const unsigned d = (x & 0x55u) + ((x >> 1) & 0x55u);
"""
    if bias:
        body += """        /* Bias each nibble by 2. Both results fit in [0,4], so
         * neither subtraction borrows from a neighbouring nibble. */
        const unsigned b = 0x22u + (d & 0x33u) - ((d >> 2) & 0x33u);
        p[2*j] = (int16_t)((int)(b & 15u) - 2);
        p[2*j+1] = (int16_t)((int)(b >> 4) - 2);
"""
    else:
        body += """        p[2*j] = (int16_t)((int)(d & 3u) - (int)((d >> 2) & 3u));
        p[2*j+1] = (int16_t)((int)((d >> 4) & 3u) - (int)(d >> 6));
"""
    body += """    }
}

"""
    anchor='/* In ML-KEM-768 the two noise distributions coincide.'
    s=replace(s,anchor,'#if defined(QPN_SCALAR_KECCAK) || defined(QPN_BATCH_PUBLIC_MATRIX)\n'+body.rstrip()+'\n#endif\n\n'+anchor)
    for idx,buf in [('i','state'),('first + u','block')]:
        s=replace(s,f'MLK_ADD_PARAM_SET(mlk_poly_cbd_eta1)(out[{idx}], (const uint8_t *){buf});',f'qpn_peer_cbd2(out[{idx}]->coeffs, (const uint8_t *){buf});')
    return s
def cache(s):
    s=replace(s,'static void qpn_peer_forward(mlk_polyvec *v)','static void qpn_peer_forward(mlk_polyvec *v, mlk_polyvec_mulcache *cache)')
    s=replace(s,'        qpn_peer_forward_stage(p, 2);','''        /* The two odd outputs at distance two use +z and -z
         * respectively in the cached product. Both fit int16_t.
         * Retain the positive root for the first product. */
        for (unsigned j = 0; j < 64; ++j) {
            const int16_t z = mlk_zetas[64 + j];
            const int16_t a = p[4*j], b = p[4*j+1];
            const int16_t u = qpn_peer_split(p[4*j+2], z);
            const int16_t t = qpn_peer_split(p[4*j+3], z);
            p[4*j]   = (int16_t)(a + u);
            p[4*j+1] = (int16_t)(b + t);
            p[4*j+2] = (int16_t)(a - u);
            p[4*j+3] = (int16_t)(b - t);
            cache->vec[i].coeffs[2*j] = qpn_peer_split(p[4*j+1], z);
            cache->vec[i].coeffs[2*j+1] = qpn_peer_split(p[4*j+3], (int16_t)-z);
        }''')
    s=replace(s,'qpn_peer_forward(&w.r);','qpn_peer_forward(&w.r, &w.cache);')
    return replace(s,'#endif\n    mlk_polyvec_mulcache_compute(&w.cache, &w.r);','    mlk_polyvec_mulcache_compute(&w.cache, &w.r);\n#endif')
def collect(s):
    a=s.index('        r[n] = (int16_t)x0;')
    b=s.index('        s += 12;',a)
    segment='''        /* Prefixes within each half are independent of the running
         * output length. Finish the first four stores before writing
         * the second half. A rejection only overwrites an unused slot. */
'''
    for start in [0,4]:
        for i in range(start,start+4):
            segment+=f'        const unsigned c{i} = '+('' if i==start else f'c{i-1} + ')+f'(unsigned)(x{i} < 3329u);\n'
        for i in range(start,start+4):
            segment+='        r[n'+('' if i==start else f' + c{i-1}')+f'] = (int16_t)x{i};\n'
        segment+=f'        n += c{start+3};\n'
    return s[:a]+segment+s[b:]
for name,src in [('byte',cbd(base,False)),('bias',cbd(base,True)),('fused',cache(base)),('prefix',collect(base))]:
    Path(name+'.h').write_text(src)
