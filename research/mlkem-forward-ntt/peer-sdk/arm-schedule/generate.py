"""Derive bounded C-only schedule trials from the checked production header."""
from pathlib import Path
import hashlib, re, sys

def change(src, old, new):
    if src.count(old)!=1:
        raise ValueError(old)
    return src.replace(old,new)

def ranks(src):
    # n never exceeds 248 at this entry. Each 0..7 offset is a sum of
    # indicators for preceding public candidates. Rejected stores can
    # overlap the immediately following ones, so keep source order.
    begin=src.index("        r[n] = (int16_t)x0;")
    end=src.index("        s += 12;",begin)
    body=''.join(f"        const unsigned v{i} = (x{i} - 3329u) >> 31;\n" for i in range(8))
    body+="""
        const unsigned pair0 = v0 + v1, pair1 = v2 + v3;
        const unsigned pair2 = v4 + v5, pair3 = v6 + v7;
        const unsigned half0 = pair0 + pair1, half1 = pair2 + pair3;
        const unsigned mid = n + half0;
        r[n] = (int16_t)x0;
        r[n + v0] = (int16_t)x1;
        r[n + pair0] = (int16_t)x2;
        r[n + pair0 + v2] = (int16_t)x3;
        r[mid] = (int16_t)x4;
        r[mid + v4] = (int16_t)x5;
        r[mid + pair2] = (int16_t)x6;
        r[mid + pair2 + v6] = (int16_t)x7;
        n += half0 + half1;
"""
    return src[:begin]+body+src[end:]

def fuse(src):
    # At length 4 the twiddle is 32+i. The two child groups at length
    # 2 use 64+2*i and 65+2*i. Retain the very same signed reductions.
    old="""        qpn_peer_forward_stage(p, 4);
        qpn_peer_forward_stage(p, 2);"""
    body="""        for (unsigned k = 0; k < 32; ++k) {
            const int16_t z4 = mlk_zetas[32 + k];
            const int16_t z2a = mlk_zetas[64 + 2*k];
            const int16_t z2b = mlk_zetas[65 + 2*k];
            for (unsigned j = 8*k; j < 8*k + 2; ++j) {
                const int16_t a = p[j], b = p[j+2];
                const int16_t c = qpn_peer_split(p[j+4], z4);
                const int16_t d = qpn_peer_split(p[j+6], z4);
                const int16_t e = qpn_peer_split((int16_t)(b+d), z2a);
                const int16_t f = qpn_peer_split((int16_t)(b-d), z2b);
                p[j] = (int16_t)(a+c+e);
                p[j+2] = (int16_t)(a+c-e);
                p[j+4] = (int16_t)(a-c+f);
                p[j+6] = (int16_t)(a-c-f);
            }
        }"""
    return change(src,old,body)

def reorder(src):
    # Compute rho/pi operands by destination row, applying chi as soon
    # as all five are ready. The next round uses disjoint named locals.
    start=src.index("static void qpn_scalar_permute(")
    end=src.index("\n#undef QPN_WORD",start)
    core=src[src.index("            const uint64_t c0",start):end].splitlines()
    theta=core[:10]
    rot={int(re.search(r'b(\d+) =',line)[1]):line for line in core[10:35]}
    chi=core[35:60]
    assert len(chi)==25 and len(rot)==25
    s=["static void qpn_scalar_permute(uint64_t a[25])", "{"]
    for i in range(25):s.append(f'    uint64_t x{i} = a[{i}];')
    s+=["    for (unsigned rnd = 0; rnd < 24; rnd += 2) {"]
    for index,(inp,out) in enumerate([('x','y'),('y','x')]):
        if not index:
            for i in range(0,25,5):
                s.append('        uint64_t '+', '.join(f'y{v}' for v in range(i,i+5))+';')
        s.append('        {')
        def sub(line):return re.sub(r'QPN_WORD\((\d+)\)',lambda m:inp+m[1],line)
        s.extend(sub(line) for line in theta)
        for row in range(0,25,5):
            s.extend(sub(rot[i]) for i in range(row,row+5))
            for i in range(row,row+5):
                s.append(chi[i].replace(f'QPN_WORD({i})',f'{out}{i}').replace('[rnd]',f'[rnd + {index}]'))
        s.append('        }')
    s+=['    }']+[f'    a[{i}] = x{i};' for i in range(25)]+['}']
    orig=src[start:end]
    return src[:start]+'#endif\n#if defined(QPN_SCALAR_KECCAK)\n'+'\n'.join(s)+'\n#else\n'+orig[orig.index('#endif')+len('#endif\n'):]+'#endif\n'+src[end:]

def peel(src):
    a=src.index("            const uint64_t c0")
    b=src.index("\n        }",a)
    body=src[a:b].replace('QPN_WORD(', 'a[')
    body=re.sub(r'a\[(\d+)\)',r'a[\1]',body)
    header="""static inline __attribute__((always_inline)) void qpn_first_round(uint64_t a[25])
{
"""+body.replace('[rnd]','[0]')+"""
}
static void qpn_continue(uint64_t a[25])
{
    for (unsigned rnd = 1; rnd < 24; ++rnd) {
"""+body+"""
    }
}
static void qpn_scalar_permute(uint64_t a[25])
{
    qpn_first_round(a);
    qpn_continue(a);
}
"""
    start=src.index("static void qpn_scalar_permute(")
    end=src.index("\n#undef QPN_WORD",start)
    orig=src[start:end]
    src=src[:start]+header+"#endif\n#if defined(QPN_BATCH_PUBLIC_MATRIX)\n"+orig[orig.index('#endif')+len('#endif\n'):]+'#endif\n'+src[end:]
    src=change(src,'        qpn_scalar_permute(state);\n        MLK_ADD_PARAM_SET', '        qpn_first_round(state);\n        qpn_continue(state);\n        MLK_ADD_PARAM_SET')
    return src

if __name__=='__main__':
    src=Path(sys.argv[1]).read_text()
    assert hashlib.sha256(src.encode()).hexdigest()=='44e194321f87ac3c7a5e461f65e897fed54a2462aff8a175ffc09194b80ada4c'
    for v in sys.argv[3:]:
        src={'ranks':ranks,'fuse':fuse,'rows':reorder,'peel':peel}[v](src)
    Path(sys.argv[2]).write_text(src)
