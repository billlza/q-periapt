import pathlib,sys,subprocess,hashlib,json
sys.path.insert(0,'research/mlkem-forward-ntt/simd')
import qualify as q
d=pathlib.Path(sys.argv[1]).resolve()
f=[a for a in q.v.FLAGS if a!='-shared']
z={}
for dest,chain,src in [('original',False,d/'original/arithmetic.c'), ('refactored',False,q.HERE/'arithmetic.c'),('candidate',True,q.HERE/'arithmetic.c')]:
    (d/'layout.h').write_text(q.layout.generate(32,chained=chain))
    o=d/(dest+'.o')
    subprocess.run([q.CC,*f,'-mavx512bw','-I'+str(d),'-I'+str(q.HERE),*(['-DQPN_CHAINED'] if chain else []),'-c',str(src),'-o',str(o)],check=True)
    s=subprocess.check_output(['objdump','-d','-M','intel','--no-show-raw-insn',o],text=True)
    (d/(dest+'.asm')).write_text(s)
    t={'object_sha256':q.sha(o)}
    for name in ['forward_ntt','qpn_inverse','qpn_dot']:
        fn=s.split('<'+name+'>:\n')[1].split('\n\n')[0]
        ops=[l.split()[1] for l in fn.splitlines() if ':' in l]
        t[name]={'instruction_lines':len(ops),'division':ops.count('div'),'two_table_permutations':sum(x.startswith(('vpermt2','vpermi2')) for x in ops)}
    z[dest]=t
print(json.dumps(z,indent=2))
