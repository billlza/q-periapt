from pathlib import Path
import hashlib,subprocess
import os
s=Path("crates/q-periapt-mlkem-native-sys/vendor/mlkem-native/src/fips202/keccakf1600.c").read_text()
p=Path("crates/q-periapt-mlkem-native-sys/src/prepared_peer.h").read_text()
assert hashlib.sha256(p.encode()).hexdigest()=="a3727478e2c3749f4d1f519dccbfcfbafecc170951ac99fb523e76fc0c953251"
s=s[s.index('#define MLK_KECCAK_NROUNDS'):s.index('#else /* !MLK_CONFIG_MULTILEVEL_NO_SHARED */')]
p=p[p.index('QPN_MLKEM_BRIDGE_HIDDEN void QPN_MLKEM_BRIDGE(peer_absorb)'):].split('#endif')[0]
defs=r'''
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define MLK_SYS_LITTLE_ENDIAN 1
#define MLK_CONFIG_SERIAL_FIPS202_ONLY 1
#define MLK_INTERNAL_API static
#define MLK_STATIC_TESTABLE static
#define __loop__(...)
#define __contract__(...)
#define QPN_MLKEM_BRIDGE_HIDDEN
#define QPN_MLKEM_BRIDGE(a) a
static void mlk_zeroize(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
'''
harness=r'''
#include <time.h>
#include <stdlib.h>
static uint64_t now(void){
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))abort();
    return 1000000000ULL*(uint64_t)t.tv_sec+(uint64_t)t.tv_nsec;
}
__attribute__((noinline)) void run(const uint8_t *input,const unsigned *lengths,unsigned n,uint8_t *out) {
    _Alignas(64) uint64_t state[25]={0};
    unsigned pos=0;
    for(unsigned j=0;j<n;j++){
        peer_absorb(state,pos,input,lengths[j]);
        pos=(pos+lengths[j])%136;
        input+=lengths[j];
    }
    peer_finish(state,pos,out);
}
uint64_t bench(const uint8_t *input,const unsigned *sizes,unsigned n,uint8_t *out,unsigned count){
    uint64_t start=now();
    for(unsigned i=0;i<count;i++)run(input,sizes,n,out+32*i);
    return now()-start;
}
'''
Path('sponge').mkdir(exist_ok=True)
for i,src in enumerate((p,)):
    path=f'sponge/{i}.c'
    Path(path).write_text(defs+s+src+harness)
    features=Path('/proc/cpuinfo').read_text().split('flags',1)[1].splitlines()[0].split()
    if not {'bmi1','bmi2'} <= set(features): raise RuntimeError('CPU lacks BMI1 or BMI2')
    for mode,flags in enumerate(([],['-mbmi'],['-mbmi2'],['-mbmi','-mbmi2'])):
        subprocess.run([os.environ['CC'],'-O3','-std=gnu11','-fPIC','-Wl,-Bsymbolic','-shared','-Wall','-Wextra','-Werror',*flags,path,'-o',f'sponge/{i}-{mode}.so'],check=True)
