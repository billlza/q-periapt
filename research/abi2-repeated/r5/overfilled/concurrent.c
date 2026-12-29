/* Use the public C ABI only. No key bytes are logged. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "q_periapt.h"
#include "signed_policy_fixture.h"
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) {fprintf(stderr,"check failed: line %d\n",__LINE__); abort();} } while(0)
#define IN(x) ((QPeriaptInput){(x),sizeof(x)})
#define OUT(x) ((QPeriaptOutput){(x),sizeof(x)})
#define CAP 8
#define READS 8192
#define TRIPS 512

static uint64_t stamp(void) {
#if defined(__APPLE__)
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t)==0);
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
#endif
}

struct gate {
    atomic_uint finished;
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    unsigned workers, arrived, phase;
};
static void rendezvous(struct gate *g){
    CHECK(pthread_mutex_lock(&g->mutex)==0);
    const unsigned p=g->phase;
    if (++g->arrived == g->workers) {
        g->arrived=0;
        g->phase++;
        CHECK(pthread_cond_broadcast(&g->changed)==0);
    } else {
        while (g->phase==p) CHECK(pthread_cond_wait(&g->changed,&g->mutex)==0);
    }
    CHECK(pthread_mutex_unlock(&g->mutex)==0);
}
static uint64_t runtime(unsigned keys){
    const QPeriaptRuntimeOptions o={
        .struct_size=sizeof(QPeriaptRuntimeOptions),
        .extension_version=Q_PERIAPT_SDK_EXTENSION_VERSION,
        .policy=IN(QP_TEST_POLICY_TOML),
        .signature=IN(QP_TEST_SIGNATURE),
        .trust_root=IN(QP_TEST_VERIFICATION_KEY),
        .previous_state={NULL,0},.max_live_keys=keys,.max_in_flight=1
    };
    uint64_t r=0;
    CHECK(q_periapt_sdk_runtime_new(&o,&r)==0 && r!=0);
    return r;
}
static uint64_t generate(uint64_t runtime_id){
    uint64_t k=0;
    CHECK(q_periapt_sdk_key_generate(runtime_id,&k)==0 && k!=0);
    return k;
}
typedef struct {
    uint64_t id, key;
    struct gate *gate;
    unsigned trips,count;
    uint8_t pk[Q_PERIAPT_SDK_PUBLIC_KEY_LEN],ctx[32];
    uint64_t begin[2],end[2],load_stop,extra;
    uint64_t *sample;
    uint8_t padding[128];
} worker;
static inline void operation(worker *w){
    if (!w->trips) {
        uint8_t copy[Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
        CHECK(q_periapt_sdk_key_public(w->key,OUT(copy))==0);
        CHECK(memcmp(copy,w->pk,sizeof(copy))==0);
    } else {
        uint64_t a=0,b=0;
        uint8_t ct[Q_PERIAPT_SDK_CIPHERTEXT_LEN],left[32],right[32];
        CHECK(q_periapt_sdk_encapsulate(w->id,IN(w->pk),IN(w->ctx),OUT(ct),&a)==0 && a!=0);
        CHECK(q_periapt_sdk_decapsulate(w->key,IN(ct),IN(w->ctx),&b)==0 && b!=0 && b!=a);
        CHECK(q_periapt_sdk_secret_export(a,OUT(left))==0);
        CHECK(q_periapt_sdk_secret_export(b,OUT(right))==0);
        CHECK(memcmp(left,right,sizeof(left))==0);
        for (unsigned j=0;j<32;j++) {
            ((volatile uint8_t *)left)[j]=0;
            ((volatile uint8_t *)right)[j]=0;
        }
        CHECK(q_periapt_sdk_close(b)==0);
        CHECK(q_periapt_sdk_close(a)==0);
    }
}
static void *run(void *arg){
    worker *w=arg;
    memset(w->sample,0,w->count*sizeof(uint64_t));
    rendezvous(w->gate);
    for (unsigned j=0;j<(w->trips?32u:512u);j++) operation(w);
    rendezvous(w->gate);
    w->begin[0]=stamp();
    unsigned stride=w->trips?1u:16u;
    for (unsigned j=0;j<stride*w->count;j++) operation(w);
    w->end[0]=stamp();
    rendezvous(w->gate);
    w->begin[1]=stamp();
    uint32_t state=UINT32_C(7336777)+UINT32_C(69621)*w->ctx[0];
    for (unsigned j=0;j<w->count;j++) {
        state=state*UINT32_C(1664525)+UINT32_C(1013904223);
        unsigned pick=w->trips?0u:(unsigned)(state>>28);
        for(unsigned k=0;k<pick;k++) operation(w);
        uint64_t a=stamp();
        operation(w);
        w->sample[j]=stamp()-a;
        for(unsigned k=pick+1;k<stride;k++) operation(w);
    }
    w->end[1]=stamp();
    /* Keep the same load on the registry until every reader sampled its quota.
       No background calls enter the histogram or the throughput numerator. */
    atomic_fetch_add_explicit(&w->gate->finished,1u,memory_order_acq_rel);
    while(atomic_load_explicit(&w->gate->finished,memory_order_acquire)!=w->gate->workers) {
        for(unsigned j=0;j<16;j++) operation(w);
        w->extra+=16;
    }
    w->load_stop=stamp();
    return NULL;
}
static int cmp_u64(const void *x,const void *y){
    uint64_t a=*(const uint64_t *)x,b=*(const uint64_t *)y;
    return (a>b)-(a<b);
}
static void bench(unsigned busy,unsigned n,unsigned trips){
    unsigned count=trips?TRIPS:READS;
    pthread_t thread[CAP];
    worker w[CAP]={0};
    struct gate g={.workers=n};
    atomic_init(&g.finished,0u);
    CHECK(pthread_mutex_init(&g.mutex,NULL)==0);
    CHECK(pthread_cond_init(&g.changed,NULL)==0);
    for (unsigned i=0;i<n;i++) {
        /* Select 4 different live IDs in a two-way bucket with no extra live handles. */
        CHECK(!busy && !trips && n==4);
        const uint64_t ids[4]={2,19,32,49};
        if (i>0) {
            for (uint64_t h=w[i-1].key+2;h<ids[i];h++) {
                uint64_t tmp=runtime(1);
                CHECK(q_periapt_sdk_close(tmp)==0);
            }
        }
        w[i].id=runtime(1); w[i].key=generate(w[i].id);
        CHECK(w[i].key==ids[i]);
        CHECK(((w[i].key ^ (w[i].key>>4) ^ (w[i].key>>13)) & 15u)==2u);
        CHECK(q_periapt_sdk_key_public(w[i].key,OUT(w[i].pk))==0);
        for(unsigned j=0;j<i;j++){
            CHECK(w[i].id!=w[j].id && w[i].key!=w[j].key);
            CHECK(memcmp(w[i].pk,w[j].pk,sizeof(w[i].pk))!=0);
        }
        w[i].ctx[0]=(uint8_t)i;
        w[i].trips=trips; w[i].count=count; w[i].gate=&g;
        w[i].sample=malloc(sizeof(uint64_t)*count);
        CHECK(w[i].sample!=NULL);
    }
    for (unsigned i=0;i<n;i++) CHECK(pthread_create(&thread[i],NULL,run,&w[i])==0);
    for (unsigned i=0;i<n;i++) CHECK(pthread_join(thread[i],NULL)==0);
    CHECK(pthread_mutex_destroy(&g.mutex)==0);
    CHECK(pthread_cond_destroy(&g.changed)==0);
    for (unsigned i=0;i<n;i++) {
        CHECK(q_periapt_sdk_close(w[i].key)==0 && q_periapt_sdk_close(w[i].id)==0);
        printf("worker,%u,%u,%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
               busy,n,trips,i,count,w[i].begin[0],w[i].end[0],w[i].begin[1],w[i].end[1]);
        printf("load,%u,%u,%u,%u,%" PRIu64 ",%" PRIu64 "\n",busy,n,trips,i,w[i].load_stop,w[i].extra);
        qsort(w[i].sample,count,sizeof(uint64_t),cmp_u64);
        for (unsigned j=0;j<count;) {
            unsigned k=j+1;
            while (k<count && w[i].sample[k]==w[i].sample[j]) k++;
            printf("sample,%u,%u,%u,%u,%" PRIu64 ",%u\n",busy,n,trips,i,w[i].sample[j],k-j);
            j=k;
        }
        free(w[i].sample);
    }
}
/* One writer repeatedly creates and closes a key. Four independent readers
 * use the same registry until the writer finishes a fixed number of cycles. */
#include <stdatomic.h>
#define MIX_READERS 4
#define MIX_WRITES 2048
typedef struct {
    worker data;
    atomic_bool *stop;
    uint64_t reads[2];
} competing_reader;
static void *keep_reading(void *p){
    competing_reader *reader=p;
    worker *w=&reader->data;
    for (unsigned j=0;j<512;j++) operation(w);
    for (unsigned phase=0;phase<2;phase++) {
        rendezvous(w->gate);
        w->begin[phase]=stamp();
        uint64_t count=0;
        do {
            for(unsigned j=0;j<16;j++)operation(w);
            count+=16;
        } while(!atomic_load_explicit(&reader->stop[phase],memory_order_acquire));
        w->end[phase]=stamp();
        reader->reads[phase]=count;
    }
    return NULL;
}
static uint64_t churn(uint64_t id){
    uint64_t key=generate(id);
    CHECK(q_periapt_sdk_close(key)==0);
    return key;
}
static void mixed(void){
    pthread_t thread[MIX_READERS];
    competing_reader r[MIX_READERS]={0};
    struct gate g={.workers=MIX_READERS+1};
    atomic_bool stop[2];
    for(unsigned i=0;i<2;i++) atomic_init(&stop[i],0);
    CHECK(pthread_mutex_init(&g.mutex,NULL)==0);
    CHECK(pthread_cond_init(&g.changed,NULL)==0);
    for (unsigned i=0;i<MIX_READERS;i++) {
        worker *w=&r[i].data;
        w->id=runtime(1);w->key=generate(w->id);w->gate=&g;
        CHECK(q_periapt_sdk_key_public(w->key,OUT(w->pk))==0);
        r[i].stop=stop;
    }
    uint64_t id=runtime(1), last=0, times[MIX_WRITES],begin[2],end[2];
    for(unsigned j=0;j<32;j++)(void)churn(id);
    for(unsigned i=0;i<MIX_READERS;i++)CHECK(pthread_create(&thread[i],NULL,keep_reading,&r[i])==0);
    for(unsigned phase=0;phase<2;phase++){
        rendezvous(&g);
        begin[phase]=stamp();
        if(phase==0) {
            for (unsigned j=0;j<MIX_WRITES;j++)last=churn(id);
        } else {
            for (unsigned j=0;j<MIX_WRITES;j++){
                uint64_t a=stamp();
                last=churn(id);
                times[j]=stamp()-a;
            }
        }
        end[phase]=stamp();
        atomic_store_explicit(&stop[phase],1,memory_order_release);
    }
    for(unsigned i=0;i<MIX_READERS;i++)CHECK(pthread_join(thread[i],NULL)==0);
    CHECK(q_periapt_sdk_close(last)==Q_PERIAPT_ERR_CLOSED);
    CHECK(q_periapt_sdk_close(id)==0);
    CHECK(pthread_mutex_destroy(&g.mutex)==0);
    CHECK(pthread_cond_destroy(&g.changed)==0);
    for(unsigned i=0;i<MIX_READERS;i++) {
        worker *w=&r[i].data;
        CHECK(q_periapt_sdk_close(w->key)==0 && q_periapt_sdk_close(w->id)==0);
        printf("reader,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
            i,r[i].reads[0],r[i].reads[1],w->begin[0],w->end[0],w->begin[1],w->end[1]);
    }
    printf("writer,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
        MIX_WRITES,begin[0],end[0],begin[1],end[1]);
    for(unsigned j=0;j<MIX_WRITES;j++)printf("elapsed,%u,%" PRIu64 "\n",j,times[j]);
}

static void exercise(unsigned busy,unsigned threads,unsigned trips){
    uint64_t filler=0;
    if(busy){
        filler=runtime(busy);
        for(unsigned j=0;j<busy;j++)(void)generate(filler);
    }
    bench(busy,threads,trips);
    if(busy) CHECK(q_periapt_sdk_close(filler)==0);
}
int main(int argc,char **argv){
    CHECK(argc>=5 && (argc-2)%3==0);
    unsigned reverse=(unsigned)atoi(argv[1])&1u;
    CHECK(q_periapt_abi_version()==2 && q_periapt_sdk_extension_version()==Q_PERIAPT_SDK_EXTENSION_VERSION);
    uint64_t timing[8192];
    for(unsigned i=0;i<8192;i++) {
        uint64_t t=stamp();
        timing[i]=stamp()-t;
    }
    qsort(timing,8192,sizeof(uint64_t),cmp_u64);
    printf("timer,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",timing[4095],timing[7782],timing[8110]);
    for(int i=2;i<argc;i+=3) {
        int k=reverse?argc-3-(i-2):i;
        unsigned busy=(unsigned)atoi(argv[k]);
        unsigned threads=(unsigned)atoi(argv[k+1]);
        unsigned trips=(unsigned)atoi(argv[k+2]);
        if(trips==2){CHECK(argc==5 && busy==0 && threads==4);mixed();continue;}
        CHECK((busy==0 || busy==640) && threads>0 && threads<=CAP && trips<=1);
        exercise(busy,threads,trips);
    }
    return 0;
}
