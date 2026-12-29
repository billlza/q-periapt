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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) {fprintf(stderr,"check failed: line %d\n",__LINE__); abort();} } while(0)
#define IN(x) ((QPeriaptInput){(x),sizeof(x)})
#define OUT(x) ((QPeriaptOutput){(x),sizeof(x)})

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
    uint8_t pk[Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
    uint64_t begin[2],end[2];
    uint8_t padding[128];
} worker;
static inline void operation(worker *w){
    uint8_t copy[Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
    CHECK(q_periapt_sdk_key_public(w->key,OUT(copy))==0);
    CHECK(memcmp(copy,w->pk,sizeof(copy))==0);
}

static uint64_t thread_cpu(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t)==0);
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
/* One writer repeatedly creates and closes a key. Three or four independent readers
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
static void mixed(unsigned n){
    pthread_t thread[MIX_READERS];
    competing_reader r[MIX_READERS]={0};
    struct gate g={.workers=n+1};
    atomic_bool stop[2];
    for(unsigned i=0;i<2;i++) atomic_init(&stop[i],0);
    CHECK(pthread_mutex_init(&g.mutex,NULL)==0);
    CHECK(pthread_cond_init(&g.changed,NULL)==0);
    for (unsigned i=0;i<n;i++) {
        worker *w=&r[i].data;
        w->id=runtime(1);w->key=generate(w->id);w->gate=&g;
        CHECK(q_periapt_sdk_key_public(w->key,OUT(w->pk))==0);
        for (unsigned k=0;k<i;k++) {
            CHECK(w->id!=r[k].data.id && w->key!=r[k].data.key);
            CHECK(memcmp(w->pk,r[k].data.pk,sizeof(w->pk))!=0);
        }
        r[i].stop=stop;
    }
    uint64_t id=runtime(1), last=0, times[MIX_WRITES]={0},cpus[MIX_WRITES]={0};
    uint64_t begin[2],end[2],used[2];
    for(unsigned j=0;j<32;j++)(void)churn(id);
    for(unsigned i=0;i<n;i++)CHECK(pthread_create(&thread[i],NULL,keep_reading,&r[i])==0);
    for(unsigned phase=0;phase<2;phase++){
        rendezvous(&g);
        begin[phase]=stamp();
        uint64_t c=thread_cpu();
        if(phase==0) {
            for (unsigned j=0;j<MIX_WRITES;j++)last=churn(id);
        } else {
            for (unsigned j=0;j<MIX_WRITES;j++){
                uint64_t a=stamp();
                uint64_t start_cpu=thread_cpu();
                last=churn(id);
                cpus[j]=thread_cpu()-start_cpu;
                times[j]=stamp()-a;
            }
        }
        used[phase]=thread_cpu()-c;
        end[phase]=stamp();
        atomic_store_explicit(&stop[phase],1,memory_order_release);
    }
    for(unsigned i=0;i<n;i++)CHECK(pthread_join(thread[i],NULL)==0);
    CHECK(q_periapt_sdk_close(last)==Q_PERIAPT_ERR_CLOSED);
    CHECK(q_periapt_sdk_close(id)==0);
    CHECK(pthread_mutex_destroy(&g.mutex)==0);
    CHECK(pthread_cond_destroy(&g.changed)==0);
    printf("case,%u\n",n);
    for(unsigned i=0;i<n;i++) {
        worker *w=&r[i].data;
        CHECK(q_periapt_sdk_close(w->key)==0 && q_periapt_sdk_close(w->id)==0);
        printf("reader,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
            i,r[i].reads[0],r[i].reads[1],w->begin[0],w->end[0],w->begin[1],w->end[1]);
    }
    printf("writer,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
        MIX_WRITES,begin[0],end[0],begin[1],end[1]);
    printf("cpu,%" PRIu64 ",%" PRIu64 "\n",used[0],used[1]);
    for(unsigned j=0;j<MIX_WRITES;j++)printf("elapsed,%u,%" PRIu64 ",%" PRIu64 "\n",j,times[j],cpus[j]);
}

int main(int argc,char **argv) {
    CHECK(argc==2 && (!strcmp(argv[1],"0") || !strcmp(argv[1],"1")));
    CHECK(q_periapt_abi_version()==2 && q_periapt_sdk_extension_version()==Q_PERIAPT_SDK_EXTENSION_VERSION);
    uint64_t cost=0,cpu_cost=0;
    for (unsigned i=0;i<2048;i++) {
        uint64_t a=stamp();
        uint64_t c=thread_cpu();
        uint64_t d=thread_cpu();
        uint64_t b=stamp();
        cost+=b-a;
        cpu_cost+=d-c;
    }
    printf("timers,%" PRIu64 ",%" PRIu64 "\n",cost,cpu_cost);
    int reverse=argv[1][0]=='1';
    mixed(reverse?4u:3u);
    mixed(reverse?3u:4u);
    return 0;
}
