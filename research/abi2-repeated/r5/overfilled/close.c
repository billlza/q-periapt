/* C ABI timing only, uses public SDK fixture. Build with -O3 and strict warnings. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "q_periapt.h"
#include "signed_policy_fixture.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define MUST(expr) do { if (!(expr)) { fprintf(stderr, "ABI check failed (line %d)\n", __LINE__); exit(2); } } while(0)
static uint64_t now_ns(void) {
#if defined(__APPLE__)
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
    struct timespec stamp;
    MUST(clock_gettime(CLOCK_MONOTONIC, &stamp) == 0);
    return (uint64_t)stamp.tv_sec * UINT64_C(1000000000) + (uint64_t)stamp.tv_nsec;
#endif
}
static uint64_t create(unsigned num) {
    const QPeriaptRuntimeOptions options = {
        .struct_size = sizeof(QPeriaptRuntimeOptions),
        .extension_version = Q_PERIAPT_SDK_EXTENSION_VERSION,
        .policy = {QP_TEST_POLICY_TOML, sizeof(QP_TEST_POLICY_TOML)},
        .signature = {QP_TEST_SIGNATURE, sizeof(QP_TEST_SIGNATURE)},
        .trust_root = {QP_TEST_VERIFICATION_KEY, sizeof(QP_TEST_VERIFICATION_KEY)},
        .previous_state = {NULL, 0},
        .max_live_keys = num,
        .max_in_flight = 4
    };
    uint64_t h = 0;
    MUST(q_periapt_sdk_runtime_new(&options, &h) == 0 && h != 0);
    return h;
}
static void fill(uint64_t h, unsigned num, uint64_t *list) {
    for (unsigned i=0;i<num;i++) {
        uint64_t k = 0;
        MUST(q_periapt_sdk_key_generate(h, &k) == 0 && k != 0);
        if (list != NULL) list[i]=k;
    }
}
static uint64_t measure_close(uint64_t h) {
    uint64_t t=now_ns();
    int rc=q_periapt_sdk_close(h);
    uint64_t elapsed=now_ns()-t;
    MUST(rc==0);
    return elapsed;
}
static void isolated(unsigned index, int explicit_key) {
    uint64_t h=create(1),k=0;
    if (explicit_key) {
        fill(h,1,&k);
        uint64_t d=measure_close(k);
        printf("single_key,alone,1,%u,%" PRIu64 "\n",index,d);
    }
    uint64_t e=measure_close(h);
    printf("%s,alone,0,%u,%" PRIu64 "\n",explicit_key?"after_explicit":"empty_runtime",index,e);
}
static void busy(int tail, int explicit_keys, unsigned num) {
    /* Hold a known number of low slots open until B is populated. */
    uint64_t reserve=create(1024);
    if (!tail) fill(reserve,num+1,NULL);
    uint64_t other=create(1024);
    fill(other,640,NULL);
    MUST(q_periapt_sdk_close(reserve)==0);
    uint64_t target=create(1024), keys[256];
    MUST(num>0 && num<=256);
    fill(target,num,keys);
    uint64_t t=now_ns();
    if (explicit_keys) {
        for (unsigned i=0;i<num;i++) MUST(q_periapt_sdk_close(keys[i])==0);
    }
    int rc=q_periapt_sdk_close(target);
    uint64_t d=now_ns()-t;
    MUST(rc==0);
    for (unsigned i=0;i<num;i++) MUST(q_periapt_sdk_close(keys[i])==Q_PERIAPT_ERR_CLOSED);
    uint32_t enabled=0;
    MUST(q_periapt_sdk_runtime_enabled(other,&enabled)==0 && enabled==1);
    MUST(q_periapt_sdk_close(other)==0);
    printf("%s,%s,%u,0,%" PRIu64 "\n",explicit_keys?"explicit_plus_parent":"cascade",tail?"tail":"front",num,d);
}
int main(int argc, char **argv) {
    MUST(argc==2);
    const unsigned reverse=(unsigned)atoi(argv[1])&1u;
    MUST(q_periapt_abi_version()==2 && q_periapt_sdk_extension_version()==Q_PERIAPT_SDK_EXTENSION_VERSION);
    for (unsigned j=0;j<8;j++) {
        uint64_t h=create(1), key=0;
        fill(h,1,&key);
        MUST(q_periapt_sdk_close(h)==0 && q_periapt_sdk_close(key)==Q_PERIAPT_ERR_CLOSED);
    }
    for (unsigned i=0;i<128;i++) {
        isolated(i,0);
        isolated(i,1);
    }
    const unsigned counts[]={1,32,128,256};
    for (unsigned i=0;i<4;i++) {
        for (unsigned j=0;j<4;j++) {
            unsigned k=reverse?3-j:j;
            busy((int)(k&1),(int)(k>>1),counts[reverse?3-i:i]);
        }
    }
    return 0;
}
