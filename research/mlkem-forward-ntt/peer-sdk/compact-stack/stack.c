/* Standalone measurement helper. The shipped SDK does not link this file. */
#define _GNU_SOURCE 1
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define STACK_BYTES (2u * 1024u * 1024u)

typedef int (*operation)(void *);
struct call { operation invoke; void *input; unsigned char *low; int ok; };

static void *worker(void *raw) {
    struct call *arg = raw;
    volatile unsigned char here = 0;
    uintptr_t marker = (uintptr_t)&here;
    if (marker < (uintptr_t)arg->low || marker >= (uintptr_t)arg->low + STACK_BYTES)
        abort();
    arg->ok = arg->invoke(arg->input);
    return NULL;
}

static int idle(void *context) { return context == NULL; }

static int calibrate(void *context) {
    volatile unsigned char pad[65536];
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = (unsigned char)(i & 127);
    return context == NULL && pad[65535] == 127;
}

/* Two non-idle controls share pthread entry and exit overhead. A startup
 * high-water mark can mask part of the 64 KiB step from the idle floor. */
static int calibrate_large(void *context) {
    volatile unsigned char pad[131072];
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = (unsigned char)(i & 127);
    return context == NULL && pad[131071] == 127;
}

/* A single synchronous call on a fresh, guarded, caller-owned pthread stack.
 * Scan only the pattern prefix after join. No stack content leaves this function. */
size_t measure_stack(operation invoke, void *input, unsigned char pattern, int mode) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || STACK_BYTES % (size_t)page) abort();
    size_t len = STACK_BYTES + 2 * (size_t)page;
    unsigned char *map = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) abort();
    unsigned char *low = map + page;
    if (mprotect(low, STACK_BYTES, PROT_READ | PROT_WRITE)) abort();
    memset(low, pattern, STACK_BYTES);
    struct call arg = {invoke, input, low, 0};
    if (mode == 0 || mode == 1 || mode == 3) {
        arg.invoke = mode == 0 ? idle : (mode == 1 ? calibrate : calibrate_large);
        arg.input = NULL;
    } else if (mode != 2 || !input || !invoke) abort();
    pthread_attr_t attr;
    pthread_t thread;
    if (pthread_attr_init(&attr) || pthread_attr_setstack(&attr, low, STACK_BYTES)
        || pthread_create(&thread, &attr, worker, &arg)
        || pthread_attr_destroy(&attr) || pthread_join(thread, NULL) || arg.ok != 1)
        abort();
    size_t first = 0;
    while (first < STACK_BYTES && low[first] == pattern) ++first;
    if (first == 0 || first == STACK_BYTES || munmap(map, len)) abort();
    return STACK_BYTES - first;
}
