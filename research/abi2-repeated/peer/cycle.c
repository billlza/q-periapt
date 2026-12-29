/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* C ABI consumer. No key material is logged. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "q_periapt.h"
#include "signed_policy_fixture.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint64_t sender, receiver, key[2];
    uint8_t public_key[2][Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
} Fixture;
static const unsigned sizes[] = {1, 2, 3, 4, 6, 8, 9, 10, 11, 12, 16, 32};

static void check(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "C peer cycle: %s\n", message);
        exit(1);
    }
}
static void ok(int32_t status) {
    if (status != Q_PERIAPT_OK) {
        fprintf(stderr, "C peer cycle: %s (%" PRId32 ")\n", q_periapt_status_name(status), status);
        exit(1);
    }
}
static uint64_t now(void) {
#if defined(__APPLE__)
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "clock_gettime");
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
#endif
}
static void wipe(uint8_t *buffer, size_t n) {
    volatile uint8_t *p = buffer;
    while (n--) *p++ = 0;
}
static QPeriaptOutput output(uint8_t *ptr, size_t n) { return (QPeriaptOutput){ptr, n}; }
static QPeriaptInput input(const uint8_t *ptr, size_t n) { return (QPeriaptInput){ptr, n}; }
static uint64_t open_runtime(void) {
    const QPeriaptRuntimeOptions opts = {
        .struct_size = sizeof(QPeriaptRuntimeOptions), .extension_version = Q_PERIAPT_SDK_EXTENSION_VERSION,
        .policy = {QP_TEST_POLICY_TOML, sizeof(QP_TEST_POLICY_TOML)},
        .signature = {QP_TEST_SIGNATURE, sizeof(QP_TEST_SIGNATURE)},
        .trust_root = {QP_TEST_VERIFICATION_KEY, sizeof(QP_TEST_VERIFICATION_KEY)},
        .previous_state = {NULL, 0}, .max_live_keys = 4, .max_in_flight = 4
    };
    uint64_t runtime = 0;
    ok(q_periapt_sdk_runtime_new(&opts, &runtime));
    check(runtime != 0, "runtime owner");
    return runtime;
}
static void receive(uint64_t key, uint64_t sent, const uint8_t *ct, QPeriaptInput context) {
    uint8_t a[32], b[32];
    uint64_t opened = 0;
    ok(q_periapt_sdk_decapsulate(key, input(ct, Q_PERIAPT_SDK_CIPHERTEXT_LEN), context, &opened));
    ok(q_periapt_sdk_secret_export(sent, output(a, sizeof(a))));
    ok(q_periapt_sdk_secret_export(opened, output(b, sizeof(b))));
    int same = memcmp(a, b, sizeof(a)) == 0;
    wipe(a, sizeof(a)); wipe(b, sizeof(b));
    ok(q_periapt_sdk_close(opened)); ok(q_periapt_sdk_close(sent));
    check(same, "recipient agreement");
}

static void cycle(const Fixture *f, unsigned which, unsigned n, QPeriaptInput context) {
    QPeriaptInput peer = input(f->public_key[which], sizeof(f->public_key[which]));
    for (unsigned i = 0; i < n; i++) {
        uint8_t ct[Q_PERIAPT_SDK_CIPHERTEXT_LEN];
        uint64_t sent = 0;
        ok(q_periapt_sdk_encapsulate(f->sender, peer, context, output(ct, sizeof(ct)), &sent));
        receive(f->key[which], sent, ct, context);
    }
}

static void smoke(const Fixture *f) {
    /* Reuse the same mutable buffer and change the peer, including after
     * a hit. The library must not retain a pointer to that buffer. */
    uint8_t context[65536] = {0};
    const unsigned lengths[] = {0, 32, 64, 65, 65536};
    uint8_t peer[Q_PERIAPT_SDK_PUBLIC_KEY_LEN], ct[Q_PERIAPT_SDK_CIPHERTEXT_LEN];
    uint8_t last[Q_PERIAPT_SDK_CIPHERTEXT_LEN] = {0};
    for (unsigned k = 0; k < 12; ++k) {
        unsigned which = (k / 3) % 2;
        memcpy(peer, f->public_key[which], sizeof(peer));
        for (unsigned i = 0; i < sizeof(lengths) / sizeof(*lengths); ++i) {
            uint64_t sent = 0;
            context[0] = (uint8_t)(k + i);
            QPeriaptInput ctx = input(context, lengths[i]);
            ok(q_periapt_sdk_encapsulate(f->sender, input(peer, sizeof(peer)), ctx, output(ct, sizeof(ct)), &sent));
            check(memcmp(last, ct, sizeof(ct)) != 0, "repeated ciphertext");
            memcpy(last, ct, sizeof(ct));
            receive(f->key[which], sent, ct, ctx);
        }
        memset(peer, 0, sizeof(peer));
    }
    uint64_t old = open_runtime(), sent = 0;
    ok(q_periapt_sdk_encapsulate(old, input(f->public_key[0], sizeof(peer)), input(context, 32), output(ct, sizeof(ct)), &sent));
    ok(q_periapt_sdk_close(old));
    check(q_periapt_sdk_close(sent) == Q_PERIAPT_ERR_CLOSED, "runtime did not close its secret");
    check(q_periapt_sdk_encapsulate(old, input(f->public_key[0], sizeof(peer)), input(context, 32), output(ct, sizeof(ct)), &sent)
          == Q_PERIAPT_ERR_CLOSED, "closed runtime was reusable");
    cycle(f, 1, 4, input(context, 32));
    puts("C_PEER_PASS");
}

int main(int argc, char **argv) {
    check(argc == 2, "expect forward, reverse or check");
    int reverse = !strcmp(argv[1], "reverse"), test = !strcmp(argv[1], "check");
    check(reverse || !strcmp(argv[1], "forward") || test, "direction");
    check(q_periapt_abi_version() == 2 && q_periapt_sdk_extension_version() == Q_PERIAPT_SDK_EXTENSION_VERSION, "ABI");
    Fixture f = {0};
    f.sender = open_runtime();
    f.receiver = open_runtime();
    for (unsigned j = 0; j < 2; ++j) {
        ok(q_periapt_sdk_key_generate(f.receiver, &f.key[j]));
        ok(q_periapt_sdk_key_public(f.key[j], output(f.public_key[j], sizeof(f.public_key[j]))));
    }
    check(memcmp(f.public_key[0], f.public_key[1], sizeof(f.public_key[0])) != 0, "distinct keys");
    if (test) {
        smoke(&f);
    } else {
        uint8_t context[32] = {0};
        QPeriaptInput ctx = input(context, sizeof(context));
        enum { COUNT = sizeof(sizes) / sizeof(*sizes) };
        uint64_t times[COUNT + 1];
        unsigned repeats[COUNT + 1];
        for (unsigned j = 0; j < 128; ++j) cycle(&f, j % 2, 2, ctx);
        for (unsigned i = 0; i <= COUNT; ++i) {
            unsigned k = reverse ? COUNT - i : i;
            int hit = k == COUNT;
            unsigned n = hit ? 1 : sizes[k];
            repeats[k] = hit ? 256 : (128 + n - 1) / n;
            /* Preload B immediately before each timed series. The first
             * rotating batch then uses A, including the setup cost. */
            cycle(&f, 1, n, ctx);
            uint64_t start = now();
            for (unsigned rep = 0; rep < repeats[k]; ++rep)
                cycle(&f, hit ? 1 : rep % 2, n, ctx);
            times[k] = now() - start;
        }
        for (unsigned k = 0; k <= COUNT; ++k)
            printf("%s,%u,%u,%" PRIu64 "\n", k == COUNT ? "steady" : "rotate",
                   k == COUNT ? 1 : sizes[k], repeats[k], times[k]);
    }
    for (unsigned j = 0; j < 2; ++j) ok(q_periapt_sdk_close(f.key[j]));
    ok(q_periapt_sdk_close(f.receiver));
    ok(q_periapt_sdk_close(f.sender));
    return fflush(stdout) ? 1 : 0;
}
