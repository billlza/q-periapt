/* SPDX-License-Identifier: Apache-2.0 OR MIT */
#ifndef QPN_PUBLIC_SCHEDULE_H
#define QPN_PUBLIC_SCHEDULE_H
/* Record only public loop positions in the checked arithmetic object.
 * No coefficient values, pointers or clocks are used. Timed objects have
 * neither the bookkeeping nor its entry points. */
#ifdef QPN_CHECK_SCHEDULE
#include <stddef.h>
#include <stdint.h>
static uint32_t qpn_events[512];
static unsigned qpn_used;
static int qpn_recording;

void qpn_begin(void);
unsigned qpn_finish(uint32_t out[512]);

void qpn_begin(void)
{
    qpn_used = 0;
    qpn_recording = 1;
}

unsigned qpn_finish(uint32_t out[512])
{
    qpn_recording = 0;
    for (unsigned i = 0; i < qpn_used; ++i) out[i] = qpn_events[i];
    return qpn_used;
}

static inline void qpn_step(unsigned kind, unsigned width, unsigned offset, unsigned index)
{
    if (!qpn_recording) return;
    if (qpn_used >= 512 || kind >= 16 || width >= 256 || offset >= 1024 || index >= 1024)
        __builtin_trap();
    qpn_events[qpn_used++] = (kind << 28) | (width << 20) | (offset << 10) | index;
}
#else
#define qpn_step(kind, width, offset, index) ((void)0)
#endif
#endif
