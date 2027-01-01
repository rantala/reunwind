/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Keep the same four functions on the stack for x86-64 DWARF, FP and
   deferred FP sampling and for AArch64 DWARF recording and replay. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <sys/resource.h>

static uint64_t user_time_us(void)
{
    /* Avoid clock_gettime samples in the vDSO, which is absent from the
       symbol tree when replaying an AArch64 recording on x86-64. */
    struct rusage usage;
    assert(!getrusage(RUSAGE_SELF, &usage));
    return (uint64_t)usage.ru_utime.tv_sec * 1000000 + usage.ru_utime.tv_usec;
}

__attribute__((noinline)) static void leaf(void)
{
    volatile unsigned value = 1;
    uint64_t until = user_time_us() + 250000;
    do {
        for (unsigned i = 0; i < 100000; ++i)
            value = value * 3 + 1;
    } while (user_time_us() < until);
}

__attribute__((noinline)) static void middle(void)
{
    leaf();
}

__attribute__((noinline)) static void outer(void)
{
    middle();
}

int main(void)
{
    outer();
    return 0;
}
