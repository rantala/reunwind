/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 recording workload for verify-perf-fp.sh. Keep the same four
   functions on the stack for DWARF, FP and deferred FP sampling. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <time.h>

static uint64_t now(void)
{
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

__attribute__((noinline)) static void leaf(void)
{
    volatile unsigned value = 1;
    uint64_t until = now() + 250000000;
    do {
        for (unsigned i = 0; i < 100000; ++i)
            value = value * 3 + 1;
    } while (now() < until);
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
