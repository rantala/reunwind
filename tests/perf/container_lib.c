// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

/* The shared library of container_app.c. PADDED moves the code and resizes the frames. */
#include <string.h>

#define PASTE(a, b) a##b
#define EXPAND(a, b) PASTE(a, b)
#define NAME(x) EXPAND(BUILD, x)
#define NOINLINE __attribute__((noinline, noclone))

typedef void (*work_fn)(volatile unsigned long *);
void NAME(_lib_outer)(work_fn fn, volatile unsigned long *sink);

#ifdef PADDED
NOINLINE unsigned long NAME(_lib_unused)(unsigned long x)
{
    for (int i = 0; i < 9; i++)
        x = x * 31 + (x >> 7);
    return x;
}
#endif

static NOINLINE void NAME(_lib_inner)(work_fn fn, volatile unsigned long *sink)
{
#ifdef PADDED
    volatile char pad[312];

    memset((char *)pad, 2, sizeof(pad));
    *sink += (unsigned long)pad[*sink % sizeof(pad)];
#endif
    fn(sink);
    ++*sink;
}

void NAME(_lib_outer)(work_fn fn, volatile unsigned long *sink)
{
    NAME(_lib_inner)(fn, sink);
    ++*sink;
}
