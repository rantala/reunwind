/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 glibc fixture. Forward directly to libc so symbol lookup cannot
 * recurse through malloc while the dynamic loader initializes the test. */
#include <signal.h>
#include <stddef.h>
#include <unistd.h>

extern volatile sig_atomic_t sigprof_active;
extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

static void check_handler(void)
{
    if (sigprof_active)
        _exit(14);
}

void *malloc(size_t size)
{
    check_handler();
    return __libc_malloc(size);
}

void *calloc(size_t count, size_t size)
{
    check_handler();
    return __libc_calloc(count, size);
}

void *realloc(void *ptr, size_t size)
{
    check_handler();
    return __libc_realloc(ptr, size);
}

void free(void *ptr)
{
    check_handler();
    __libc_free(ptr);
}
