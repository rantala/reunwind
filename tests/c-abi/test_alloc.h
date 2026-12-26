/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Allocation helper for C ABI fixture output buffers. test_alloc() returns a
 * dedicated malloc() block and asserts success, so ASan and Memcheck runs of
 * scripts/verify-memory.sh catch accesses past the end of each buffer. */

#ifndef RU_TEST_ALLOC_H
#define RU_TEST_ALLOC_H

#include <assert.h>
#include <stdlib.h>

/* Give Memcheck a separate allocation for each C API output buffer. */
static inline void *test_alloc(size_t bytes)
{
    void *ptr = malloc(bytes);
    assert(ptr);
    return ptr;
}

#endif
