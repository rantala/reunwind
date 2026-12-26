/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Memory-check annotations for the C ABI fixtures. Fixtures use them to guard
 * released DWARF data, cancelled descriptors and unused buffer tails.
 * - Under ASan, poison_region() poisons the region and asserts that its first
 *   forbidden byte is poisoned.
 * - With RU_TEST_MEMCHECK (scripts/verify-memory.sh memcheck), it marks the
 *   region inaccessible to Valgrind.
 * - Ordinary builds disable the annotations, so fixtures keep only their
 *   sentinel and return-code checks.
 * unpoison_region() makes the bytes accessible and, under Memcheck, defined. */

#ifndef RU_TEST_ASAN_H
#define RU_TEST_ASAN_H

#include <assert.h>
#include <stddef.h>

#if defined(__SANITIZE_ADDRESS__)
#define RU_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define RU_TEST_ASAN 1
#endif
#endif

#ifdef RU_TEST_ASAN
#include <sanitizer/asan_interface.h>
#elif defined(RU_TEST_MEMCHECK)
#include <valgrind/memcheck.h>
#endif

/* sanitizer/asan_interface.h permits partial poisoning due to alignment.
 * Guard a suffix of an allocation or a whole aligned region. Check the
 * boundary so that a silently ineffective annotation fails the test.
 * Only guard initialized bytes. Memcheck restores them as defined. */
static inline void poison_region(void *ptr, size_t size)
{
#ifdef RU_TEST_ASAN
    ASAN_POISON_MEMORY_REGION(ptr, size);
    assert(!size || __asan_address_is_poisoned(ptr));
#elif defined(RU_TEST_MEMCHECK)
    VALGRIND_MAKE_MEM_NOACCESS(ptr, size);
#else
    (void)ptr;
    (void)size;
#endif
}

static inline void unpoison_region(void *ptr, size_t size)
{
#ifdef RU_TEST_ASAN
    ASAN_UNPOISON_MEMORY_REGION(ptr, size);
#elif defined(RU_TEST_MEMCHECK)
    VALGRIND_MAKE_MEM_DEFINED(ptr, size);
#else
    (void)ptr;
    (void)size;
#endif
}

#endif
