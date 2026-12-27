/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Cache-control fixture for the local cursor of libunwind.so.11 and libunwind-<arch>.so.11
 * on the native backends under QEMU, and for the x86-64 local library in diff-test.sh.
 * A counting unw_set_iterate_phdr_function() iterator shows whether each step missed.
 *
 * - UNW_CACHE_NONE misses on every step. UNW_CACHE_GLOBAL shares a warm entry with a new
 *   thread, and UNW_CACHE_PER_THREAD makes the new thread miss. `--pinned` accepts the
 *   global fallback that unw_set_caching_policy(3) permits.
 * - unw_set_cache_size(): changing the active capacity from 64 to one forces a fresh
 *   lookup. Requesting zero slots after one keeps the warm hit, because both sizes select
 *   a single slot. Nonzero flags fail with -UNW_EUNSPEC even for an oversized request.
 * - `fixed-rs-cache-capacity`: 129 and SIZE_MAX fail with -UNW_ENOMEM and the warm entry
 *   still hits. `--pinned` stops before this point, because the pin grows its cache.
 * - On x86-64 one thread keeps as many of 64 rows under UNW_CACHE_PER_THREAD as under
 *   UNW_CACHE_GLOBAL.
 * - Installing another phdr iterator invalidates the cache, and the next miss uses it.
 * - unw_flush_cache() from inside a miss invalidates the lookup in progress, so the
 *   following step misses again.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <link.h>
#include <pthread.h>
#include <string.h>
#include <libunwind.h>

#ifdef __x86_64__
#include "x86_64_context.h"
#endif

static _Thread_local unsigned lookups;
static _Thread_local int flush_on_lookup;

static int counting_iterator(unw_iterate_phdr_callback_t visit, void *arg)
{
    ++lookups;
    if (flush_on_lookup)
        unw_flush_cache(unw_local_addr_space, 0, 0);
    return dl_iterate_phdr(visit, arg);
}

static int replacement_iterator(unw_iterate_phdr_callback_t visit, void *arg)
{
    ++lookups;
    return counting_iterator(visit, arg);
}

/* Every call captures the same PC. Only the return address and stack differ. */
__attribute__((noinline)) static unsigned step_once(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    unw_word_t pc;

    lookups = 0;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(pc == (unw_word_t)__builtin_return_address(0));
    return lookups;
}

static void *check_thread(void *arg)
{
    int expect_miss = *(int *)arg;
    unsigned count = step_once();
    if (expect_miss >= 0)
        assert((count != 0) == expect_miss);
    assert(step_once() == 0);
    return NULL;
}

static void check_policy(unw_caching_policy_t policy, int thread_misses)
{
    pthread_t thread;
    assert(unw_set_caching_policy(unw_local_addr_space, policy) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    assert(step_once() != 0);
    assert(step_once() == 0);
    assert(pthread_create(&thread, NULL, check_thread, &thread_misses) == 0);
    assert(pthread_join(thread, NULL) == 0);
}

#ifdef __x86_64__
/* One FDE and one CFA rule for 64 lookup addresses. */
extern char sled[];
__asm__(".text\n.type sled, @function\nsled:\n.cfi_startproc\n"
        ".rept 64\nnop\n.endr\nret\n.cfi_endproc\n.size sled, .-sled\n");

static unsigned second_pass_misses(unw_caching_policy_t policy)
{
    unw_word_t stack[4] = {(unw_word_t)second_pass_misses + 1};
    assert(unw_set_caching_policy(unw_local_addr_space, policy) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    for (int pass = 0; pass < 2; ++pass) {
        lookups = 0;
        for (int i = 1; i < 64; ++i) {
            unw_context_t ctx;
            unw_cursor_t cursor;
            unw_word_t pc;
            assert(unw_getcontext(&ctx) == 0);
            CONTEXT_REGS(&ctx)[REG_RIP] = (greg_t)(sled + i);
            CONTEXT_REGS(&ctx)[REG_RSP] = (greg_t)stack;
            assert(unw_init_local(&cursor, &ctx) == 0 && unw_step(&cursor) == 1);
            assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0 && pc == stack[0]);
        }
    }
    return lookups;
}
#endif

int main(int argc, char **argv)
{
    unw_set_iterate_phdr_function(unw_local_addr_space, counting_iterator);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    assert(step_once() != 0);
    assert(step_once() != 0);

    check_policy(UNW_CACHE_GLOBAL, 0);
    /* unw_set_caching_policy(3) permits a global fallback on builds
     * configured without a per-thread cache. */
    int pinned = argc == 2 && strcmp(argv[1], "--pinned") == 0;
    check_policy(UNW_CACHE_PER_THREAD, pinned ? -1 : 1);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    assert(unw_set_cache_size(unw_local_addr_space, 64, 0) == 0);
    assert(step_once() != 0);
    assert(step_once() == 0);
    assert(unw_set_cache_size(unw_local_addr_space, 1, 0) == 0);
    assert(step_once() != 0);
    assert(step_once() == 0);
    /* unw_set_cache_size(3) sets a minimum. Both implementations keep
       one slot for a zero request, so the warmed entry still hits. */
    assert(unw_set_cache_size(unw_local_addr_space, 0, 0) == 0);
    assert(step_once() == 0);
    assert(unw_set_cache_size(unw_local_addr_space, 64, 1) == -UNW_EUNSPEC);
    assert(unw_set_cache_size(unw_local_addr_space, 129, 1) == -UNW_EUNSPEC);

    /* fixed-rs-cache-capacity: pinned libunwind grows its heap-backed cache
     * past 128 slots, whereas reunwind rejects sizes above 128 with -UNW_ENOMEM. */
    if (pinned)
        return 0;
#ifdef __x86_64__
    assert(unw_set_cache_size(unw_local_addr_space, 128, 0) == 0);
    unsigned global = second_pass_misses(UNW_CACHE_GLOBAL);
    /* Eight slots would miss at least 55 of the 63 addresses. */
    assert(global < 48 && second_pass_misses(UNW_CACHE_PER_THREAD) == global);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    assert(step_once() != 0);
#endif
    assert(unw_set_cache_size(unw_local_addr_space, 129, 0) == -UNW_ENOMEM);
    assert(step_once() == 0);
    assert(unw_set_cache_size(unw_local_addr_space, SIZE_MAX, 0) == -UNW_ENOMEM);
    assert(step_once() == 0);
    unw_set_iterate_phdr_function(unw_local_addr_space, replacement_iterator);
    assert(step_once() >= 2);
    assert(step_once() == 0);
    /* A flush from inside a miss invalidates the lookup in progress. */
    unw_flush_cache(unw_local_addr_space, 0, 0);
    flush_on_lookup = 1;
    assert(step_once() != 0);
    flush_on_lookup = 0;
    assert(step_once() != 0);
    assert(step_once() == 0);
    return 0;
}
