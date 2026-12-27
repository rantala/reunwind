/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 fixture for the local cursor of the generic
 * libunwind-aarch64.so.11 under QEMU, linked shared and also statically with
 * libunwind-aarch64.a before libunwind.a.
 * - unw_local_addr_space is already set when .preinit_array runs, and its
 *   accessor table provides access_mem, access_reg, access_fpreg and resume.
 * - access_reg and access_fpreg take the cursor as argument and address its
 *   captured context: an X19 write reaches it, and X30 and V0 still refer to
 *   it after a step.
 * - unw_init_local, unw_init_local2(..., 0) and unw_init_remote on
 *   unw_local_addr_space report the same IP and SP as the local-only
 *   _ULaarch64 cursor, before and after one step.
 * - With UNW_CACHE_NONE the generic step calls its custom phdr iterator; the
 *   local-only _ULaarch64_step does not. */

#define _GNU_SOURCE
#include <assert.h>
#include <link.h>
#include <libunwind.h>

#include "aarch64_context.h"

extern int _ULaarch64_init_local(unw_cursor_t *, unw_context_t *);
extern int _ULaarch64_step(unw_cursor_t *);
extern int _ULaarch64_get_reg(unw_cursor_t *, int, unw_word_t *);

/* The ELF loader has relocated data symbols before executable preinit runs. */
static int had_local_space;
static void check_preinit(void) { had_local_space = unw_local_addr_space != NULL; }
__attribute__((used, section(".preinit_array")))
static void (*const preinit)(void) = check_preinit;

static unsigned iterations;
static int iterate(unw_iterate_phdr_callback_t callback, void *arg)
{
    ++iterations;
    return dl_iterate_phdr(callback, arg);
}

__attribute__((noinline)) static void check_local(void)
{
    unw_context_t context = {0};
    unw_cursor_t local, generic, explicit_flags, from_space;

    assert(unw_local_addr_space);
    unw_accessors_t *acc = unw_get_accessors(unw_local_addr_space);
    assert(acc && acc->access_mem && acc->access_reg && acc->access_fpreg && acc->resume);
    assert(unw_getcontext(&context) == 0);
    assert(_ULaarch64_init_local(&local, &context) == 0);
    assert(unw_init_local(&generic, &context) == 0);
    assert(unw_init_local2(&explicit_flags, &context, 0) == 0);
    assert(unw_init_remote(&from_space, unw_local_addr_space, &context) == 0);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate);
    unw_cursor_t *cursors[] = {&generic, &explicit_flags, &from_space};
    for (unsigned frame = 0; frame < 2; ++frame) {
        unw_word_t ip, sp;
        assert(_ULaarch64_get_reg(&local, UNW_REG_IP, &ip) == 0);
        assert(_ULaarch64_get_reg(&local, UNW_REG_SP, &sp) == 0);
        /* The native accessor argument is a cursor. Raw registers still
         * refer to its captured context after stepping to another frame. */
        unw_word_t raw = 0;
        assert(acc->access_reg(unw_local_addr_space, UNW_AARCH64_X30, &raw, 0, &generic) == 0);
        assert(raw == CONTEXT_X(&context)[30]);
        unw_fpreg_t fp = 0x1.123456789abcdef1p+8L, out = 0;
        assert(acc->access_fpreg(unw_local_addr_space, UNW_AARCH64_V0, &fp, 1, &generic) == 0);
        assert(acc->access_fpreg(unw_local_addr_space, UNW_AARCH64_V0, &out, 0, &generic) == 0);
        assert(out == fp);
        if (frame == 0) {
            unw_word_t saved = CONTEXT_X(&context)[19], input = 0x12345678;
            assert(acc->access_reg(unw_local_addr_space, UNW_AARCH64_X19, &input, 1, &generic) == 0);
            assert(CONTEXT_X(&context)[19] == input);
            assert(acc->access_reg(unw_local_addr_space, UNW_AARCH64_X19, &saved, 1, &generic) == 0);
        }
        for (unsigned i = 0; i < sizeof(cursors) / sizeof(cursors[0]); ++i) {
            unw_word_t value;
            assert(unw_get_reg(cursors[i], UNW_REG_IP, &value) == 0 && value == ip);
            assert(unw_get_reg(cursors[i], UNW_REG_SP, &value) == 0 && value == sp);
            if (frame == 0)
                assert(unw_step(cursors[i]) == 1);
        }
        if (frame == 0) {
            assert(iterations > 0);
            unsigned before = iterations;
            assert(_ULaarch64_step(&local) == 1);
            assert(iterations == before);
        }
    }
}

int main(void)
{
    assert(had_local_space);
    check_local();
    return 0;
}
