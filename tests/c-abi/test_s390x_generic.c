/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Generic libunwind-s390x.so.11 fixture: unw_local_addr_space exists before
   .preinit_array runs, and _UL, unw_init_local2 and unw_init_remote local cursors
   agree over two frames. A replaced iterate_phdr hook serves the generic cursors but
   not the _UL cursor. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>

extern int _ULs390x_init_local(unw_cursor_t *, unw_context_t *);
extern int _ULs390x_get_reg(unw_cursor_t *, int, unw_word_t *);
extern int _ULs390x_step(unw_cursor_t *);

static unsigned lookups;
static int iterate(unw_iterate_phdr_callback_t visit, void *arg)
{
    ++lookups;
    return dl_iterate_phdr(visit, arg);
}

static int had_local_space;
static void check_preinit(void) { had_local_space = unw_local_addr_space != NULL; }
__attribute__((used, section(".preinit_array")))
static void (*const preinit)(void) = check_preinit;

static __attribute__((noinline)) void check_local_space(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t local, generic, explicit_context;
    assert(unw_getcontext(&ctx) == 0);
    assert(_ULs390x_init_local(&local, &ctx) == 0);
    assert(unw_init_local2(&generic, &ctx, 0) == 0);
    assert(unw_init_remote(&explicit_context, unw_local_addr_space, &ctx) == 0);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate);
    for (unsigned frame = 0; frame < 2; ++frame) {
        unw_word_t ip, sp, value;
        assert(_ULs390x_get_reg(&local, UNW_REG_IP, &ip) == 0);
        assert(_ULs390x_get_reg(&local, UNW_REG_SP, &sp) == 0);
        assert(unw_get_reg(&generic, UNW_REG_IP, &value) == 0 && value == ip);
        assert(unw_get_reg(&explicit_context, UNW_REG_SP, &value) == 0 && value == sp);
        if (frame == 0) {
            assert(unw_step(&generic) == 1 && unw_step(&explicit_context) == 1);
            assert(lookups > 0);
            unsigned before = lookups;
            assert(_ULs390x_step(&local) == 1 && lookups == before);
        }
    }
}

int main(void)
{
    assert(had_local_space);
    check_local_space();
    return 0;
}
