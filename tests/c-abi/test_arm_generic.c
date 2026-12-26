/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Generic libunwind-arm on native armhf, shared and static: unw_local_addr_space is set
   by .preinit_array, and generic local cursors match _ULarm over two frames while their
   uncached phdr hook leaves _ULarm's lookups alone. A callback space reads registers. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <stdio.h>

extern unw_addr_space_t _ULarm_local_addr_space;
extern int _ULarm_init_local(unw_cursor_t *, unw_context_t *);
extern int _ULarm_get_reg(unw_cursor_t *, int, unw_word_t *);
extern int _ULarm_step(unw_cursor_t *);

static unsigned lookups;
static int iterate(unw_iterate_phdr_callback_t visit, void *arg)
{
    ++lookups;
    return dl_iterate_phdr(visit, arg);
}

static int published;
static void check_preinit(void) { published = unw_local_addr_space != NULL; }
__attribute__((used, section(".preinit_array")))
static void (*const preinit)(void) = check_preinit;

static unsigned register_reads;
static int access_reg(unw_addr_space_t space, int reg, unw_word_t *value, int write, void *arg)
{
    unw_context_t *ctx = arg;
    (void)space;
    if (write || reg < UNW_ARM_R0 || reg > UNW_ARM_R15)
        return -UNW_EBADREG;
    ++register_reads;
    *value = ctx->regs[reg];
    return 0;
}

static __attribute__((noinline)) void check_cursors(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t base, generic, explicit_context, callback;
    unw_word_t callback_ip;
    unw_accessors_t accessors = {.access_reg = access_reg};
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as && as != unw_local_addr_space);
    assert(_ULarm_local_addr_space != unw_local_addr_space);

    assert(unw_getcontext(&ctx) == 0);
    assert(_ULarm_init_local(&base, &ctx) == 0);
    assert(unw_init_local2(&generic, &ctx, 0) == 0);
    assert(unw_init_remote(&explicit_context, unw_local_addr_space, &ctx) == 0);
    assert(unw_init_remote(&callback, as, &ctx) == 0 && register_reads > 0);
    assert(unw_get_reg(&callback, UNW_REG_IP, &callback_ip) == 0);
    assert(callback_ip == ctx.regs[UNW_REG_IP]);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate);

    for (unsigned frame = 0; frame < 2; ++frame) {
        unw_word_t ip, sp, value;
        assert(_ULarm_get_reg(&base, UNW_REG_IP, &ip) == 0);
        assert(_ULarm_get_reg(&base, UNW_REG_SP, &sp) == 0);
        unw_cursor_t *cursors[] = {&generic, &explicit_context};
        for (unsigned i = 0; i < sizeof(cursors) / sizeof(*cursors); ++i) {
            assert(unw_get_reg(cursors[i], UNW_REG_IP, &value) == 0 && value == ip);
            assert(unw_get_reg(cursors[i], UNW_REG_SP, &value) == 0 && value == sp);
        }
        if (frame == 0) {
            assert(unw_step(&generic) == 1 && lookups > 0);
            assert(unw_step(&explicit_context) == 1);
            unsigned before = lookups;
            assert(_ULarm_step(&base) == 1 && lookups == before);
        }
    }

    unw_set_iterate_phdr_function(unw_local_addr_space, NULL);
    unw_destroy_addr_space(as);
}

int main(void)
{
    assert(published);
    check_cursors();
    puts("PASS: native Arm generic cursors");
    return 0;
}
