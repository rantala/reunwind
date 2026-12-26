/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native i386 generic-namespace fixture for libunwind-x86.so.11 beside the
   local libunwind.so.11, run under QEMU with shared libraries and as a static
   co-link of both archives. `--pinned` adapts it to the reference library.

   - unw_local_addr_space is published before .preinit_array runs and
     differs from _ULx86_local_addr_space.
   - Generic cursors from unw_init_local2 and from unw_init_remote(...,
     unw_local_addr_space, ...) match a base _ULx86 cursor over two frames.
     Unknown init flags and unavailable x87 registers are rejected. With
     caching disabled, only the generic step calls the custom iterate_phdr
     function.
   - The access_reg callbacks of unw_local_addr_space and
     _ULx86_local_addr_space are invoked directly with fresh,
     unw_init_remote-initialized and stepped local cursors. Cursor storage
     stays untouched, all six selectors are checked (`x86-selector-width`;
     the pin transfers the full 32-bit greg), as are full 32-bit GPRs and the
     rejection of invalid register numbers.
   - Rust-only (skipped with `--pinned`): the generic initializer with the
     base library's local handle, and access_reg error precedence for
     invalid registers, null pointers, zeroed cursor storage, non-local
     cursors and read-only or inaccessible memory. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern unw_addr_space_t _ULx86_local_addr_space;
extern int _ULx86_init_local(unw_cursor_t *, unw_context_t *);
extern int _ULx86_get_reg(unw_cursor_t *, int, unw_word_t *);
extern int _ULx86_step(unw_cursor_t *);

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

static unw_word_t read_reg(unw_cursor_t *cursor, int reg)
{
    unw_word_t value;
    assert(unw_get_reg(cursor, reg, &value) == 0);
    return value;
}

static __attribute__((noinline)) void check_cursors(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t base, generic, explicit_context;
    assert(_ULx86_local_addr_space != unw_local_addr_space);

    assert(unw_getcontext(&ctx) == 0);
    assert(_ULx86_init_local(&base, &ctx) == 0);
    assert(unw_init_local2(&generic, &ctx, 99) == -UNW_EINVAL);
    assert(unw_init_local2(&generic, &ctx, 0) == 0);
    unw_fpreg_t fp = {0};
    assert(unw_get_fpreg(&generic, UNW_X86_ST0, &fp) == -UNW_EBADREG);
    assert(unw_set_fpreg(&generic, UNW_X86_ST0, fp) == -UNW_EBADREG);
    assert(unw_init_remote(&explicit_context, unw_local_addr_space, &ctx) == 0);
    assert(read_reg(&generic, UNW_REG_IP) == (unw_word_t)ctx.uc_mcontext.gregs[REG_EIP]);
    assert(read_reg(&explicit_context, UNW_REG_SP) == (unw_word_t)ctx.uc_mcontext.gregs[REG_ESP]);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate);

    for (unsigned frame = 0; frame < 2; ++frame) {
        unw_word_t ip, sp;
        assert(_ULx86_get_reg(&base, UNW_REG_IP, &ip) == 0);
        assert(_ULx86_get_reg(&base, UNW_REG_SP, &sp) == 0);
        unw_cursor_t *cursors[] = {&generic, &explicit_context};
        for (unsigned i = 0; i < sizeof(cursors) / sizeof(*cursors); ++i) {
            assert(read_reg(cursors[i], UNW_REG_IP) == ip);
            assert(read_reg(cursors[i], UNW_REG_SP) == sp);
        }
        if (frame == 0) {
            assert(unw_step(&generic) == 1 && lookups > 0);
            assert(unw_step(&explicit_context) == 1);
            unsigned before = lookups;
            assert(_ULx86_step(&base) == 1 && lookups == before);
        }
    }

    unw_set_iterate_phdr_function(unw_local_addr_space, NULL);
}

static int stub_remote_reg(unw_addr_space_t as, unw_regnum_t reg,
                           unw_word_t *valp, int write, void *arg)
{
    (void)as;
    (void)reg;
    (void)arg;
    if (!write && valp != NULL)
        *valp = 0;
    return 0;
}

/* x86-selector-width: direct access_reg on both local and generic address
   spaces accepts an initialized local cursor, preserves cursor storage,
   zero-extends the low 16 bits of each segment selector on read, and preserves
   the upper-16-bit padding on write. libunwind transfers all 32 bits. */
static void check_cursor_access_reg(unw_addr_space_t space, unw_cursor_t *cursor,
                                    unw_context_t *ctx, int pinned)
{
    unw_accessors_t *acc = unw_get_accessors(space);
    assert(acc != NULL && acc->access_reg != NULL);

    unsigned char before[sizeof(*cursor)];
    memcpy(before, cursor, sizeof(before));

    const int seg_gregs[] = {REG_GS, REG_FS, REG_ES, REG_DS, REG_SS, REG_CS};
    for (int i = 0; i < 6; ++i) {
        int reg = UNW_X86_GS + i;
        greg_t *slot = &ctx->uc_mcontext.gregs[seg_gregs[i]];
        greg_t saved = *slot;
        *slot = 0x5a5a1234;

        unw_word_t word = 0xdeadbeefu;
        assert(acc->access_reg(space, reg, &word, 0, cursor) == 0);
        assert(word == (pinned ? 0x5a5a1234u : 0x00001234u));

        unw_word_t update = 0x11224321u;
        assert(acc->access_reg(space, reg, &update, 1, cursor) == 0);
        assert((uint32_t)*slot == (pinned ? 0x11224321u : 0x5a5a4321u));

        word = 0xdeadbeefu;
        assert(acc->access_reg(space, reg, &word, 0, cursor) == 0);
        assert(word == (pinned ? 0x11224321u : 0x00004321u));
        assert(memcmp(cursor, before, sizeof(before)) == 0);
        *slot = saved;
    }

    const struct {
        int unw_reg;
        int greg;
    } gprs[] = {
        {UNW_X86_EAX, REG_EAX},
        {UNW_X86_EIP, REG_EIP},
        {UNW_X86_EFLAGS, REG_EFL},
        {UNW_X86_TRAPNO, REG_TRAPNO},
    };
    for (size_t i = 0; i < sizeof(gprs) / sizeof(*gprs); ++i) {
        greg_t *slot = &ctx->uc_mcontext.gregs[gprs[i].greg];
        greg_t saved = *slot;
        uint32_t initial = 0x89abcdefu ^ (uint32_t)(i * 0x01010101u);
        uint32_t updated = 0x13579bdfu ^ (uint32_t)(i * 0x02020202u);
        *slot = (greg_t)initial;

        unw_word_t word = 0;
        assert(acc->access_reg(space, gprs[i].unw_reg, &word, 0, cursor) == 0);
        assert(word == initial);

        word = updated;
        assert(acc->access_reg(space, gprs[i].unw_reg, &word, 1, cursor) == 0);
        assert((uint32_t)*slot == updated);
        assert(memcmp(cursor, before, sizeof(before)) == 0);
        *slot = saved;
    }

    unw_word_t word = 0xdeadbeefu;
    const int bad_regs[] = {-1, UNW_X86_ST0, UNW_X86_TSS, UNW_X86_CFA, 999};
    for (size_t i = 0; i < sizeof(bad_regs) / sizeof(*bad_regs); ++i) {
        assert(acc->access_reg(space, bad_regs[i], &word, 0, cursor) == -UNW_EBADREG);
        assert(acc->access_reg(space, bad_regs[i], &word, 1, cursor) == -UNW_EBADREG);
    }
    assert(memcmp(cursor, before, sizeof(before)) == 0);
}

static void check_access_reg_errors(unw_addr_space_t space, unw_cursor_t *valid_cursor,
                                    unw_cursor_t *remote_cursor, unw_context_t *template_ctx)
{
    unw_accessors_t *acc = unw_get_accessors(space);
    assert(acc != NULL && acc->access_reg != NULL);

    /* Error precedence: bad reg before null/invalid pointers, then inaccessible memory. */
    unw_word_t word = 0xdeadbeefu;
    const int bad_regs[] = {-1, UNW_X86_ST0, UNW_X86_TSS, UNW_X86_CFA, 999};
    for (size_t i = 0; i < sizeof(bad_regs) / sizeof(*bad_regs); ++i) {
        assert(acc->access_reg(space, bad_regs[i], NULL, 0, NULL) == -UNW_EBADREG);
        assert(acc->access_reg(space, bad_regs[i], NULL, 1, NULL) == -UNW_EBADREG);
    }

    unw_cursor_t zeroed = {0};
    const int valid_regs[] = {UNW_X86_EAX, UNW_X86_GS};
    for (size_t i = 0; i < sizeof(valid_regs) / sizeof(*valid_regs); ++i) {
        assert(acc->access_reg(space, valid_regs[i], NULL, 0, valid_cursor) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], NULL, 1, valid_cursor) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], &word, 0, NULL) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], &word, 1, NULL) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], &word, 0, &zeroed) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], &word, 1, &zeroed) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], &word, 0, remote_cursor) == -UNW_EINVAL);
        assert(acc->access_reg(space, valid_regs[i], &word, 1, remote_cursor) == -UNW_EINVAL);
    }

    long page_size = sysconf(_SC_PAGESIZE);
    assert(page_size >= (long)sizeof(ucontext_t));
    void *page = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(page != MAP_FAILED);

    ucontext_t *mapped = page;
    *mapped = *template_ctx;
    mapped->uc_mcontext.gregs[REG_GS] = 0x5a5a1234;
    mapped->uc_mcontext.gregs[REG_EAX] = 0x89abcdef;
    assert(mprotect(page, (size_t)page_size, PROT_READ) == 0);

    unw_cursor_t mapped_cursor;
    if (space == _ULx86_local_addr_space)
        assert(_ULx86_init_local(&mapped_cursor, mapped) == 0);
    else
        assert(unw_init_local(&mapped_cursor, mapped) == 0);

    word = 0xdeadbeefu;
    assert(acc->access_reg(space, UNW_X86_GS, &word, 0, &mapped_cursor) == 0 && word == 0x00001234u);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 0, &mapped_cursor) == 0 && word == 0x89abcdefu);
    word = 0x11224321u;
    assert(acc->access_reg(space, UNW_X86_GS, &word, 1, &mapped_cursor) == -UNW_EBADREG);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 1, &mapped_cursor) == -UNW_EBADREG);

    assert(mprotect(page, (size_t)page_size, PROT_NONE) == 0);
    word = 0xdeadbeefu;
    assert(acc->access_reg(space, UNW_X86_GS, &word, 0, &mapped_cursor) == -UNW_EBADREG);
    assert(word == 0xdeadbeefu);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 0, &mapped_cursor) == -UNW_EBADREG);
    assert(word == 0xdeadbeefu);
    assert(acc->access_reg(space, UNW_X86_GS, &word, 1, &mapped_cursor) == -UNW_EBADREG);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 1, &mapped_cursor) == -UNW_EBADREG);
    assert(munmap(page, (size_t)page_size) == 0);
}

static __attribute__((noinline)) void check_access_reg(int pinned)
{
    unw_context_t ctx = {0};
    assert(unw_getcontext(&ctx) == 0);

    unw_cursor_t base, generic, explicit_context;
    assert(_ULx86_init_local(&base, &ctx) == 0);
    assert(unw_init_local(&generic, &ctx) == 0);
    assert(unw_init_remote(&explicit_context, unw_local_addr_space, &ctx) == 0);

    check_cursor_access_reg(_ULx86_local_addr_space, &base, &ctx, pinned);
    check_cursor_access_reg(unw_local_addr_space, &generic, &ctx, pinned);
    check_cursor_access_reg(unw_local_addr_space, &explicit_context, &ctx, pinned);

    /* Stepping advances frame locations, while direct access_reg still accesses
       the cursor's captured context without modifying cursor storage. */
    assert(_ULx86_step(&base) == 1);
    assert(unw_step(&generic) == 1);
    check_cursor_access_reg(_ULx86_local_addr_space, &base, &ctx, pinned);
    check_cursor_access_reg(unw_local_addr_space, &generic, &ctx, pinned);

    if (pinned)
        return;

    /* The generic entry point also accepts the base DSO's local handle.
       Pass the capture to initialization and the resulting cursor to access_reg. */
    unw_cursor_t explicit_base;
    assert(unw_init_remote(&explicit_base, _ULx86_local_addr_space, &ctx) == 0);
    assert(read_reg(&explicit_base, UNW_REG_IP) == (unw_word_t)ctx.uc_mcontext.gregs[REG_EIP]);
    assert(read_reg(&explicit_base, UNW_REG_SP) == (unw_word_t)ctx.uc_mcontext.gregs[REG_ESP]);
    check_cursor_access_reg(_ULx86_local_addr_space, &explicit_base, &ctx, pinned);
    assert(unw_step(&explicit_base) == 1);
    assert(read_reg(&explicit_base, UNW_REG_IP) == read_reg(&generic, UNW_REG_IP));

    unw_accessors_t remote_acc = {0};
    remote_acc.access_reg = stub_remote_reg;
    unw_addr_space_t remote_as = unw_create_addr_space(&remote_acc, 0);
    assert(remote_as != NULL);
    unw_cursor_t remote_cursor;
    assert(unw_init_remote(&remote_cursor, remote_as, NULL) == 0);

    check_access_reg_errors(unw_local_addr_space, &generic, &remote_cursor, &ctx);
    check_access_reg_errors(_ULx86_local_addr_space, &base, &remote_cursor, &ctx);
    unw_destroy_addr_space(remote_as);
}

int main(int argc, char **argv)
{
    int pinned = argc > 1 && strcmp(argv[1], "--pinned") == 0;
    assert(published);
    check_cursors();
    check_access_reg(pinned);
    puts("PASS: native i386 generic cursors");
    return 0;
}
