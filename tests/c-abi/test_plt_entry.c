/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* unw_is_plt_entry on an IFUNC stub that LLD places in .iplt
   (x86-64-plt-sections). Link with -fuse-ld=lld -no-pie, so that the
   address of an IFUNC is its stub in the executable. --pinned expects the
   reference to recognize only a lazy binding stub. Also step from both
   forms of a mold entry without CFI or a frame pointer (x86-64-mold-plt). */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <string.h>

#include "x86_64_context.h"

static int implementation(void) { return 7; }
__attribute__((used)) static int (*resolve(void))(void) { return implementation; }
int selected(void) __attribute__((ifunc("resolve")));

static int is_plt(unw_word_t ip)
{
    unw_context_t context;
    unw_cursor_t cursor;
    assert(unw_getcontext(&context) == 0);
    CONTEXT_REGS(&context)[REG_RIP] = ip;
    assert(unw_init_local(&cursor, &context) == 0);
    return unw_is_plt_entry(&cursor);
}

static void check_step(unw_word_t ip, int pinned)
{
    unw_context_t context;
    unw_cursor_t cursor;
    unw_word_t slot = (unw_word_t)implementation, value;
    assert(unw_getcontext(&context) == 0);
    CONTEXT_REGS(&context)[REG_RIP] = ip;
    CONTEXT_REGS(&context)[REG_RSP] = (unw_word_t)&slot;
    CONTEXT_REGS(&context)[REG_RBP] = 0;
    assert(unw_init_local2(&cursor, &context, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_step(&cursor) == !pinned);
    if (!pinned) {
        assert(unw_get_reg(&cursor, UNW_REG_IP, &value) == 0 && value == slot);
        assert(unw_get_reg(&cursor, UNW_REG_SP, &value) == 0 && value == (unw_word_t)(&slot + 1));
    }
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    unw_word_t stub = (unw_word_t)selected, body = (unw_word_t)implementation;
    assert(selected() == 7 && stub != body);
    assert(is_plt(stub) == !pinned);
    assert(is_plt(body) == 0);

    /* mold 3.2 PLT0, a rewritten first entry and an indirect second entry
       (AMD64 psABI §5.2, Intel SDM Vol. 2: ENDBR64, PUSH, JMP, INT3, MOV). */
    static const _Alignas(16) unsigned char plt[][16] = {
        {0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0x53, 0xff, 0x35, 0x34, 0x11, 0, 0, 0xff, 0x25, 0x36, 0x11},
        {0, 0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc},
        {0xe9, 1, 2, 3, 4, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc},
        {0x41, 0xbb, 1, 0, 0, 0, 0xff, 0x25, 0x1c, 0x11, 0, 0, 0xcc, 0xcc, 0xcc, 0xcc},
    };
    check_step((unw_word_t)plt[2], pinned);
    check_step((unw_word_t)plt[3], pinned);
    check_step((unw_word_t)plt[3] + 6, pinned);
    return 0;
}
