/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* unw_is_plt_entry on an IFUNC stub that LLD places in .iplt
   (x86-64-plt-sections). Link with -fuse-ld=lld -no-pie, so that the
   address of an IFUNC is its stub in the executable. --pinned expects the
   reference to recognize only a lazy binding stub. */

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

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    unw_word_t stub = (unw_word_t)selected, body = (unw_word_t)implementation;
    assert(selected() == 7 && stub != body);
    assert(is_plt(stub) == !pinned);
    assert(is_plt(body) == 0);
    return 0;
}
