/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native i386 local walk through x86_native_frames.S with libunwind.so.11 and
   libunwind-x86.so.11, using CFI or an EBP chain (USE_EBP_CHAIN). Checks EIP,
   ESP and ESI and prints parent offsets to compare with the reference. */

#include <assert.h>
#include <libunwind.h>
#include <stdio.h>

struct frames { unw_word_t parent_sp, middle_sp; };
extern void x86_parent(struct frames *);
extern const char x86_middle_return[], x86_parent_return[];

static unw_word_t reg(unw_cursor_t *c, int n)
{
    unw_word_t word;
    assert(unw_get_reg(c, n, &word) == 0);
    return word;
}

void x86_leaf(const struct frames *frames)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg(&cursor, UNW_REG_IP) == (unw_word_t)x86_middle_return);
    assert(reg(&cursor, UNW_REG_SP) == frames->middle_sp);
    assert(reg(&cursor, UNW_X86_ESI) == 73);
    assert(unw_step(&cursor) == 1);
    assert(reg(&cursor, UNW_REG_IP) == (unw_word_t)x86_parent_return);
    assert(reg(&cursor, UNW_REG_SP) == frames->parent_sp);
#ifndef USE_EBP_CHAIN
    assert(reg(&cursor, UNW_X86_ESI) == 42);
#endif
    printf("parent PC +%lu, SP +%lu\n",
           (unsigned long)(reg(&cursor, UNW_REG_IP) - (unw_word_t)x86_parent),
           (unsigned long)(reg(&cursor, UNW_REG_SP) - frames->middle_sp));
}

int main(void)
{
    struct frames frames;
    x86_parent(&frames);
    return 0;
}
