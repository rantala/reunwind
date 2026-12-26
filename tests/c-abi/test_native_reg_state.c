/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native register-state fixture for libunwind.so.11 and libunwind-<arch>.so.11 on AArch64, Arm,
 * RV64, LoongArch64, s390x and i386: unw_reg_states_iterate() returns a callback's stop after
 * one row, and the row covering the PC, applied with unw_apply_reg_state(), matches unw_step(). */

#include <assert.h>
#include <libunwind.h>
#include <stdlib.h>
#include <string.h>

struct selection {
    unw_word_t pc;
    unsigned calls;
    int stop;
    void *saved;
};

static int select_row(void *token, void *row, size_t size,
                      unw_word_t start, unw_word_t end)
{
    struct selection *s = token;
    ++s->calls;
    assert(start < end);
    if (!s->stop && start <= s->pc && s->pc < end) {
        assert(!s->saved && size);
        s->saved = malloc(size);
        assert(s->saved);
        memcpy(s->saved, row, size);
    }
    return s->stop;
}

__attribute__((noinline)) static void check_caller(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor, stepped;
    struct selection s = {0};
    unw_word_t pc, sp, expected_pc, expected_sp;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &s.pc) == 0);
    s.stop = -UNW_ESTOPUNWIND;
    assert(unw_reg_states_iterate(&cursor, select_row, &s) == s.stop);
    assert(s.calls == 1);
    s.stop = 0;
    assert(unw_reg_states_iterate(&cursor, select_row, &s) == 0);
    assert(s.saved);
    stepped = cursor;
    assert(unw_step(&stepped) == 1);
    assert(unw_get_reg(&stepped, UNW_REG_IP, &expected_pc) == 0);
    assert(unw_get_reg(&stepped, UNW_REG_SP, &expected_sp) == 0);
    assert(unw_apply_reg_state(&cursor, s.saved) == 1);
    free(s.saved);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
    assert(pc == (unw_word_t)__builtin_return_address(0));
    assert(pc == expected_pc && sp == expected_sp);
}

int main(void)
{
    check_caller();
    return 0;
}
