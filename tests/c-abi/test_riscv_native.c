/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Local RV64 call-chain fixture for libunwind.so.11: recovers s2 from the capture and
   from DWARF, and prints module-relative caller IPs and CFA changes. The verifier builds
   it with and without -msave-restore and diffs the output against libunwind. */

#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <libunwind.h>
#include <stdio.h>

#include "riscv_context.h"

/* x18 (s2) is callee-saved (RISC-V psABI, Integer Register Convention). Each frame
   gives it a distinct value to exercise both capture and DWARF recovery. */
static const unw_word_t outer_s2 = UINT64_C(0x1020304050607080);
static const unw_word_t inner_s2 = UINT64_C(0xfedcba9876543210);

static unw_word_t reg_value(unw_cursor_t *cursor, int reg)
{
    unw_word_t word;
    assert(unw_get_reg(cursor, reg, &word) == 0);
    return word;
}

static __attribute__((noinline)) void check_frames(unw_word_t caller_sp,
                                                    unw_word_t outer_pc,
                                                    unw_word_t outer_sp)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    register unw_word_t s2 __asm__("s2") = inner_s2;
    __asm__ volatile ("" : "+r"(s2));
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(reg_value(&cursor, UNW_RISCV_X18) == inner_s2);
    assert(reg_value(&cursor, UNW_REG_IP) == CONTEXT_PC(&ctx));
    assert(reg_value(&cursor, UNW_REG_SP) == CONTEXT_SP(&ctx));
    unw_word_t initial_sp = reg_value(&cursor, UNW_REG_SP);

    assert(unw_step(&cursor) == 1);
    unw_word_t pc = reg_value(&cursor, UNW_REG_IP);
    assert(pc == (unw_word_t)__builtin_return_address(0));
    assert(reg_value(&cursor, UNW_REG_SP) == caller_sp);
    assert(reg_value(&cursor, UNW_RISCV_X18) == outer_s2);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == outer_pc);
    assert(reg_value(&cursor, UNW_REG_SP) == outer_sp);

    /* Compare module-relative IPs and CFA changes across library loads. */
    printf("caller %+" PRIdPTR " sp +%" PRIuPTR "\n",
           (intptr_t)(pc - (unw_word_t)&check_frames), caller_sp - initial_sp);
    printf("outer %+" PRIdPTR " sp +%" PRIuPTR "\n",
           (intptr_t)(outer_pc - (unw_word_t)&check_frames), outer_sp - caller_sp);
    __asm__ volatile ("" : : "r"(s2));
}

static __attribute__((noinline)) void caller(unw_word_t outer_sp)
{
    register unw_word_t s2 __asm__("s2") = outer_s2;
    unw_word_t sp;
    __asm__ volatile ("mv %0, sp" : "=r"(sp), "+r"(s2));
    check_frames(sp, (unw_word_t)__builtin_return_address(0), outer_sp);
    __asm__ volatile ("" : : "r"(s2));
}

int main(void)
{
    unw_word_t sp;
    __asm__ volatile ("mv %0, sp" : "=r"(sp));
    caller(sp);
    return 0;
}
