/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native RV64 fixture for libunwind.so.11 and libunwind-riscv.so.11.
   - Walks through a no-CFI assembly caller that saves RA and s0, allocates 112 bytes
     and calls a C probe.
   - Restarts through _Uriscv_setcontext, checks metadata, save locations and
     backtraces, and resumes a caller with edited a0 and fs0. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <string.h>

#include "riscv_context.h"
#include "test_alloc.h"

/* Native context symbols in the RV64 ABI baseline. */
extern int _Uriscv_setcontext(unw_context_t *);
static volatile int restarted;

/* Deliberately omit CFI. Pass the caller's SP, RA and s0 to the probe before
   repurposing s0 and overwriting RA (RISC-V psABI, Integer Register Convention
   and Integer Calling Convention, Unprivileged ISA 20260120 §§2.4, 2.5.1, 4.3, 28.3.1, 28.5). */
extern void no_cfi_frame(void);
__asm__(".pushsection .text\n"
        ".balign 4\n"
        ".globl no_cfi_frame\n"
        ".type no_cfi_frame,@function\n"
        "no_cfi_frame:\n"
        "mv a0,sp\n"
        "mv a1,ra\n"
        "mv a2,s0\n"
        "addi sp,sp,-112\n"
        "sd ra,104(sp)\n"
        "sd s0,96(sp)\n"
        "mv s0,sp\n"
        "call check_no_cfi\n"
        "ld s0,96(sp)\n"
        "ld ra,104(sp)\n"
        "addi sp,sp,112\n"
        "ret\n"
        ".size no_cfi_frame,.-no_cfi_frame\n"
        ".popsection\n");

void check_no_cfi(unw_word_t sp, unw_word_t ra, unw_word_t s0)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    unw_word_t value;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &value) == 0 && value == sp - 112);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &value) == 0 && value == ra);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &value) == 0 && value == sp);
    assert(unw_get_reg(&cursor, UNW_RISCV_X8, &value) == 0 && value == s0);
}

static void check_context_round_trip(void)
{
    unw_context_t ctx = {0};
    assert(unw_getcontext(&ctx) == 0);
    if (!restarted) {
        restarted = 1;
        _Uriscv_setcontext(&ctx);
        assert(0 && "setcontext returned");
    }
}

/* unw_resume(3) transfers control to a stepped frame. a0 carries the return
   value and fs0 is callee-saved in the LP64D ABI (RISC-V psABI,
   Integer Calling Convention and Floating-Point Register Convention). */
static __attribute__((noinline)) unw_word_t resume_caller(void)
{
    register double fs0 __asm__("fs0") = 2.75;
    __asm__ volatile ("" : "+f"(fs0));
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    unw_fpreg_t fp;
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fp) == 0 && fp == 1.25);
    assert(unw_set_fpreg(&cursor, UNW_RISCV_F8, -3.5) == 0);
    assert(unw_set_reg(&cursor, UNW_RISCV_X10, 0x1234) == 0);
    assert(unw_resume(&cursor) < 0);
    return (unw_word_t)fs0;
}

static __attribute__((noinline)) void check_resume(void)
{
    register double fs0 __asm__("fs0") = 1.25;
    __asm__ volatile ("" : "+f"(fs0));
    unw_word_t result = resume_caller();
    __asm__ volatile ("" : "+f"(fs0));
    assert(result == 0x1234);
    assert(fs0 == -3.5);
}

static __attribute__((noinline)) void check_metadata(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    const size_t name_len = 64;
    char *name = test_alloc(name_len);
    const size_t path_len = 1024;
    char *path = test_alloc(path_len);
    unw_word_t ip, offset;
    unw_proc_info_t pi;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local2(&cursor, &ctx, 99) == -UNW_EINVAL);
    assert(unw_init_local(&cursor, &ctx) == 0);
    unw_save_loc_t saved;
    unw_fpreg_t fp;
    assert(unw_get_save_loc(&cursor, UNW_RISCV_X18, &saved) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(saved.type == UNW_SLT_MEMORY && saved.u.addr == (unw_word_t)&CONTEXT_S2(&ctx));
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fp) == -UNW_EUNSPEC);
#else
    assert(saved.type == UNW_SLT_REG && saved.u.regnum == UNW_RISCV_X18);
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fp) == -UNW_EBADREG);
#endif
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(unw_get_proc_name(&cursor, name, name_len, &offset) == 0);
    assert(strcmp(name, "check_metadata") == 0 && ip - offset == (unw_word_t)check_metadata);
    free(name);
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &pi, NULL) == 0);
    assert(pi.start_ip == (unw_word_t)check_metadata && ip < pi.end_ip);
    assert(unw_get_elf_filename(&cursor, path, path_len, &offset) == 0 && path[0]);
    free(path);
    void **frames = test_alloc(2 * sizeof(*frames));
    assert(unw_backtrace2(frames, 2, &ctx, 0) == 2);
    assert(frames[0] == (void *)ip && frames[1] == __builtin_return_address(0));
    assert(unw_backtrace(frames, 2) == 2);
    assert(frames[1] == __builtin_return_address(0));
    free(frames);
}

int main(void)
{
    no_cfi_frame();
    check_context_round_trip();
    check_metadata();
    check_resume();
    return 0;
}
