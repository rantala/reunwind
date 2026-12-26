/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native LoongArch64 fixture for libunwind.so.11 and libunwind-loongarch64.so.11: a
   terminal leaf frame, metadata, save locations, FP register rejection, backtraces,
   one step, and resume into a caller with an edited a0. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <stdint.h>
#include <string.h>

#include "test_alloc.h"

/* LoongArch Procedure Call Standard: a0 carries the return value.
   The caller resumes just after the call to this function. */
static volatile unw_word_t ordinary_result;
static __attribute__((noinline)) unw_word_t resume_caller(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0 && unw_step(&cursor) == 1);
    assert(unw_set_reg(&cursor, UNW_LOONGARCH64_R4, 0x1234) == 0);
    assert(unw_resume(&cursor) < 0);
    return ordinary_result;
}

static __attribute__((noinline)) void check_local(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t c;
    unw_word_t ip, offset;
    const size_t name_len = 64;
    char *name = test_alloc(name_len);
    const size_t path_len = 1024;
    char *path = test_alloc(path_len);
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local2(&c, &ctx, 99) == -UNW_EINVAL);
    assert(unw_init_local(&c, &ctx) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0 && ip == ctx.uc_mcontext.__pc);
    assert(unw_get_proc_name(&c, name, name_len, &offset) == 0);
    assert(strcmp(name, "check_local") == 0 && ip - offset == (uintptr_t)check_local);
    free(name);
    assert(unw_get_elf_filename(&c, path, path_len, &offset) == 0 && path[0]);
    free(path);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_LOONGARCH64_PC, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&ctx.uc_mcontext.__pc);
#else
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_LOONGARCH64_PC);
#endif
    unw_fpreg_t fp = 1.25L;
    assert(unw_set_fpreg(&c, 32, fp) == -UNW_EBADREG);
    assert(unw_get_fpreg(&c, 32, &fp) == -UNW_EBADREG);
    void **frames = test_alloc(2 * sizeof(*frames));
    assert(unw_backtrace2(frames, 2, &ctx, 0) == 2);
    assert(frames[0] == (void *)ip && frames[1] == __builtin_return_address(0));
    assert(unw_backtrace(frames, 2) == 2 && frames[1] == __builtin_return_address(0));
    free(frames);
#ifndef UNW_LOCAL_ONLY
    assert(unw_init_remote(&c, unw_local_addr_space, &ctx) == 0);
#endif
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &ip) == 0);
    assert(ip == (uintptr_t)__builtin_return_address(0));
}

static __attribute__((noinline)) unw_word_t leaf(unw_word_t arg)
{
    return arg + 1;
}

static void check_terminal_frame(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t c;
    unw_word_t ip;
    ctx.uc_mcontext.__pc = (uintptr_t)leaf;
    ctx.uc_mcontext.__gregs[UNW_LOONGARCH64_R1] = (uintptr_t)leaf;
    ctx.uc_mcontext.__gregs[UNW_LOONGARCH64_R3] = (uintptr_t)&ctx;
    assert(unw_init_local2(&c, &ctx, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_step(&c) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0 && ip == (uintptr_t)leaf);
}

int main(void)
{
    check_terminal_frame();
    check_local();
    assert(resume_caller() == 0x1234);
    return 0;
}
