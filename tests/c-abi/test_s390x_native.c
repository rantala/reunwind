/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native s390x fixture for libunwind.so.11 (UNW_LOCAL_ONLY) and libunwind-s390x.so.11:
   captured PSW address, r15 and CFA, save locations, f9 passed as a C double, the caller
   step, unw_backtrace and resume into the caller. With a DSO argument,
   check exported names in a sectionless SysV, GNU or dual-hash image. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <dlfcn.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>

#include "test_alloc.h"

/* Linux s390 UAPI asm/{ucontext,sigcontext}.h, used by context capture. */
_Static_assert(offsetof(ucontext_t, uc_mcontext.psw.addr) == 48, "PSW address");
_Static_assert(offsetof(ucontext_t, uc_mcontext.gregs) == 56, "general registers");
_Static_assert(offsetof(ucontext_t, uc_mcontext.fpregs.fprs) == 256, "floating-point registers");

static unw_word_t word(unw_cursor_t *c, int reg)
{
    unw_word_t value;
    assert(unw_get_reg(c, reg, &value) == 0);
    return value;
}

static __attribute__((noinline)) void check(unw_word_t caller_sp)
{
    unw_context_t ctx = {0};
    unw_cursor_t c;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&c, &ctx) == 0);
    assert(word(&c, UNW_REG_IP) == ctx.uc_mcontext.psw.addr);
    assert(word(&c, UNW_REG_SP) == ctx.uc_mcontext.gregs[15]);
    assert(word(&c, UNW_S390X_CFA) == ctx.uc_mcontext.gregs[15]);
    assert(unw_set_reg(&c, UNW_REG_SP, caller_sp) == -UNW_EREADONLYREG);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_S390X_R6, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (unw_word_t)&ctx.uc_mcontext.gregs[6]);
#else
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_S390X_R6);
#endif
    /* C double is passed in f0, including in unw_set_fpreg's third argument. */
    unw_fpreg_t fp;
    assert(unw_set_fpreg(&c, UNW_S390X_F9, 3.25) == 0);
    assert(unw_get_fpreg(&c, UNW_S390X_F9, &fp) == 0 && fp == 3.25);
    assert(ctx.uc_mcontext.fpregs.fprs[9].d == 3.25);
    assert(unw_step(&c) == 1);
    assert(word(&c, UNW_REG_IP) == (unw_word_t)__builtin_return_address(0));
    assert(word(&c, UNW_REG_SP) == caller_sp);
    assert(word(&c, UNW_S390X_CFA) == caller_sp + 160);
    puts("registers, save locations and caller recovered");
}

static volatile int resumed;

static __attribute__((noinline)) void resume_caller(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t c;
    assert(unw_getcontext(&ctx) == 0 && unw_init_local(&c, &ctx) == 0);
    assert(unw_step(&c) == 1);
    resumed = 1;
    /* A successful transfer bypasses this increment. */
    unw_resume(&c);
    ++resumed;
}

int main(int argc, char **argv)
{
    if (argc == 2) {
        void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        assert(handle);
        void *probe = dlsym(handle, "ru_longpath_probe");
        assert(probe);
        char name[64];
        unw_word_t offset = 0;
        assert(unw_get_proc_name_by_ip(unw_local_addr_space, (unw_word_t)probe + 2,
                                       name, sizeof name, &offset, NULL) == 0);
        assert(!strcmp(name, "ru_longpath_probe") && offset == 2);
        assert(!dlclose(handle));
        return 0;
    }
    unw_word_t sp;
    __asm__ volatile ("lgr %0,%%r15" : "=r"(sp));
    check(sp);
    void **trace = test_alloc(8 * sizeof(*trace));
    assert(unw_backtrace(trace, 8) >= 2);
    free(trace);
    resume_caller();
    assert(resumed == 1);
    return 0;
}
