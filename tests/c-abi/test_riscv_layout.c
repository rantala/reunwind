/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Compile-time checks of the RV64 public header, register numbers and signal-frame
   offsets against the pinned ABI baseline, plus API symbol names and libc getcontext. */

#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdalign.h>
#include <stddef.h>
#include <string.h>
#include <ucontext.h>

#include <libunwind.h>

#include "riscv_context.h"

/* libunwind 1.11 RV64 GNU/Linux ABI baseline (src/abi/riscv/linux-gnu/64) and
   libunwind-riscv.h. The cursor is UNW_TDEP_CURSOR_LEN words. */
_Static_assert(sizeof(unw_word_t) == 8, "RV64 word size");
_Static_assert(sizeof(unw_cursor_t) == 32768, "RV64 cursor size");
_Static_assert(sizeof(unw_proc_info_t) == 72, "RV64 procedure info size");
_Static_assert(sizeof(unw_save_loc_t) == 24, "RV64 save location size");
_Static_assert(sizeof(unw_accessors_t) == 88, "RV64 accessor table size");
_Static_assert(sizeof(unw_dyn_info_t) == 80, "RV64 dynamic info size");

_Static_assert(UNW_TDEP_CURSOR_LEN == 4096, "cursor length in words");
_Static_assert(sizeof(unw_cursor_t) == UNW_TDEP_CURSOR_LEN * sizeof(unw_word_t), "cursor words");
_Static_assert(alignof(unw_cursor_t) == alignof(unw_word_t), "cursor alignment");
_Static_assert(sizeof(unw_context_t) == sizeof(ucontext_t), "unw_tdep_context_t is ucontext_t");
#if __riscv_flen == 64
_Static_assert(sizeof(unw_fpreg_t) == 8, "D-extension FP register size");
#endif

/* libunwind-riscv.h numbers x0-x31 and f0-f31 like the psABI DWARF map and puts the PC last. */
_Static_assert(UNW_RISCV_X31 == 31, "integer register numbers");
_Static_assert(UNW_RISCV_F0 == 32 && UNW_RISCV_F31 == 63, "FP register numbers");
_Static_assert(UNW_RISCV_PC == 64, "PC register number");
_Static_assert(UNW_TDEP_LAST_REG == UNW_RISCV_PC, "last register");
_Static_assert((int)UNW_REG_IP == (int)UNW_RISCV_PC, "libunwind IP alias");
_Static_assert((int)UNW_REG_SP == (int)UNW_RISCV_X2, "libunwind SP alias");
_Static_assert(UNW_RISCV_CFA == UNW_RISCV_X2, "CFA alias");
_Static_assert(UNW_TDEP_EH == UNW_RISCV_X10 && UNW_NUM_EH_REGS == 4, "EH data registers");

#ifdef __FreeBSD__
/* struct sigframe is { siginfo_t; ucontext_t } on the trampoline's stack. */
_Static_assert(sizeof(unw_context_t) == 936, "RV64 context size");
_Static_assert(sizeof(siginfo_t) == 80, "siginfo size");
_Static_assert(offsetof(ucontext_t, uc_mcontext) == 16, "uc_mcontext offset");
_Static_assert(offsetof(mcontext_t, mc_fpregs) == 264, "FP registers");
#else
_Static_assert(sizeof(unw_context_t) == 960, "RV64 context size");
_Static_assert(alignof(unw_context_t) == 16, "context alignment (Q-extension FP state)");
/* Linux rt_sigframe { siginfo; ucontext } on the trampoline's stack: the ucontext prefix is
   padded so that uc_mcontext, whose register state is pc and then x1-x31, is 16-byte aligned. */
_Static_assert(sizeof(siginfo_t) == 128, "siginfo size");
_Static_assert(offsetof(ucontext_t, uc_mcontext) == 176, "uc_mcontext offset");
_Static_assert(offsetof(mcontext_t, __gregs) == 0, "integer registers start mcontext");
_Static_assert(sizeof(((mcontext_t *)0)->__gregs) == 32 * sizeof(unsigned long), "32 slots");
_Static_assert(REG_PC == 0 && REG_RA == 1 && REG_SP == 2 && REG_S0 == 8 && REG_A0 == 10 &&
               REG_S2 == 18, "register slots");
#endif

#define STR2(x) #x
#define STR(x) STR2(x)

int main(void)
{
    unw_context_t context;

    /* Symbol names the header maps the API to, as exported by libunwind-riscv.so. */
    assert(strcmp(STR(unw_step), "_Uriscv_step") == 0);
    assert(strcmp(STR(unw_init_remote), "_Uriscv_init_remote") == 0);
    assert(strcmp(STR(unw_tdep_getcontext), "_Uriscv_getcontext") == 0);

    /* unw_context_t is ucontext_t, so libc's getcontext fills the same layout. */
    memset(&context, 0, sizeof(context));
    assert(getcontext((ucontext_t *)&context) == 0);
    assert(CONTEXT_SP(&context) != 0 && CONTEXT_SP(&context) % 16 == 0);
    assert(CONTEXT_PC(&context) != 0 && CONTEXT_PC(&context) % 2 == 0);
    return 0;
}
