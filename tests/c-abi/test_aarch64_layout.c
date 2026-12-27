/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* AArch64 GNU/Linux staged-header check run under QEMU by verify-aarch64.sh:
 * public type sizes, alignments, register numbers and rt_sigframe offsets,
 * and an aligned SP and PC from the header's unw_getcontext. */

#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdalign.h>
#include <stddef.h>

#include <libunwind.h>

#include "aarch64_context.h"

/* libunwind 1.11 AArch64 GNU/Linux ABI baseline and libunwind-aarch64.h. */
_Static_assert(sizeof(unw_cursor_t) == 2000, "AArch64 cursor size");
_Static_assert(alignof(unw_cursor_t) == 8, "AArch64 cursor alignment");
_Static_assert(sizeof(unw_fpreg_t) == 16, "AArch64 long double size");
_Static_assert(alignof(unw_fpreg_t) == 16, "AArch64 long double alignment");
_Static_assert(alignof(unw_context_t) == 16, "AArch64 context alignment");
_Static_assert(sizeof(unw_proc_info_t) == 72, "AArch64 procedure info size");
_Static_assert(sizeof(unw_save_loc_t) == 24, "AArch64 save location size");
_Static_assert(sizeof(unw_accessors_t) == 88, "AArch64 accessor table size");
_Static_assert(offsetof(unw_accessors_t, ptrauth_insn_mask) == 80, "PAC accessor offset");
_Static_assert((int)UNW_REG_IP == (int)UNW_AARCH64_X30, "libunwind IP alias");
_Static_assert(UNW_AARCH64_PC == 32, "AArch64 PC register number");

#ifdef __FreeBSD__
_Static_assert(sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext) == 96,
               "sigframe GPR offset");
#else
/* arm64 Linux rt_sigframe starts with siginfo followed by the kernel ucontext. */
_Static_assert(sizeof(unw_context_t) == 992, "AArch64 context size");
_Static_assert(offsetof(unw_context_t, uc_mcontext.regs) ==
               offsetof(ucontext_t, uc_mcontext.regs), "ucontext GPR layout");
_Static_assert(sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext.regs) == 312,
               "rt_sigframe GPR offset");
_Static_assert(sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext.sp) == 560,
               "rt_sigframe SP offset");
_Static_assert(sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext.pc) == 568,
               "rt_sigframe PC offset");
#endif

int main(void)
{
    unw_context_t context = {0};

    assert(unw_getcontext(&context) == 0);
    assert(CONTEXT_SP(&context) != 0 && CONTEXT_SP(&context) % 16 == 0);
    assert(CONTEXT_PC(&context) != 0 && CONTEXT_PC(&context) % 4 == 0);
    return 0;
}
