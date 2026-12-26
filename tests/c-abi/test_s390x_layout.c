/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Compile-time checks of the s390x public header and Linux ucontext layout against the
   pinned ABI baseline, plus a runtime unw_getcontext PSW and r15 alignment check. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <stddef.h>

/* libunwind-s390x.h and the s390x/linux-gnu public ABI baseline. */
_Static_assert(sizeof(unw_word_t) == 8 && sizeof(unw_fpreg_t) == 8, "register widths");
_Static_assert(UNW_TDEP_CURSOR_LEN == 384 && sizeof(unw_cursor_t) == 3072, "cursor size");
_Static_assert(_Alignof(unw_cursor_t) == 8 && _Alignof(unw_context_t) == 8, "alignment");
_Static_assert(sizeof(unw_accessors_t) == 88 && sizeof(unw_proc_info_t) == 72, "accessor ABI");
_Static_assert(sizeof(unw_dyn_info_t) == 80 && sizeof(unw_save_loc_t) == 24, "metadata ABI");
_Static_assert(UNW_S390X_F0 == 16 && UNW_S390X_F15 == 31 && UNW_S390X_CFA == 33, "registers");
_Static_assert((int)UNW_REG_IP == 32 && (int)UNW_REG_SP == 15, "cursor registers");

/* Linux arch/s390/include/uapi/asm/{ucontext,sigcontext}.h and glibc sys/ucontext.h. */
_Static_assert(sizeof(unw_context_t) == 512, "GNU/Linux context size");
_Static_assert(offsetof(ucontext_t, uc_mcontext.psw.addr) == 48, "PSW address");
_Static_assert(offsetof(ucontext_t, uc_mcontext.gregs) == 56, "general registers");
_Static_assert(offsetof(ucontext_t, uc_mcontext.fpregs.fprs) == 256, "floating registers");
_Static_assert(offsetof(ucontext_t, uc_sigmask) == 384, "signal mask");

int main(void)
{
    unw_context_t ctx = {0};
    assert(unw_getcontext(&ctx) == 0);
    assert(ctx.uc_mcontext.psw.addr && ctx.uc_mcontext.psw.addr % 2 == 0);
    assert(ctx.uc_mcontext.gregs[15] && ctx.uc_mcontext.gregs[15] % 8 == 0);
    return 0;
}
