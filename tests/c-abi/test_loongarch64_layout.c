/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Compile-time checks of the LoongArch64 public header and Linux signal-frame layout
   against the pinned GNU/Linux ABI baseline. */

#include <signal.h>
#include <stddef.h>
#include <libunwind.h>

/* Pinned GNU/Linux baseline, src/abi/loongarch64/linux-gnu/libunwind.abi. */
_Static_assert(sizeof(unw_word_t) == 8, "LP64 word");
_Static_assert(sizeof(unw_cursor_t) == 32768, "cursor size");
_Static_assert(sizeof(unw_context_t) == 448, "GNU/Linux context size");
_Static_assert(sizeof(unw_fpreg_t) == 16, "FP ABI");
_Static_assert(sizeof(unw_proc_info_t) == 72, "procedure info size");
_Static_assert(sizeof(unw_save_loc_t) == 24, "save location size");
_Static_assert(sizeof(unw_accessors_t) == 88, "accessor table size");
_Static_assert(sizeof(unw_dyn_info_t) == 80, "dynamic info size");

/* Public register numbers and aliases from libunwind-loongarch64.h. */
_Static_assert((int)UNW_REG_IP == (int)UNW_LOONGARCH64_R1, "IP alias");
_Static_assert((int)UNW_REG_SP == (int)UNW_LOONGARCH64_R3, "SP alias");
_Static_assert(UNW_LOONGARCH64_PC == 33, "sampled PC");
_Static_assert(UNW_LOONGARCH64_CFA == 34, "CFA");

/* Linux LoongArch UAPI asm/{ucontext,sigcontext}.h and asm/sigframe.h.
   The restorer's SP addresses siginfo, followed by the handler's ucontext. */
_Static_assert(sizeof(siginfo_t) == 128, "rt_sigframe ucontext offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext) == 176, "ucontext sigcontext offset");
_Static_assert(offsetof(mcontext_t, __pc) == 0, "saved PC offset");
_Static_assert(offsetof(mcontext_t, __gregs) == 8, "saved r0 offset");
_Static_assert(sizeof(((mcontext_t *)0)->__gregs) == 32 * 8, "saved GPR block");
