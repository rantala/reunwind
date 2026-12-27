/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Arm header fixture, built -marm and -mthumb without linking libunwind
   (verify-arm.sh under QEMU, verify-freebsd.sh): asserts public type layouts and sigframe offsets, and
   that unw_getcontext stores r0 = 0, the SP and a PC in main tagged for its ISA. */

#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>

#include <libunwind.h>

#include "arm_context.h"

/* libunwind 1.11 Arm GNU/Linux ABI baseline (src/abi/arm/linux-gnu) and libunwind-arm.h. */
_Static_assert(sizeof(unw_word_t) == 4, "Arm word size");
_Static_assert(sizeof(unw_cursor_t) == 16384, "Arm cursor size");
_Static_assert(alignof(unw_cursor_t) == 4, "Arm cursor alignment");
_Static_assert(sizeof(unw_fpreg_t) == 8, "Arm long double size");
_Static_assert(alignof(unw_fpreg_t) == 8, "Arm long double alignment");
_Static_assert(sizeof(unw_context_t) == 192, "Arm context size");
_Static_assert(alignof(unw_context_t) == 8, "Arm context alignment");
_Static_assert(offsetof(unw_context_t, fpregs) == 64, "Arm context VFP offset");
_Static_assert(sizeof(unw_proc_info_t) == 40, "Arm procedure info size");
_Static_assert(sizeof(unw_save_loc_t) == 12, "Arm save location size");
_Static_assert(sizeof(unw_accessors_t) == 44, "Arm accessor table size");
_Static_assert(offsetof(unw_accessors_t, ptrauth_insn_mask) == 40, "PAC accessor offset");
_Static_assert((int)UNW_REG_IP == (int)UNW_ARM_R15, "libunwind IP alias");
_Static_assert((int)UNW_REG_SP == (int)UNW_ARM_R13, "libunwind SP alias");

/* The signal frame holds r0-r15 and the CPSR contiguously. crates/reunwind-arch-arm/src/signal/
   relies on these offsets. */
#ifdef __FreeBSD__
/* struct sigframe { siginfo_t; ucontext_t; mcontext_vfp_t; } in <machine/frame.h>. */
_Static_assert(sizeof(siginfo_t) == 64, "sigframe context offset");
_Static_assert(offsetof(ucontext_t, CONTEXT_REGS) == 16, "ucontext r0 offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.mc_vfp_size) == 84, "VFP size offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.mc_vfp_ptr) == 88, "VFP pointer offset");
_Static_assert(sizeof(mcontext_vfp_t) == 264, "VFP context size");
#else
/* Linux arch/arm sigframe { ucontext uc; ... } and rt_sigframe { siginfo info; sigframe sig; }. */
_Static_assert(offsetof(ucontext_t, CONTEXT_REGS) == 32, "sigframe r0 offset");
_Static_assert(sizeof(siginfo_t) + offsetof(ucontext_t, CONTEXT_REGS) == 160,
               "rt_sigframe r0 offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.arm_pc) -
                   offsetof(ucontext_t, uc_mcontext.arm_r0) == 15 * 4,
               "sigcontext r15 offset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.arm_cpsr) -
                   offsetof(ucontext_t, uc_mcontext.arm_r0) == 16 * 4,
               "sigcontext CPSR offset");
#endif

int main(void)
{
    unw_context_t context = {0};
    volatile int local = 0;

    assert(unw_getcontext(&context) == 0);
    uintptr_t sp = context.regs[UNW_ARM_R13];
    uintptr_t pc = context.regs[UNW_ARM_R15];
    uintptr_t start = (uintptr_t)&main & ~(uintptr_t)1;

    /* unw_tdep_getcontext stores 0 for r0, the result it returns. */
    assert(context.regs[UNW_ARM_R0] == 0);
    assert(sp != 0 && sp % 4 == 0);
    assert((uintptr_t)&local - sp < 4096);
    /* The saved PC is inside main, with bit 0 selecting the caller's instruction set
       (AAPCS32 §6.3). */
    assert(pc > start && pc - start < 4096);
#ifdef __thumb__
    assert(pc % 2 == 1);
#else
    assert(pc % 4 == 0);
#endif
    (void)local;
    return 0;
}
