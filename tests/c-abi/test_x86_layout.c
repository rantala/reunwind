/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Compile-time checks of the staged i386 GNU/Linux headers: type sizes and alignments from
   the libunwind 1.11 ABI baseline, register numbering and Linux signal-frame offsets. Both
   verify-x86.sh and verify-x86-native.sh run it under qemu-i386. */

#define _GNU_SOURCE
#include <signal.h>
#include <stdalign.h>
#include <stddef.h>
#include <ucontext.h>

#include <libunwind.h>

/* libunwind 1.11 x86 GNU/Linux ABI baseline (src/abi/x86/linux-gnu) and libunwind-x86.h. */
_Static_assert(sizeof(unw_word_t) == 4, "x86 word size");
_Static_assert(UNW_TDEP_CURSOR_LEN == 127, "x86 cursor length");
_Static_assert(sizeof(unw_cursor_t) == 508, "x86 cursor size");
_Static_assert(alignof(unw_cursor_t) == 4, "x86 cursor alignment");
_Static_assert(sizeof(unw_fpreg_t) == 16, "x86 FP register size");
_Static_assert(alignof(unw_fpreg_t) == 1, "x86 FP register alignment");
_Static_assert(sizeof(unw_context_t) == 364, "x86 context size");
_Static_assert(alignof(unw_context_t) == 4, "x86 context alignment");
_Static_assert(sizeof(unw_proc_info_t) == 40, "x86 procedure info size");
_Static_assert(offsetof(unw_proc_info_t, extra) == 36, "x86 procedure info extra offset");
_Static_assert(sizeof(unw_save_loc_t) == 12, "x86 save location size");
_Static_assert(sizeof(unw_accessors_t) == 44, "x86 accessor table size");
_Static_assert(offsetof(unw_accessors_t, ptrauth_insn_mask) == 40, "PAC accessor offset");

/* libunwind numbers %eax and %edx first for the exception arguments, unlike the i386 psABI
   DWARF numbers 0-8 (eax, ecx, edx, ebx, esp, ebp, esi, edi, return address). The Rust
   reunwind-arch-x86 DWARF_TO_UNW table must agree. */
_Static_assert(UNW_X86_EAX == 0 && UNW_X86_EDX == 1 && UNW_X86_ECX == 2 && UNW_X86_EBX == 3,
               "x86 register numbers");
_Static_assert(UNW_X86_ESI == 4 && UNW_X86_EDI == 5 && UNW_X86_EBP == 6 && UNW_X86_ESP == 7,
               "x86 register numbers");
_Static_assert(UNW_X86_EIP == 8 && UNW_X86_EFLAGS == 9, "x86 register numbers");
_Static_assert((int)UNW_REG_IP == (int)UNW_X86_EIP, "libunwind IP alias");
_Static_assert((int)UNW_REG_SP == (int)UNW_X86_ESP, "libunwind SP alias");

/* Linux i386 signal frames: the kernel's struct sigcontext_32 is mcontext_t, gregs first, and
   struct rt_sigframe_ia32 holds sig, pinfo, and puc after pretcode, then siginfo and the
   ucontext. reunwind-arch-x86 finds the sigcontext 160 bytes above the stack pointer of the
   rt_sigreturn restorer, whose entry popped pretcode. */
_Static_assert(offsetof(ucontext_t, uc_mcontext.gregs) == 20, "ucontext mcontext offset");
_Static_assert(sizeof(mcontext_t) == 88, "sigcontext size");
_Static_assert(sizeof(siginfo_t) == 128, "siginfo size");
_Static_assert(3 * 4 + sizeof(siginfo_t) + offsetof(ucontext_t, uc_mcontext) == 160,
               "rt_sigframe sigcontext offset from the restorer's stack pointer");
_Static_assert(REG_EDI * 4 == 16 && REG_ESI * 4 == 20 && REG_EBP * 4 == 24 && REG_ESP * 4 == 28,
               "sigcontext register offsets");
_Static_assert(REG_EBX * 4 == 32 && REG_EDX * 4 == 36 && REG_ECX * 4 == 40 && REG_EAX * 4 == 44,
               "sigcontext register offsets");
_Static_assert(REG_EIP * 4 == 56, "sigcontext instruction pointer offset");

int main(void)
{
    /* Every check is static. On x86 unw_getcontext is a library function, not a header
       macro, so running this program only confirms that the cross toolchain and sysroot work. */
    unw_context_t context = {0};
    unw_cursor_t cursor = {0};

    return context.uc_flags != 0 || cursor.opaque[0] != 0;
}
