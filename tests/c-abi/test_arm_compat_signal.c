/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* AArch32 compat signal fixture for the local libunwind.so.11 (Arm-state armhf
   build). Run this armhf binary on an arm64 kernel with CONFIG_COMPAT.
   Arm and Thumb handlers are installed with raw rt_sigaction and no SA_RESTORER,
   so the kernel supplies its own restorers. For legacy and realtime frames,
   unw_is_signal_frame must recognize the restorer at both its entry and SVC
   instructions, and unw_step must recover the interrupted PC and SP
   (`arm-sigreturn-recognition`). */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

static volatile sig_atomic_t realtime, thumb, seen;

/* Linux arch/arm64/kernel/signal32.c passes the frame in SP and the
   kernel sigpage return address in LR when SA_RESTORER is clear. */
__attribute__((used)) static void check_frame(uintptr_t sp, uintptr_t lr)
{
    const ucontext_t *uc = (const void *)(sp + (realtime ? sizeof(siginfo_t) : 0));
    const unsigned nr = realtime ? SYS_rt_sigreturn : SYS_sigreturn;
    const unsigned char *code = (const void *)(lr & ~1u);
    /* arm-sigreturn-recognition, arch/arm64/kernel/sigreturn32.S */
    assert((lr & 1) == (unsigned)thumb);
    assert(code[0] == nr && code[thumb ? 2 : 4] == nr);
    for (unsigned i = 0; i < 2; ++i) {
        unw_context_t context = {0};
        unw_cursor_t c;
        unw_word_t pc, saved_sp;
        context.regs[UNW_REG_SP] = sp;
        context.regs[UNW_REG_IP] = lr + i * (thumb ? 2 : 4);
        assert(unw_init_local(&c, &context) == 0);
        assert(unw_is_signal_frame(&c) > 0 && unw_step(&c) == 1);
        assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
        assert(unw_get_reg(&c, UNW_REG_SP, &saved_sp) == 0);
        assert((pc & ~1u) == uc->uc_mcontext.arm_pc && saved_sp == uc->uc_mcontext.arm_sp);
    }
    ++seen;
}

/* AAPCS32 §6.1.1: forward the untouched SP and LR in r0 and r1. */
__attribute__((naked, target("arm"))) static void arm_entry(void)
{
    __asm__("mov r0, sp\nmov r1, lr\nb check_frame");
}

__attribute__((naked, target("thumb"))) static void thumb_entry(void)
{
    __asm__("mov r0, sp\nmov r1, lr\nb check_frame");
}

int main(void)
{
    for (thumb = 0; thumb < 2; ++thumb) {
        for (realtime = 0; realtime < 2; ++realtime) {
            /* Linux include/linux/compat.h, compat_sigaction. Avoid the
               libc wrapper, which can add its own SA_RESTORER. */
            struct {
                void (*handler)(void);
                uint32_t flags, restorer, mask[2];
            } action = {
                .handler = thumb ? thumb_entry : arm_entry,
                .flags = realtime ? SA_SIGINFO : 0,
            };
            assert(syscall(SYS_rt_sigaction, SIGUSR1, &action, NULL, sizeof(action.mask)) == 0);
            assert(kill(getpid(), SIGUSR1) == 0);
        }
    }
    assert(seen == 4);
    puts("PASS: AArch32 kernel restorers at entry and SVC");
    return 0;
}
