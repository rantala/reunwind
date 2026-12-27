/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Native LoongArch64 fixture for both library namespaces. Resume a live Linux signal
 * frame after changing its PC and integer return register. The kernel must also restore
 * its signal mask and alternate stack, and the interrupted a4 must survive.
 * Built with -DFAILED_SCAN, the interrupted function has no CFI and starts with a
 * branch. The step after the signal frame returns 0 at the interrupted PC, and the frame
 * must still resume with a4 and the signal mask (`loongarch64-signal-retry`). */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#define STRINGIFY_(x) #x
#define STRINGIFY(x) STRINGIFY_(x)

struct recovered {
    uint64_t argument;
    uint64_t preserved;
};

extern void interrupt_frame(struct recovered *, long tid, int signal);
extern char interrupted[], resume_here[];
static unsigned char alternate_stack[256 * 1024] __attribute__((aligned(16)));

/* Linux tkill(2) delivers to this thread on return from syscall 0. Keep
   the output pointer in a3 and a distinctive value in a4. The kernel does not save t0-t8 of a system call.
   LoongArch Procedure Call Standard, "General-purpose registers". */
__asm__(".text\n"
        ".type interrupt_frame,@function\n"
        "interrupt_frame:\n"
#ifdef FAILED_SCAN
        "b 1f\n"
        "1:\n"
#else
        ".cfi_startproc\n"
#endif
        "move $a3,$a0\n"
        "move $a0,$a1\n"
        "move $a1,$a2\n"
        "li.w $a4,0x1234\n"
        "li.w $a7," STRINGIFY(__NR_tkill) "\n"
        "syscall 0\n"
        ".globl interrupted\n"
        "interrupted: break 0\n"
        ".globl resume_here\n"
        "resume_here: st.d $a0,$a3,0\n"
        "st.d $a4,$a3,8\n"
        "jr $ra\n"
#ifndef FAILED_SCAN
        ".cfi_endproc\n"
#endif
        ".size interrupt_frame,.-interrupt_frame\n");

static void handler(int signal, siginfo_t *info, void *ucontext)
{
    assert(signal == SIGUSR1 && info != NULL);
    unw_context_t captured;
    unw_cursor_t cursor;
    unw_word_t pc = 0;
    assert(unw_init_local2(&cursor, ucontext, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0 && pc == (uintptr_t)interrupted);
    assert(unw_getcontext(&captured) == 0);
    assert(unw_init_local(&cursor, &captured) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&cursor) == 0) {
        assert(depth++ < 8);
        assert(unw_step(&cursor) > 0);
    }
    assert(unw_step(&cursor) > 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0 && pc == (uintptr_t)interrupted);
#ifdef FAILED_SCAN
    /* loongarch64-signal-retry: branch before the syscall ends the scan. */
    assert(unw_step(&cursor) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0 && pc == (uintptr_t)interrupted);
#endif
    assert(unw_set_reg(&cursor, UNW_LOONGARCH64_R4, 0xabcd) == 0);
    assert(unw_set_reg(&cursor, UNW_REG_IP, (uintptr_t)resume_here) == 0);
    assert(sigaddset(&((ucontext_t *)ucontext)->uc_sigmask, SIGUSR2) == 0);
    unw_resume(&cursor);
    _exit(1);
}

#ifndef FAILED_SCAN
extern void la_null_outer(void);
extern const char la_after_zero[], la_null_outer_start[], la_null_outer_end[];
static volatile sig_atomic_t saw_null_call;

__asm__(".text\n"
        ".type la_null_caller,@function\n"
        "la_null_caller:\n.cfi_startproc\n"
        "addi.d $sp,$sp,-16\n.cfi_def_cfa_offset 16\n"
        "st.d $ra,$sp,8\n.cfi_offset 1,-8\n"
        "move $t0,$zero\njirl $ra,$t0,0\n"
        ".globl la_after_zero\nla_after_zero:\n"
        "ld.d $ra,$sp,8\n.cfi_restore 1\n"
        "addi.d $sp,$sp,16\n.cfi_def_cfa_offset 0\njr $ra\n.cfi_endproc\n"
        ".size la_null_caller,.-la_null_caller\n"
        ".globl la_null_outer\n.type la_null_outer,@function\n"
        "la_null_outer:\n.globl la_null_outer_start\nla_null_outer_start:\n"
        ".cfi_startproc\n"
        "addi.d $sp,$sp,-16\n.cfi_def_cfa_offset 16\n"
        "st.d $ra,$sp,8\n.cfi_offset 1,-8\n"
        "bl la_null_caller\n"
        "ld.d $ra,$sp,8\n.cfi_restore 1\n"
        "addi.d $sp,$sp,16\n.cfi_def_cfa_offset 0\njr $ra\n.cfi_endproc\n"
        ".globl la_null_outer_end\nla_null_outer_end:\n"
        ".size la_null_outer,.-la_null_outer\n");

static void handle_null_call(int sig, siginfo_t *info, void *arg)
{
    ucontext_t *uc = arg;
    unw_context_t cap;
    unw_cursor_t c;
    unw_word_t pc = 0;
    assert(sig == SIGSEGV && info != NULL && (uintptr_t)uc->uc_mcontext.__pc == 0);

    assert(unw_init_local2(&c, uc, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)la_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)la_null_outer_start && pc < (uintptr_t)la_null_outer_end);
    assert(unw_step(&c) == 1);

    assert(unw_getcontext(&cap) == 0 && unw_init_local(&c, &cap) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&c) == 0)
        assert(depth++ < 8 && unw_step(&c) > 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)la_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)la_null_outer_start && pc < (uintptr_t)la_null_outer_end);
    assert(unw_step(&c) == 1);

    uc->uc_mcontext.__pc = (uintptr_t)la_after_zero;
    saw_null_call = 1;
}

static void check_null_call(void)
{
    struct sigaction act = {.sa_sigaction = handle_null_call, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    struct sigaction old;
    assert(sigemptyset(&act.sa_mask) == 0 && sigaction(SIGSEGV, &act, &old) == 0);
    la_null_outer();
    assert(sigaction(SIGSEGV, &old, NULL) == 0 && saw_null_call == 1);
}
#endif

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    stack_t stack = {.ss_sp = alternate_stack, .ss_size = sizeof alternate_stack};
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigset_t mask;
    assert(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGUSR2) == 0);
    assert(sigprocmask(SIG_UNBLOCK, &mask, NULL) == 0);
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaltstack(&stack, NULL) == 0);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);

#ifndef FAILED_SCAN
    if (argc == 1)
        check_null_call();
#endif
    struct recovered state = {0};
    interrupt_frame(&state, syscall(SYS_gettid), SIGUSR1);
    assert(state.argument == 0xabcd && state.preserved == 0x1234);
    assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    assert(sigismember(&mask, SIGUSR2) == 1 && sigismember(&mask, SIGUSR1) == 0);
    assert(sigaltstack(NULL, &stack) == 0 && !(stack.ss_flags & SS_ONSTACK));
    puts("LoongArch64 interrupted registers, signal mask, and alternate stack restored");
    return 0;
}
