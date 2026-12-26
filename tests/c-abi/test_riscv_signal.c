/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Resume a live Linux RV64 signal frame after changing its integer and FP
 * registers. The kernel must also restore its signal mask and alternate stack. */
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
    uint64_t temporary;
    double fp;
};

extern void interrupt_frame(struct recovered *, long tid, int signal);
extern char interrupted[], resume_here[];
static unsigned char alternate_stack[256 * 1024] __attribute__((aligned(16)));

/* Linux tkill(2) delivers to this thread on return from ecall. RISC-V
 * psABI v1.0 §1.1 uses s0 as a callee-saved pointer; §1.3 preserves fs0.
 * A signal resume must recover t0 as well as both callee-saved registers. */
__asm__(".text\n"
        ".type interrupt_frame,@function\n"
        "interrupt_frame:\n"
        ".cfi_startproc\n"
        "addi sp,sp,-16\n"
        ".cfi_def_cfa_offset 16\n"
        "sd s0,0(sp)\n"
        ".cfi_offset s0,-16\n"
        "fsd fs0,8(sp)\n"
        ".cfi_offset 40,-8\n"
        "mv s0,a0\n"
        "mv a0,a1\n"
        "mv a1,a2\n"
        "li t0,3\n"
        "fcvt.d.l fs0,t0\n"
        "li t0,0x1234\n"
        "li a7," STRINGIFY(__NR_tkill) "\n"
        "ecall\n"
        ".globl interrupted\n"
        "interrupted: unimp\n"
        ".globl resume_here\n"
        "resume_here: sd a0,0(s0)\n"
        "sd t0,8(s0)\n"
        "fsd fs0,16(s0)\n"
        "fld fs0,8(sp)\n"
        ".cfi_restore 40\n"
        "ld s0,0(sp)\n"
        ".cfi_restore s0\n"
        "addi sp,sp,16\n"
        ".cfi_def_cfa_offset 0\n"
        "ret\n"
        ".cfi_endproc\n"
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
    unw_fpreg_t fp = 0;
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fp) == 0 && fp == 3.0);
    assert(unw_set_fpreg(&cursor, UNW_RISCV_F8, -6.25) == 0);
    assert(unw_set_reg(&cursor, UNW_RISCV_X10, 0xabcd) == 0);
    assert(unw_set_reg(&cursor, UNW_REG_IP, (uintptr_t)resume_here) == 0);
    assert(sigaddset(&((ucontext_t *)ucontext)->uc_sigmask, SIGUSR2) == 0);
    unw_resume(&cursor);
    _exit(1);
}

extern void rv_null_outer(void);
extern const char rv_after_zero[], rv_null_outer_start[], rv_null_outer_end[];
static volatile sig_atomic_t saw_null_call;

__asm__(".text\n"
        ".type rv_null_caller,@function\n"
        "rv_null_caller:\n.cfi_startproc\n"
        "addi sp,sp,-16\n.cfi_def_cfa_offset 16\n"
        "sd ra,8(sp)\n.cfi_offset 1,-8\n"
        "li t0,0\njalr ra,t0,0\n"
        ".globl rv_after_zero\nrv_after_zero:\n"
        "ld ra,8(sp)\n.cfi_restore 1\n"
        "addi sp,sp,16\n.cfi_def_cfa_offset 0\nret\n.cfi_endproc\n"
        ".size rv_null_caller,.-rv_null_caller\n"
        ".globl rv_null_outer\n.type rv_null_outer,@function\n"
        "rv_null_outer:\n.globl rv_null_outer_start\nrv_null_outer_start:\n"
        ".cfi_startproc\n"
        "addi sp,sp,-16\n.cfi_def_cfa_offset 16\n"
        "sd ra,8(sp)\n.cfi_offset 1,-8\n"
        "call rv_null_caller\n"
        "ld ra,8(sp)\n.cfi_restore 1\n"
        "addi sp,sp,16\n.cfi_def_cfa_offset 0\nret\n.cfi_endproc\n"
        ".globl rv_null_outer_end\nrv_null_outer_end:\n"
        ".size rv_null_outer,.-rv_null_outer\n");

static void handle_null_call(int sig, siginfo_t *info, void *arg)
{
    ucontext_t *uc = arg;
    unw_context_t cap;
    unw_cursor_t c;
    unw_word_t pc = 0;
    assert(sig == SIGSEGV && info != NULL && (uintptr_t)uc->uc_mcontext.__gregs[REG_PC] == 0);

    assert(unw_init_local2(&c, uc, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)rv_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)rv_null_outer_start && pc < (uintptr_t)rv_null_outer_end);
    assert(unw_step(&c) == 1);

    assert(unw_getcontext(&cap) == 0 && unw_init_local(&c, &cap) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&c) == 0)
        assert(depth++ < 8 && unw_step(&c) > 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)rv_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)rv_null_outer_start && pc < (uintptr_t)rv_null_outer_end);
    assert(unw_step(&c) == 1);

    uc->uc_mcontext.__gregs[REG_PC] = (uintptr_t)rv_after_zero;
    saw_null_call = 1;
}

static void check_null_call(void)
{
    struct sigaction act = {.sa_sigaction = handle_null_call, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    struct sigaction old;
    assert(sigemptyset(&act.sa_mask) == 0 && sigaction(SIGSEGV, &act, &old) == 0);
    rv_null_outer();
    assert(sigaction(SIGSEGV, &old, NULL) == 0 && saw_null_call == 1);
}

int main(int argc, char **argv)
{
    (void)argv;
    stack_t stack = {.ss_sp = alternate_stack, .ss_size = sizeof alternate_stack};
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigset_t mask;
    assert(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGUSR2) == 0);
    assert(sigprocmask(SIG_UNBLOCK, &mask, NULL) == 0);
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaltstack(&stack, NULL) == 0);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);

    if (argc == 1)
        check_null_call();
    struct recovered state = {0};
    interrupt_frame(&state, syscall(SYS_gettid), SIGUSR1);
    assert(state.argument == 0xabcd && state.temporary == 0x1234 && state.fp == -6.25);
    assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    assert(sigismember(&mask, SIGUSR2) == 1 && sigismember(&mask, SIGUSR1) == 0);
    assert(sigaltstack(NULL, &stack) == 0 && !(stack.ss_flags & SS_ONSTACK));
    puts("RV64 interrupted registers, signal mask, and alternate stack restored");
    return 0;
}
