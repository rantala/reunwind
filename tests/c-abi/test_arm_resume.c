/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Local resume fixture for native armhf under QEMU, built with -marm and -mthumb
   against the local libunwind.so.11 and the generic libunwind-arm.so.11, using
   the frames in arm_resume_frames.S. The argument selects the mode.
   - ordinary (default): resume returns to the public capture with an r0
     override and D8 set through access_fpreg. A separate PC trampoline
     returns through the restored LR. The generic namespace reports D8
     at its advertised save slot, and the accessor reads that number
     (`arm-local-vfp-alias`). unw_set_fpreg also updates a caller's real D8 spill.
     A call through a null pointer steps, and unless `--pinned-local` backtraces, to
     its caller (`null-call-recovery`). Local resume also rejects zero and
     halfword-only misaligned IPs (`pc & 3 == 2`).
   - direct, walk, caller, caller-direct: a SIGUSR1 handler on an alternate stack
     starts from the signal context or walks through the restorer
     (`arm-sigreturn-recognition`), then resumes the interrupted frame or its
     caller. Both restore the saved signal mask (`arm-resume-mask`).
   - leaf-cant, leaf-finish: identical stackless leaves raise SIGILL and differ
     only in EXIDX_CANTUNWIND or a finish recipe. With METHOD_EXIDX | METHOD_LR,
     the former consumes LR without preventing caller resume.
   - second-signal: a second DWARF signal row must discard the first context, so
     resume keeps the handler mask instead of replaying the first ucontext. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "arm_context.h"

/* Ordinary resume must return to the captured instruction set and stack with
   the value supplied for r0. Both -marm and -mthumb use the public capture. */
static volatile sig_atomic_t continued;
static int pinned_local;
extern void arm_return_via_lr(void);
static void ordinary(int via_lr)
{
    continued = 0;
    unw_context_t uc = {0};
    unw_cursor_t c;
    int value = unw_getcontext(&uc);
    if (continued) {
        uint64_t bits;
        __asm__ volatile ("vstr d8, %0" : "=m" (bits));
        assert(value == 73 && bits == UINT64_C(0x4052400000000000));
        return;
    }
    assert(value == 0 && unw_init_local(&c, &uc) == 0);
    unw_fpreg_t fp = 73.0L;
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_ARM_D8, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(unw_get_fpreg(&c, UNW_ARM_D8, &fp) == -UNW_EUNSPEC);
    assert(loc.type == UNW_SLT_NONE);
#else
    assert(unw_get_fpreg(&c, UNW_ARM_D8, &fp) == -UNW_EBADREG);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_ARM_S0 + 8);
#endif
    unw_accessors_t *a = unw_get_accessors(unw_local_addr_space);
    fp = 73.0L;
    assert(a->access_fpreg(unw_local_addr_space, UNW_ARM_D8, &fp, 1, &uc) == 0);
    fp = 0;
    assert(a->access_fpreg(unw_local_addr_space, UNW_ARM_D8, &fp, 0, &uc) == 0 && fp == 73.0L);
#ifndef UNW_LOCAL_ONLY
    /* arm-local-vfp-alias: round-trip the advertised accessor number. */
    fp = 0;
    assert(a->access_fpreg(unw_local_addr_space, loc.u.regnum, &fp, 0, &uc) == 0 && fp == 73.0L);
#endif
    if (via_lr) {
        /* AAPCS32 §6.3. The Arm trampoline adds one before returning to
           the capture in the original instruction set. */
        unw_word_t pc;
        assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
        assert(unw_set_reg(&c, UNW_ARM_R14, pc) == 0);
        assert(unw_set_reg(&c, UNW_REG_IP, (uintptr_t)arm_return_via_lr) == 0);
    }
    assert(unw_set_reg(&c, UNW_ARM_R0, via_lr ? 72 : 73) == 0);
    if (!pinned_local) {
        unw_cursor_t bad;
        assert(unw_init_local(&bad, &uc) == 0);
        assert(unw_set_reg(&bad, UNW_REG_IP, ((uintptr_t)ordinary & ~3u) + 2) == 0);
        assert(unw_resume(&bad) == -UNW_EINVALIDIP);
        assert(unw_set_reg(&bad, UNW_REG_IP, 0) == 0);
        assert(unw_resume(&bad) == -UNW_EINVALIDIP);
    }
    continued = 1;
    unw_resume(&c);
    assert(0);
}

/* AAPCS32 preserves D8 across calls. The outer caller sees the exact value
   that unw_set_fpreg writes into the middle function's real VFP spill. */
__attribute__((noinline)) static void update_saved_double(void)
{
    unw_context_t uc;
    unw_cursor_t c;
    unw_fpreg_t value;
    assert(unw_getcontext(&uc) == 0 && unw_init_local(&c, &uc) == 0);
    assert(unw_step(&c) == 1 && unw_step(&c) == 1);
    assert(unw_get_fpreg(&c, UNW_ARM_D8, &value) == 0 && value == 12.5L);
    assert(unw_set_fpreg(&c, UNW_ARM_D8, 24.5L) == 0);
}

__attribute__((noinline)) static void spill_double(void)
{
    __asm__ volatile ("vmov.f64 d8, #1.0" ::: "d8");
    update_saved_double();
    __asm__ volatile ("" ::: "memory");
}

__attribute__((noinline)) static void check_saved_double(void)
{
    double value = 12.5;
    __asm__ volatile ("vldr d8, %0" :: "m" (value) : "d8");
    spill_double();
    __asm__ volatile ("vstr d8, %0" : "=m" (value));
    assert(value == 24.5);
}

extern void arm_interrupt(int pid, int sig);
extern void arm_signal_row(void);
extern void arm_cantunwind(void);
extern void arm_finish(void);
static volatile sig_atomic_t cant, finish;
static volatile sig_atomic_t walk_handler, caller, second_signal;
static unsigned char alternate[256 * 1024];

static void handle(int sig, siginfo_t *info, void *arg)
{
    unw_cursor_t c;
    unw_context_t uc;
    const ucontext_t *kernel = arg;
    unw_word_t pc, sp;
    (void)sig;
    (void)info;
    if (walk_handler) {
        assert(unw_getcontext(&uc) == 0);
        assert(unw_init_local(&c, &uc) == 0);
        /* libthr on FreeBSD calls the handler. Elsewhere it returns to the trampoline. */
        int depth = 0;
        do
            assert(depth++ < 4 && unw_step(&c) == 1);
        while (unw_is_signal_frame(&c) == 0);
        /* arm-sigreturn-recognition: the Rust C ABI returns 1 for realtime frames. */
        assert(unw_is_signal_frame(&c) == 1);
        assert(unw_step(&c) == 1);
    } else {
        assert(unw_init_local2(&c, arg, UNW_INIT_SIGNAL_FRAME) == 0);
    }
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(unw_get_reg(&c, UNW_REG_SP, &sp) == 0);
    assert((pc & ~1u) == CONTEXT_REG(kernel, UNW_ARM_R15) && sp == CONTEXT_REG(kernel, UNW_ARM_R13));
    unw_word_t r4;
    unw_save_loc_t loc;
    assert(unw_get_reg(&c, UNW_ARM_R4, &r4) == 0 && r4 == CONTEXT_REG(kernel, UNW_ARM_R4));
    assert(unw_get_save_loc(&c, UNW_ARM_R4, &loc) == 0 && loc.type == UNW_SLT_MEMORY);
    assert(loc.u.addr == (uintptr_t)&CONTEXT_REG(kernel, UNW_ARM_R4));
    if (second_signal) {
        /* A later signal CIE identifies a different interrupted frame.
           The first sigcontext's mask must not be used for it. */
        sigaddset(&((ucontext_t *)arg)->uc_sigmask, SIGWINCH);
        assert(unw_set_reg(&c, UNW_REG_IP, (uintptr_t)arm_signal_row) == 0);
    }
    if (caller)
        assert(unw_step(&c) == 1);
    if (cant || finish) {
        unw_word_t lr;
        assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == CONTEXT_REG(kernel, UNW_ARM_R14));
        assert(unw_get_reg(&c, UNW_REG_SP, &sp) == 0 && sp == CONTEXT_REG(kernel, UNW_ARM_R13));
        assert(unw_get_reg(&c, UNW_ARM_R14, &lr) == (cant ? -UNW_EBADREG : 0));
    }
    continued++;
    unw_resume(&c);
    _exit(77);
}

extern void arm_null_outer(void);
extern const char arm_after_zero[], arm_null_outer_start[], arm_null_outer_end[];
static volatile sig_atomic_t saw_null_call;
/* unw_backtrace lives in the local library, which stops at the zero PC in the pin. */

__asm__(".text\n.syntax unified\n.arm\n.balign 4\n"
        ".type arm_null_caller,%function\n"
        "arm_null_caller:\n.fnstart\n.cfi_startproc\n"
        "push {r7, lr}\n.save {r7, lr}\n.cfi_def_cfa_offset 8\n"
        ".cfi_offset 7, -8\n.cfi_offset 14, -4\n"
        "mov r3, #0\nblx r3\n"
        ".globl arm_after_zero\narm_after_zero:\n"
        "pop {r7, pc}\n.cfi_endproc\n.fnend\n"
        ".size arm_null_caller,.-arm_null_caller\n"
        ".globl arm_null_outer\n.type arm_null_outer,%function\n"
        "arm_null_outer:\n.globl arm_null_outer_start\narm_null_outer_start:\n"
        ".fnstart\n.cfi_startproc\n"
        "push {r7, lr}\n.save {r7, lr}\n.cfi_def_cfa_offset 8\n"
        ".cfi_offset 7, -8\n.cfi_offset 14, -4\n"
        "bl arm_null_caller\n"
        "pop {r7, pc}\n.cfi_endproc\n.fnend\n"
        ".globl arm_null_outer_end\narm_null_outer_end:\n"
        ".size arm_null_outer,.-arm_null_outer\n");

static void handle_null_call(int sig, siginfo_t *info, void *arg)
{
    ucontext_t *uc = arg;
    unw_context_t cap;
    unw_cursor_t c;
    unw_word_t pc = 0;
    assert(sig == SIGSEGV && info != NULL && (CONTEXT_REG(uc, UNW_ARM_R15) & ~1u) == 0);

    /* Walk 1: initialized directly from the signal ucontext. */
    assert(unw_init_local2(&c, arg, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && (pc & ~1u) == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert((pc & ~1u) == ((uintptr_t)arm_after_zero & ~1u));
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert((pc & ~1u) > (uintptr_t)arm_null_outer_start &&
           (pc & ~1u) < (uintptr_t)arm_null_outer_end);
    assert(unw_step(&c) == 1);

    /* Walk 2: crossing the signal trampoline from inside the handler. */
    assert(unw_getcontext(&cap) == 0 && unw_init_local(&c, &cap) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&c) == 0)
        assert(depth++ < 8 && unw_step(&c) == 1);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && (pc & ~1u) == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert((pc & ~1u) == ((uintptr_t)arm_after_zero & ~1u));
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert((pc & ~1u) > (uintptr_t)arm_null_outer_start &&
           (pc & ~1u) < (uintptr_t)arm_null_outer_end);
    assert(unw_step(&c) == 1);

    /* Both backtrace entry points must report the zero PC and go on. */
    if (!pinned_local) {
        void *trace[16];
        int n = unw_backtrace2(trace, 16, arg, UNW_INIT_SIGNAL_FRAME);
        assert(n > 3 && ((uintptr_t)trace[0] & ~1u) == 0);
        assert(((uintptr_t)trace[1] & ~1u) == ((uintptr_t)arm_after_zero & ~1u));
        n = unw_backtrace(trace, 16);
        int zero = 0;
        while (zero < n && ((uintptr_t)trace[zero] & ~1u) != 0) zero++;
        assert(zero + 2 < n);
        assert(((uintptr_t)trace[zero + 1] & ~1u) == ((uintptr_t)arm_after_zero & ~1u));
    }

    CONTEXT_REG(uc, UNW_ARM_R15) = CONTEXT_REG(uc, UNW_ARM_R14) & ~1u;
    if (CONTEXT_REG(uc, UNW_ARM_R14) & 1u)
        CONTEXT_CPSR(uc) |= (1u << 5);
    else
        CONTEXT_CPSR(uc) &= ~(1u << 5);
    saw_null_call = 1;
}

static void check_null_call(void)
{
    stack_t stack = {.ss_sp = alternate, .ss_size = sizeof(alternate)};
    struct sigaction act = {.sa_sigaction = handle_null_call, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    struct sigaction old;
    assert(sigaltstack(&stack, NULL) == 0);
    assert(sigemptyset(&act.sa_mask) == 0 && sigaction(SIGSEGV, &act, &old) == 0);
    arm_null_outer();
    assert(sigaction(SIGSEGV, &old, NULL) == 0 && saw_null_call == 1);
}

int main(int argc, char **argv)
{
    if (argc == 1 || strcmp(argv[1], "ordinary") == 0) {
        pinned_local = argc > 2 && strcmp(argv[2], "--pinned-local") == 0;
        ordinary(0);
        ordinary(1);
        check_saved_double();
        check_null_call();
        puts("ordinary resume");
        return 0;
    }
    second_signal = strcmp(argv[1], "second-signal") == 0;
    cant = strcmp(argv[1], "leaf-cant") == 0;
    finish = strcmp(argv[1], "leaf-finish") == 0;
    caller = cant || finish || second_signal || strcmp(argv[1], "caller") == 0 ||
             strcmp(argv[1], "caller-direct") == 0;
    walk_handler = strcmp(argv[1], "walk") == 0 || strcmp(argv[1], "caller") == 0;
    stack_t stack = {.ss_sp = alternate, .ss_size = sizeof(alternate)};
    struct sigaction action = {.sa_sigaction = handle, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigset_t mask;
    assert(sigaltstack(&stack, NULL) == 0);
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGUSR2);
    assert(sigaction(cant || finish ? SIGILL : SIGUSR1, &action, NULL) == 0);
    sigemptyset(&mask);
    sigaddset(&mask, SIGALRM);
    assert(sigprocmask(SIG_SETMASK, &mask, NULL) == 0);
    if (cant)
        arm_cantunwind();
    else if (finish)
        arm_finish();
    else if (caller)
        arm_interrupt(getpid(), SIGUSR1);
    else
        assert(kill(getpid(), SIGUSR1) == 0);
    assert(continued == 1);
    assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    /* arm-resume-mask: returning to the interrupted frame's caller
       must also remove the handler's temporary signal mask. */
    assert(!sigismember(&mask, SIGILL));
    assert(sigismember(&mask, SIGALRM) && !sigismember(&mask, SIGWINCH));
    /* With no associated Linux frame, the later signal row must
       keep the handler mask and never replay the first ucontext. */
    assert(sigismember(&mask, SIGUSR1) == second_signal);
    assert(sigismember(&mask, SIGUSR2) == second_signal);
    assert(sigaltstack(NULL, &stack) == 0 && !(stack.ss_flags & SS_ONSTACK));
    puts("signal resume");
    return 0;
}
