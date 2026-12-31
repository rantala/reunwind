/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/*
 * x86-64 local resume fixture. Build with -DUNW_LOCAL_ONLY for libunwind.so, or without for
 * libunwind-x86_64.so; both library namespaces must pass.
 *
 * unw_resume() from a signal handler into the frame the signal interrupted, or into one of
 * that frame's callers, must restore the registers and the signal mask in one step, as the
 * signal trampoline's sigreturn(2) does. Restoring the mask first, while still running on the
 * handler's stack, lets a signal that the handler kept blocked run nested inside the
 * abandoned handler.
 *
 * The SIGUSR1 handler blocks SIGUSR2 through sa_mask and queues one, then resumes. SIGUSR2
 * must interrupt exactly the resumed IP and SP, with the pre-signal mask in effect. Each case
 * runs with the handler on the thread's stack and on an alternate signal stack.
 *
 * The fixture also checks:
 * - x87 control word and MXCSR restoration through both _Ux86_64_setcontext and unw_resume;
 * - a null indirect call under SIGSEGV, where a UNW_INIT_SIGNAL_FRAME cursor steps to the
 *   return address left at RSP. A walk from inside the handler reaches it through the
 *   trampoline and the zero RIP, and unw_resume continues there (`null-call-recovery`);
 * - a chain of DWARF saves from RBX to R12 to R13 to the stack, where unw_resume must
 *   restore the three distinct values the cursor reports;
 * - immediate resume from the SIGTRAP handler's context compared with walking through the
 *   trampoline, preserving the signal mask, the interrupted leaf's red zone, carry and XMM0,
 *   plus resume of a standalone capture initialized with UNW_INIT_SIGNAL_FRAME
 *   (`direct-signal-resume`). The trampoline walk also checks the interrupted RAX slot;
 * - an unreadable saved callee register aborts unw_resume before control transfers
 *   (`x86-resume-write-error`);
 * - on Linux x86-64, single-stepping into the signal restorer so a nested SIGTRAP interrupts
 *   SIGUSR1's trampoline: both trampolines report as signal frames on the walk and on a fresh
 *   IP probe, the interrupted frame reports 1 on the walk and 0 on a fresh probe, and
 *   unw_resume unwinds out of both handlers.
 */

#define _GNU_SOURCE
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "x86_64_context.h"

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            fprintf(stderr, "%s:%d: round %d: check failed: %s\n", __FILE__, __LINE__, \
                    round_no, #cond);                                                  \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

static int round_no;
static unsigned char altstack[256 * 1024];

/* Frames to step past the interrupted one before resuming. */
static volatile int frames_past_interrupted;

/* Written by the SIGUSR1 handler. */
static volatile int usr1_runs;
static volatile int usr2_queued;
static volatile int found_interrupted_frame;
static volatile int resume_returned;
static volatile uintptr_t usr1_frame;
static volatile uintptr_t resumed_ip, resumed_sp;

/* Written by the SIGUSR2 handler. */
static volatile int usr2_runs;
static volatile uintptr_t usr2_interrupted_ip, usr2_interrupted_sp;
static volatile int usr2_mask_had_usr;

/* Written after the resumed code continues. */
static volatile int sender_continued;

static void on_usr1(int sig, siginfo_t *info, void *ctx) {
    const ucontext_t *kuc = ctx;
    const uintptr_t intr_ip = (uintptr_t)CONTEXT_REGS(kuc)[REG_RIP];
    const uintptr_t intr_sp = (uintptr_t)CONTEXT_REGS(kuc)[REG_RSP];
    unw_context_t uc;
    unw_cursor_t cursor;
    unw_word_t ip = 0, sp = 0;
    sigset_t pending;

    (void)sig;
    (void)info;
    usr1_runs++;
    usr1_frame = (uintptr_t)&uc;

    /* SIGUSR2 is in this handler's sa_mask, so it stays pending until the mask changes. */
    raise(SIGUSR2);
    usr2_queued = sigpending(&pending) == 0 && sigismember(&pending, SIGUSR2) == 1;

    if (unw_getcontext(&uc) != 0 || unw_init_local(&cursor, &uc) != 0)
        return;

    /* Step out of this handler and the signal trampoline to the interrupted frame. */
    for (int i = 0; i < 16 && unw_step(&cursor) > 0; i++) {
        if (unw_get_reg(&cursor, UNW_REG_IP, &ip) != 0 ||
            unw_get_reg(&cursor, UNW_REG_SP, &sp) != 0)
            return;
        if (ip == intr_ip && sp == intr_sp) {
            found_interrupted_frame = 1;
            break;
        }
    }
    if (!found_interrupted_frame)
        return;
    for (int i = 0; i < frames_past_interrupted; i++) {
        if (unw_step(&cursor) <= 0) {
            found_interrupted_frame = 0;
            return;
        }
    }
    if (unw_get_reg(&cursor, UNW_REG_IP, &ip) != 0 || unw_get_reg(&cursor, UNW_REG_SP, &sp) != 0)
        return;
    resumed_ip = ip;
    resumed_sp = sp;

    unw_resume(&cursor);
    resume_returned = 1;
}

static void on_usr2(int sig, siginfo_t *info, void *ctx) {
    const ucontext_t *kuc = ctx;

    (void)sig;
    (void)info;
    usr2_runs++;
    usr2_interrupted_ip = (uintptr_t)CONTEXT_REGS(kuc)[REG_RIP];
    usr2_interrupted_sp = (uintptr_t)CONTEXT_REGS(kuc)[REG_RSP];
    /* The mask to restore after this handler is the one the resumed code runs with. */
    usr2_mask_had_usr = sigismember(&kuc->uc_sigmask, SIGUSR1) == 1 ||
                        sigismember(&kuc->uc_sigmask, SIGUSR2) == 1;
}

/* The signal interrupts kill(); with frames_past_interrupted = 1, execution resumes here
 * right after the call. */
__attribute__((noinline)) static void send_usr1(void) {
    kill(getpid(), SIGUSR1);
    sender_continued++;
}

static void run_round(int frames_past, int on_altstack) {
    struct sigaction sa;
    sigset_t mask;

    round_no++;
    memset(&sa, 0, sizeof(sa));
    sa.sa_flags = SA_SIGINFO | (on_altstack ? SA_ONSTACK : 0);
    sa.sa_sigaction = on_usr1;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR2);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);

    frames_past_interrupted = frames_past;
    usr1_runs = usr2_queued = found_interrupted_frame = resume_returned = 0;
    usr2_runs = usr2_mask_had_usr = sender_continued = 0;
    resumed_ip = resumed_sp = usr1_frame = 0;
    usr2_interrupted_ip = usr2_interrupted_sp = 0;

    send_usr1();

    CHECK(usr1_runs == 1);
    CHECK(((uintptr_t)altstack <= usr1_frame &&
           usr1_frame < (uintptr_t)altstack + sizeof(altstack)) == on_altstack);
    CHECK(usr2_queued);
    CHECK(found_interrupted_frame);
    CHECK(!resume_returned);
    CHECK(sender_continued == 1);
    CHECK(usr2_runs == 1);
    if (usr2_interrupted_ip != resumed_ip || usr2_interrupted_sp != resumed_sp) {
        fprintf(stderr,
                "round %d: SIGUSR2 interrupted ip=%#lx sp=%#lx instead of the resumed frame "
                "ip=%#lx sp=%#lx (SIGUSR1 handler frame at %#lx)\n",
                round_no, (unsigned long)usr2_interrupted_ip, (unsigned long)usr2_interrupted_sp,
                (unsigned long)resumed_ip, (unsigned long)resumed_sp, (unsigned long)usr1_frame);
        exit(1);
    }
    CHECK(!usr2_mask_had_usr);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    CHECK(!sigismember(&mask, SIGUSR1) && !sigismember(&mask, SIGUSR2));
}

/* DWARF 5 §6.4 and AMD64 psABI §3.2.1. The inner frame saves RBX in
   R12, R12 in R13 and R13 on the stack. Writeback into the capture
   before evaluating the whole row would overwrite two source values. */
extern int resume_register_chain(void);
__asm__(".text\n"
        ".type resume_register_chain,@function\n"
        "resume_register_chain:\n"
        "push %rbx\n push %r12\n push %r13\n"
        "mov $21,%ebx\n mov $42,%r12d\n mov $84,%r13d\n"
        "call .Lregister_saves\n"
        "xor %eax,%eax\n"
        "cmp $21,%rbx\n jne 1f\n"
        "cmp $42,%r12\n jne 1f\n"
        "cmp $84,%r13\n jne 1f\n"
        "inc %eax\n"
        "1: pop %r13\n pop %r12\n pop %rbx\n ret\n"
        ".size resume_register_chain,.-resume_register_chain\n"
        ".Lregister_saves:\n.cfi_startproc\n"
        "push %r13\n.cfi_adjust_cfa_offset 8\n.cfi_offset %r13,-16\n"
        "mov %r12,%r13\n.cfi_register %r12,%r13\n"
        "mov %rbx,%r12\n.cfi_register %rbx,%r12\n"
        "call resume_outer_frame\n ud2\n.cfi_endproc\n");

__attribute__((used, noinline)) static void resume_outer_frame(void) {
    unw_context_t uc;
    unw_cursor_t cursor;
    unw_word_t value;
    CHECK(unw_getcontext(&uc) == 0);
    CHECK(unw_init_local(&cursor, &uc) == 0);
    CHECK(unw_step(&cursor) == 1 && unw_step(&cursor) == 1);
    CHECK(unw_get_reg(&cursor, UNW_X86_64_RBX, &value) == 0 && value == 21);
    CHECK(unw_get_reg(&cursor, UNW_X86_64_R12, &value) == 0 && value == 42);
    CHECK(unw_get_reg(&cursor, UNW_X86_64_R13, &value) == 0 && value == 84);
    unw_resume(&cursor);
    abort();
}

/* direct-signal-resume. A signal interrupted this leaf, so the kernel
   must preserve its red zone (AMD64 psABI §3.2.2), flags and SIMD state. */
extern int trap_leaf(void);
__asm__(".text\n"
        ".type trap_leaf,@function\n"
        "trap_leaf:\n.cfi_startproc\n"
        "movq $42,-8(%rsp)\n"
        "pcmpeqd %xmm0,%xmm0\n"
        "stc\n int3\n"
        "jnc 1f\n"
        "cmpq $42,-8(%rsp)\n jne 1f\n"
        "pmovmskb %xmm0,%eax\n ret\n"
        "1: xor %eax,%eax\n ret\n.cfi_endproc\n"
        ".size trap_leaf,.-trap_leaf\n");

static volatile sig_atomic_t direct;

static void on_trap(int signo, siginfo_t *info, void *ctx) {
    unw_cursor_t cursor;
    unw_context_t uc;
    (void)signo;
    (void)info;
    if (direct) {
        CHECK(unw_init_local2(&cursor, ctx, UNW_INIT_SIGNAL_FRAME) == 0);
    } else {
        CHECK(unw_getcontext(&uc) == 0 && unw_init_local(&cursor, &uc) == 0);
        CHECK(unw_step(&cursor) == 1);
#ifdef __FreeBSD__
        /* With threads, two frames of libthr call this handler. */
        for (int i = 0; i < 2 && !unw_is_signal_frame(&cursor); ++i)
            CHECK(unw_step(&cursor) == 1);
#endif
        CHECK(unw_is_signal_frame(&cursor) > 0);
        CHECK(unw_step(&cursor) == 1);
        const ucontext_t *interrupted = ctx;
        unw_save_loc_t loc;
        CHECK(unw_get_save_loc(&cursor, UNW_X86_64_RAX, &loc) == 0);
        CHECK(loc.type == UNW_SLT_MEMORY &&
              loc.u.addr == (uintptr_t)&CONTEXT_REGS(interrupted)[REG_RAX]);
    }
    __asm__ volatile ("pxor %%xmm0,%%xmm0" ::: "xmm0");
    unw_resume(&cursor);
    _exit(77);
}

static void check_signal_contexts(void) {
    struct sigaction action = {.sa_sigaction = on_trap, .sa_flags = SA_SIGINFO};
    sigset_t mask;
    sigemptyset(&action.sa_mask);
    CHECK(sigaction(SIGTRAP, &action, NULL) == 0);
    for (direct = 0; direct < 2; ++direct) {
        CHECK(trap_leaf() == 0xffff);
        CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
        CHECK(!sigismember(&mask, SIGTRAP));
    }

    /* UNW_INIT_SIGNAL_FRAME also selects an exact PC on standalone
       captures. Such a capture has no enclosing kernel frame. */
    static volatile sig_atomic_t again;
    unw_context_t uc = {0};
    unw_cursor_t cursor;
    CHECK(unw_getcontext(&uc) == 0);
    if (!again) {
        again = 1;
        CHECK(unw_init_local2(&cursor, &uc, UNW_INIT_SIGNAL_FRAME) == 0);
        unw_resume(&cursor);
        abort();
    }
}

/* x86-resume-write-error: an unreadable saved callee register aborts local
   unw_resume before transferring control. DW_CFA_expression(rbx, DW_OP_lit8)
   maps rbx's save slot to unmapped page-zero address 8. */
__attribute__((used, noinline))
static int check_unreadable_local_resume_inner(void) {
    unw_context_t uc;
    unw_cursor_t cursor;
    unw_save_loc_t loc;
    CHECK(unw_getcontext(&uc) == 0 && unw_init_local(&cursor, &uc) == 0);
    /* Step 1: inner -> unreadable_local_resume_frame.
       Step 2: unreadable_local_resume_frame -> main, applying DW_CFA_expression(rbx, 8). */
    CHECK(unw_step(&cursor) == 1);
    CHECK(unw_step(&cursor) == 1);
    CHECK(unw_get_save_loc(&cursor, UNW_X86_64_RBX, &loc) == 0);
    CHECK(loc.type == UNW_SLT_MEMORY && loc.u.addr == 8);
    return unw_resume(&cursor);
}

extern int unreadable_local_resume_frame(void);
__asm__(".text\n"
        ".type unreadable_local_resume_frame,@function\n"
        "unreadable_local_resume_frame:\n.cfi_startproc\n"
        "subq $8,%rsp\n.cfi_adjust_cfa_offset 8\n"
        ".cfi_escape 0x10, 3, 1, 0x38\n"
        "call check_unreadable_local_resume_inner\n"
        "addq $8,%rsp\n.cfi_adjust_cfa_offset -8\n"
        "ret\n.cfi_endproc\n"
        ".size unreadable_local_resume_frame,.-unreadable_local_resume_frame\n");

/* Linux x86-64 libunwind.abi exports the context restore entry point. */
extern int _Ux86_64_setcontext(unw_context_t *);
static volatile sig_atomic_t restoring;
static __attribute__((noinline)) void check_fp_controls(int resume) {
    unw_context_t uc = {0};
    unw_cursor_t cursor;
    unsigned short cw, new_cw, actual_cw;
    unsigned mxcsr, new_mxcsr, actual_mxcsr;
    /* Intel SDM Vol. 1 §§8.1.5, 10.2.3 and AMD64 psABI §3.2.1. */
    __asm__ volatile ("fnstcw %0; stmxcsr %1" : "=m"(cw), "=m"(mxcsr));
    restoring = 0;
    CHECK(unw_getcontext(&uc) == 0);
    if (!restoring) {
        CHECK(unw_init_local(&cursor, &uc) == 0);
        new_cw = cw ^ (1u << 10);
        new_mxcsr = mxcsr ^ (1u << 13);
        __asm__ volatile ("fldcw %0; ldmxcsr %1" :: "m"(new_cw), "m"(new_mxcsr));
        restoring = 1;
        if (resume)
            unw_resume(&cursor);
        else
            _Ux86_64_setcontext(&uc);
        CHECK(0);
    }
    __asm__ volatile ("fnstcw %0; stmxcsr %1" : "=m"(actual_cw), "=m"(actual_mxcsr));
    CHECK(actual_cw == cw && ((actual_mxcsr ^ mxcsr) & 0xffc0) == 0);
}

/* AMD64 psABI §3.2.2: a fault fetching the target leaves the
   return address at RSP. Use assembly to avoid a null call in C. */
extern void call_zero(void);
extern const char after_zero[];
__asm__(".text\n.type call_zero,@function\ncall_zero:\n"
        ".cfi_startproc\n"
        "xor %eax,%eax\ncall *%rax\nafter_zero:\nret\n"
        ".cfi_endproc\n"
        ".size call_zero,.-call_zero\n");

static volatile sig_atomic_t saw_zero;
static void handle_zero(int sig, siginfo_t *si, void *arg) {
    ucontext_t *uc = arg;
    unw_cursor_t cursor;
    unw_word_t ip, sp;
    CHECK(sig == SIGSEGV && si->si_addr == NULL && CONTEXT_REGS(uc)[REG_RIP] == 0);
    CHECK(unw_init_local2(&cursor, uc, UNW_INIT_SIGNAL_FRAME) == 0);
    CHECK(unw_step(&cursor) == 1);
    CHECK(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == (uintptr_t)after_zero);
    CHECK(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
    CHECK(sp == (uintptr_t)CONTEXT_REGS(uc)[REG_RSP] + sizeof(ip));

    /* null-call-recovery: a walk from inside the handler crosses the trampoline. */
    unw_context_t here;
    int depth = 0;
    CHECK(unw_getcontext(&here) == 0 && unw_init_local(&cursor, &here) == 0);
    while (unw_is_signal_frame(&cursor) == 0)
        CHECK(depth++ < 8 && unw_step(&cursor) == 1);
    CHECK(unw_step(&cursor) == 1);
    CHECK(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == 0);
    CHECK(unw_step(&cursor) == 1);
    CHECK(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == (uintptr_t)after_zero);
    void *trace[16];
    int n = unw_backtrace(trace, 16), zero = 0;
    while (zero < n && trace[zero] != NULL)
        zero++;
    CHECK(zero + 2 < n && trace[zero + 1] == (void *)after_zero);
    if (saw_zero++) {
        unw_resume(&cursor);
        CHECK(0);
    }
    CONTEXT_REGS(uc)[REG_RIP] = ip;
    CONTEXT_REGS(uc)[REG_RSP] = sp;
}

static void check_null_call(void) {
    struct sigaction action = {.sa_sigaction = handle_zero, .sa_flags = SA_SIGINFO}, old;
    sigemptyset(&action.sa_mask);
    CHECK(sigaction(SIGSEGV, &action, &old) == 0);
    call_zero();
    call_zero(); /* The second handler resumes at the caller through unw_resume. */
    CHECK(sigaction(SIGSEGV, &old, NULL) == 0);
    CHECK(saw_zero == 2);
}

#if defined(__linux__) && defined(__x86_64__)
static volatile uintptr_t nested_restorer_ip;
static volatile int nested_restorer_steps;
static volatile int nested_saw_pair;
static volatile int nested_continued;

__attribute__((noinline)) static void outer_restorer_handler(int sig) {
    (void)sig;
    nested_restorer_ip = (uintptr_t)__builtin_extract_return_addr(__builtin_return_address(0));
    nested_restorer_steps = 0;
    __asm__ volatile("pushfq\n\torq $0x100, (%%rsp)\n\tpopfq" ::: "cc", "memory");
}

static int probe_is_signal_ip(unw_context_t *here, unw_word_t ip) {
    unw_cursor_t probe;
    CHECK(unw_init_local(&probe, here) == 0);
    CHECK(unw_set_reg(&probe, UNW_REG_IP, ip) == 0);
    return unw_is_signal_frame(&probe);
}

static void on_nested_restorer_trap(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    (void)info;
    CHECK(++nested_restorer_steps < 64);
    if ((uintptr_t)CONTEXT_REGS(uc)[REG_RIP] != nested_restorer_ip) {
        CONTEXT_REGS(uc)[REG_EFL] |= 0x100;
        return;
    }
    CONTEXT_REGS(uc)[REG_EFL] &= ~(greg_t)0x100;

    unw_context_t here;
    unw_cursor_t c;
    unw_word_t ip1 = 0, ip2 = 0, ip3 = 0;
    CHECK(unw_getcontext(&here) == 0 && unw_init_local(&c, &here) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&c) == 0)
        CHECK(depth++ < 4 && unw_step(&c) == 1);
    /* Frame 1: SIGTRAP's trampoline. */
    CHECK(unw_is_signal_frame(&c) == 1);
    CHECK(unw_get_reg(&c, UNW_REG_IP, &ip1) == 0);
    CHECK(probe_is_signal_ip(&here, ip1) == 1);
    /* Frame 2: SIGUSR1's interrupted trampoline. */
    CHECK(unw_step(&c) == 1);
    CHECK(unw_is_signal_frame(&c) == 1);
    CHECK(unw_get_reg(&c, UNW_REG_IP, &ip2) == 0 && ip2 == nested_restorer_ip);
    CHECK(probe_is_signal_ip(&here, ip2) == 1);
    /* Frame 3: interrupted main-stack frame (`after_sigframe` is 1, IP probe is 0). */
    CHECK(unw_step(&c) == 1);
    CHECK(unw_is_signal_frame(&c) == 1);
    CHECK(unw_get_reg(&c, UNW_REG_IP, &ip3) == 0);
    CHECK(probe_is_signal_ip(&here, ip3) == 0);
    /* Frame 4: caller on main stack; resume out of both handlers. */
    CHECK(unw_step(&c) == 1);
    CHECK(unw_is_signal_frame(&c) == 0);
    nested_saw_pair = 1;
    unw_resume(&c);
    CHECK(0);
}

__attribute__((noinline)) static void send_nested_usr1(void) {
    kill(getpid(), SIGUSR1);
    nested_continued++;
}

static void check_nested_restorer(void) {
    struct sigaction usr1, trap, old_usr1, old_trap;
    sigset_t mask;
    stack_t ss;
    memset(&usr1, 0, sizeof(usr1));
    memset(&trap, 0, sizeof(trap));
    usr1.sa_handler = outer_restorer_handler;
    usr1.sa_flags = SA_ONSTACK;
    sigemptyset(&usr1.sa_mask);
    trap.sa_sigaction = on_nested_restorer_trap;
    trap.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&trap.sa_mask);
    CHECK(sigaction(SIGUSR1, &usr1, &old_usr1) == 0);
    CHECK(sigaction(SIGTRAP, &trap, &old_trap) == 0);
    nested_saw_pair = 0;
    nested_continued = 0;
    send_nested_usr1();
    CHECK(nested_saw_pair == 1 && nested_continued == 1 && nested_restorer_steps >= 1);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    CHECK(!sigismember(&mask, SIGUSR1) && !sigismember(&mask, SIGTRAP));
    CHECK(sigaltstack(NULL, &ss) == 0 && !(ss.ss_flags & SS_ONSTACK));
    CHECK(sigaction(SIGUSR1, &old_usr1, NULL) == 0);
    CHECK(sigaction(SIGTRAP, &old_trap, NULL) == 0);
}
#endif

int main(void) {
    check_null_call();
    check_fp_controls(0);
    check_fp_controls(1);
    check_signal_contexts();
    CHECK(unreadable_local_resume_frame() < 0);
    CHECK(resume_register_chain());
    struct sigaction sa;
    stack_t ss;

    memset(&sa, 0, sizeof(sa));
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = on_usr2;
    CHECK(sigaction(SIGUSR2, &sa, NULL) == 0);
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = altstack;
    ss.ss_size = sizeof(altstack);
    CHECK(sigaltstack(&ss, NULL) == 0);

#if defined(__linux__) && defined(__x86_64__)
    check_nested_restorer();
#endif

    for (int on_altstack = 0; on_altstack <= 1; on_altstack++) {
        run_round(0, on_altstack); /* resume the interrupted kill() */
        run_round(1, on_altstack); /* resume its caller, send_usr1() */
    }

    printf("PASS: unw_resume across a signal frame restores registers and signal mask "
           "together\n");
    return 0;
}
