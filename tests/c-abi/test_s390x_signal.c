/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native s390x signal fixture for both library namespaces: walk a live Linux signal
 * frame and resume with the interrupted signal mask. The SIGUSR1 handler runs on an
 * alternate stack and edits r1, r2, f2 and the PC before resuming.
 * - Immediate resume from the handler's context is compared with walking through the
 *   trampoline (`direct-signal-resume`). Each resume must restore r0, r1, r2, f2, the
 *   signal mask and the alternate stack.
 * - A standalone unw_getcontext capture initialized with UNW_INIT_SIGNAL_FRAME resumes
 *   at its capture point.
 * Any argument, such as `--pinned`, skips both direct resumes because the pin only
 * restores the walked frame. */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#define STR_(x) #x
#define STR(x) STR_(x)
struct result { unsigned long r2, r0; double f2; unsigned long r1; };
extern void interrupt_frame(struct result *, long, int);
extern char stopped[], resumed[];
static volatile sig_atomic_t direct;
static unsigned char stack[256 * 1024] __attribute__((aligned(8)));

/* ELF ABI §1.2.1: r5 and f2 are volatile. The Linux s390 syscall ABI
 * uses r1 for the call number, r2/r3 for the tid and signal. */
__asm__(".text\n"
        ".type interrupt_frame,@function\n"
        "interrupt_frame:\n.cfi_startproc\n"
        "lgr %r5,%r2\n"
        "lgr %r2,%r3\n"
        "lgr %r3,%r4\n"
        "lghi %r0,42\n"
        "lghi %r1," STR(__NR_tkill) "\n"
        "svc 0\n"
        ".globl stopped\nstopped: .short 0\n"
        ".globl resumed\nresumed: stg %r2,0(%r5)\n"
        "stg %r0,8(%r5)\n"
        "std %f2,16(%r5)\n"
        "stg %r1,24(%r5)\n"
        "br %r14\n.cfi_endproc\n"
        ".size interrupt_frame,.-interrupt_frame\n");

static void handler(int sig, siginfo_t *info, void *ucontext)
{
    assert(sig == SIGUSR1 && info != NULL);
    unw_context_t captured;
    unw_cursor_t c;
    unw_word_t pc = 0;
    assert(unw_init_local2(&c, ucontext, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == (uintptr_t)stopped);
    if (!direct) {
        assert(unw_getcontext(&captured) == 0 && unw_init_local(&c, &captured) == 0);
        int depth = 0;
        while (unw_is_signal_frame(&c) == 0) {
            assert(depth++ < 8 && unw_step(&c) == 1);
        }
        assert(unw_is_signal_frame(&c) == 2);
        assert(unw_step(&c) == 1);
        assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == (uintptr_t)stopped);
    }
    assert(unw_set_reg(&c, UNW_S390X_R1, 0x1234) == 0);
    assert(unw_set_reg(&c, UNW_S390X_R2, 0xabcd) == 0);
    assert(unw_set_fpreg(&c, UNW_S390X_F2, -6.25) == 0);
    assert(unw_set_reg(&c, UNW_REG_IP, (uintptr_t)resumed) == 0);
    assert(sigaddset(&((ucontext_t *)ucontext)->uc_sigmask, SIGUSR2) == 0);
    unw_resume(&c);
    _exit(1);
}

extern void s390_null_outer(void);
extern const char s390_after_zero[], s390_null_outer_start[], s390_null_outer_end[];
static volatile sig_atomic_t saw_null_call;

/* z/Architecture Principles of Operation: basr %r14, %r0 does not branch;
 * load zero into %r1 so basr branches to address 0 and saves the return PC. */
__asm__(".text\n"
        ".type s390_null_caller,@function\n"
        "s390_null_caller:\n.cfi_startproc\n"
        "stmg %r14,%r15,112(%r15)\n"
        "lay %r15,-160(%r15)\n.cfi_def_cfa_offset 320\n"
        ".cfi_offset 14,-48\n.cfi_offset 15,-40\n"
        "lghi %r1,0\nbasr %r14,%r1\n"
        ".globl s390_after_zero\ns390_after_zero:\n"
        "lmg %r14,%r15,272(%r15)\n.cfi_def_cfa_offset 160\n"
        ".cfi_restore 14\n.cfi_restore 15\nbr %r14\n.cfi_endproc\n"
        ".size s390_null_caller,.-s390_null_caller\n"
        ".globl s390_null_outer\n.type s390_null_outer,@function\n"
        "s390_null_outer:\n.globl s390_null_outer_start\ns390_null_outer_start:\n"
        ".cfi_startproc\n"
        "stmg %r14,%r15,112(%r15)\n"
        "lay %r15,-160(%r15)\n.cfi_def_cfa_offset 320\n"
        ".cfi_offset 14,-48\n.cfi_offset 15,-40\n"
        "brasl %r14,s390_null_caller\n"
        "lmg %r14,%r15,272(%r15)\n.cfi_def_cfa_offset 160\n"
        ".cfi_restore 14\n.cfi_restore 15\nbr %r14\n.cfi_endproc\n"
        ".globl s390_null_outer_end\ns390_null_outer_end:\n"
        ".size s390_null_outer,.-s390_null_outer\n");

static void handle_null_call(int sig, siginfo_t *info, void *arg)
{
    ucontext_t *uc = arg;
    unw_context_t cap;
    unw_cursor_t c;
    unw_word_t pc = 0;
    assert(sig == SIGSEGV && info != NULL && uc->uc_mcontext.psw.addr == 0);

    assert(unw_init_local2(&c, uc, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)s390_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)s390_null_outer_start && pc < (uintptr_t)s390_null_outer_end);
    assert(unw_step(&c) == 1);

    assert(unw_getcontext(&cap) == 0 && unw_init_local(&c, &cap) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&c) == 0)
        assert(depth++ < 8 && unw_step(&c) == 1);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)s390_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)s390_null_outer_start && pc < (uintptr_t)s390_null_outer_end);
    assert(unw_step(&c) == 1);

    uc->uc_mcontext.psw.addr = (uintptr_t)s390_after_zero;
    saw_null_call = 1;
}

static void check_null_call(void)
{
    struct sigaction act = {.sa_sigaction = handle_null_call, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    struct sigaction old;
    assert(sigemptyset(&act.sa_mask) == 0 && sigaction(SIGSEGV, &act, &old) == 0);
    s390_null_outer();
    assert(sigaction(SIGSEGV, &old, NULL) == 0 && saw_null_call == 1);
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc == 1) {
        /* Exact PC selection alone does not establish a kernel frame. */
        static volatile sig_atomic_t again;
        unw_context_t captured = {0};
        unw_cursor_t c;
        assert(unw_getcontext(&captured) == 0);
        if (!again) {
            again = 1;
            assert(unw_init_local2(&c, &captured, UNW_INIT_SIGNAL_FRAME) == 0);
            unw_resume(&c);
            return 1;
        }
    }
    stack_t alt = {.ss_sp = stack, .ss_size = sizeof stack};
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    assert(sigaltstack(&alt, NULL) == 0);
    assert(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGUSR1, &action, NULL) == 0);
    if (argc == 1)
        check_null_call();
    sigset_t mask;
    assert(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGUSR2) == 0);
    /* direct-signal-resume. The pin only restores the walked frame. */
    for (direct = 0; direct < (argc == 1 ? 2 : 1); ++direct) {
        assert(sigprocmask(SIG_UNBLOCK, &mask, NULL) == 0);
        struct result r = {0};
        interrupt_frame(&r, syscall(SYS_gettid), SIGUSR1);
        assert(r.r2 == 0xabcd && r.r0 == 42 && r.r1 == 0x1234 && r.f2 == -6.25);
        assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
        assert(sigismember(&mask, SIGUSR1) == 0 && sigismember(&mask, SIGUSR2) == 1);
        assert(sigaltstack(NULL, &alt) == 0 && !(alt.ss_flags & SS_ONSTACK));
    }
    puts("signal registers, mask and alternate stack restored");
    return 0;
}
