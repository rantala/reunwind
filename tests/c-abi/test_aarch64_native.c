/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 cursor and resume fixture under QEMU, built for the local
 * libunwind.so.11 (UNW_LOCAL_ONLY) and the generic libunwind-aarch64.so.11.
 * - unw_init_local2 rejects unknown flags. The initial IP, PC, SP and X19
 *   match the captured context, with X19 saved in its context slot (local) or
 *   register (generic).
 * - The callee saves the caller's VG in x19 while the caller's x19 is on the
 *   stack. After a step the fixture checks the recovered X19 and VG values and
 *   VG's save location: the original x19 context slot (local) or register
 *   number (generic) (`aarch64-saved-vg`). UNW_AARCH64_PC keeps the sample.
 * - A PC on a PROT_NONE page cannot be classified as a signal frame
 *   (`aarch64-signal-read`).
 * - unw_resume into the caller installs X0 and restores x19 and the caller's
 *   saved d8 (`aarch64-fpreg-width`).
 * - A SIGUSR1 handler on an alternate stack steps through the trampoline to
 *   the interrupted IP, SP and X19 and resumes there. A SIGUSR2 raised in the
 *   handler arrives only after unw_resume restores the interrupted mask.
 * --pinned expects no VG save location and skips the PROT_NONE query. The
 * pinned generic library loses the saved d8, so that comparison checks only
 * x0, x19 and signal-frame resume. */

#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#include <libunwind.h>

/* AAPCS64 §6.1.1 makes X19 callee-saved. Give the two frames distinct values
 * so a step must recover the saved value from the caller. */
static const unw_word_t caller_x19 = 0x1929394959697989UL;
static const unw_word_t callee_x19 = 0x90a0b0c0d0e0f010UL;
static const unw_word_t resume_x0 = 0x1122334455667788UL;

static int reg_equals(unw_cursor_t *cursor, int reg, unw_word_t expected)
{
    unw_word_t value = 0;
    return unw_get_reg(cursor, reg, &value) == 0 && value == expected;
}

__attribute__((noinline))
static void check_callee(unw_word_t caller_sp, int pinned)
{
    unw_context_t context = {0};
    unw_cursor_t cursor;
    unw_word_t value;
    unw_save_loc_t location;
    register unw_word_t x19 __asm__("x19") = callee_x19;
    /* AADWARF64 §4.1 and DWARF 5 §6.4.2.3. Save the caller's VG
       (column 46) in the current x19, which itself has a stack save. */
    __asm__ volatile (".cfi_register 46, 19" : "+r"(x19));

    assert(unw_getcontext(&context) == 0);
    __asm__ volatile (".cfi_restore 46" : : "r"(x19));
    assert(context.uc_mcontext.regs[UNW_AARCH64_X19] == callee_x19);
    assert(unw_init_local2(&cursor, &context, 99) == -UNW_EINVAL);
    assert(unw_init_local2(&cursor, &context, 0) == 0);
    assert(reg_equals(&cursor, UNW_REG_IP, context.uc_mcontext.pc));

    assert(unw_init_local(&cursor, &context) == 0);
    assert(reg_equals(&cursor, UNW_REG_IP, context.uc_mcontext.pc));
    assert(reg_equals(&cursor, UNW_AARCH64_PC, context.uc_mcontext.pc));
    assert(reg_equals(&cursor, UNW_REG_SP, context.uc_mcontext.sp));
    assert(reg_equals(&cursor, UNW_AARCH64_X19, callee_x19));
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_X19, &location) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(location.type == UNW_SLT_MEMORY);
    assert(location.u.addr == (unw_word_t)&context.uc_mcontext.regs[UNW_AARCH64_X19]);
#else
    assert(location.type == UNW_SLT_REG && location.u.regnum == UNW_AARCH64_X19);
#endif
    assert(unw_get_reg(&cursor, -1, &value) == -UNW_EBADREG);
    assert(unw_is_signal_frame(&cursor) == 0);

    assert(unw_step(&cursor) == 1);
    const unw_word_t return_ip = (unw_word_t)__builtin_extract_return_addr(
        __builtin_return_address(0));
    assert(reg_equals(&cursor, UNW_REG_IP, return_ip));
    /* The separately numbered PC register still refers to the captured context. */
    assert(reg_equals(&cursor, UNW_AARCH64_PC, context.uc_mcontext.pc));
    assert(reg_equals(&cursor, UNW_REG_SP, caller_sp));
    assert(reg_equals(&cursor, UNW_AARCH64_X19, caller_x19));
    assert(reg_equals(&cursor, UNW_AARCH64_X1, context.uc_mcontext.regs[UNW_AARCH64_X1]));
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_X19, &location) == 0);
    assert(location.type == UNW_SLT_MEMORY);
    assert(*(const unw_word_t *)location.u.addr == caller_x19);
    /* aarch64-saved-vg. Resolve the save using the pre-step x19. */
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_VG, &location) == 0);
    if (pinned) {
        assert(location.type == UNW_SLT_NONE);
    } else {
        assert(reg_equals(&cursor, UNW_AARCH64_VG, callee_x19));
#ifdef UNW_LOCAL_ONLY
        assert(location.type == UNW_SLT_MEMORY);
        assert(location.u.addr == (unw_word_t)&context.uc_mcontext.regs[UNW_AARCH64_X19]);
#else
        assert(location.type == UNW_SLT_REG && location.u.regnum == UNW_AARCH64_X19);
#endif
    }
    assert(unw_get_save_loc(&cursor, UNW_REG_SP, &location) == 0);
    assert(location.type == UNW_SLT_NONE);
    assert(unw_is_signal_frame(&cursor) == 0);
}

/* aarch64-signal-read: an aligned but unreadable PC cannot be classified. */
static void check_unreadable_pc(void)
{
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    void *page = mmap(NULL, size, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    assert(page != MAP_FAILED);
    unw_context_t context = {0};
    unw_cursor_t cursor;
    assert(unw_getcontext(&context) == 0);
    context.uc_mcontext.pc = (unw_word_t)page;
    assert(unw_init_local(&cursor, &context) == 0);
    assert(unw_is_signal_frame(&cursor) == -UNW_ENOINFO);
    assert(munmap(page, size) == 0);
}

static void check_local(int pinned)
{
    unw_word_t sp;
    register unw_word_t x19 __asm__("x19") = caller_x19;
    __asm__ volatile ("mov %0, sp" : "=r"(sp), "+r"(x19));
    check_callee(sp, pinned);
    __asm__ volatile ("" : : "r"(x19));
}

__attribute__((noinline))
static unw_word_t resume_caller(void)
{
    unw_context_t context = {0};
    unw_cursor_t cursor;
    register unw_word_t x19 __asm__("x19") = callee_x19;
    register double d8 __asm__("d8") = 52.0;
    __asm__ volatile ("" : "+r"(x19), "+w"(d8));

    assert(unw_getcontext(&context) == 0);
    assert(unw_init_local(&cursor, &context) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg_equals(&cursor, UNW_AARCH64_X19, caller_x19));
    assert(unw_set_reg(&cursor, UNW_AARCH64_X0, resume_x0) == 0);
    fprintf(stderr, "unw_resume returned %d\n", unw_resume(&cursor));
    return x19 + (unw_word_t)d8;
}

static void check_resume(int check_d8)
{
    register unw_word_t x19 __asm__("x19") = caller_x19;
    register double d8 __asm__("d8") = 51.0;
    __asm__ volatile ("" : "+r"(x19), "+w"(d8));
    unw_word_t x0 = resume_caller();
    __asm__ volatile ("" : "+r"(x19), "+w"(d8));
    assert(x0 == resume_x0);
    assert(x19 == caller_x19);
    /* aarch64-fpreg-width: pinned generic resume loses this D-register save. */
    if (check_d8)
        assert(d8 == 51.0);
}

static unsigned char altstack[64 * 1024];
static volatile sig_atomic_t signal_status;
static volatile sig_atomic_t pending_signal_status;
static _Atomic unw_word_t resume_ip, resume_sp;

/* Report handler failures after returning to ordinary C code. */
#define SIGNAL_CHECK(condition)       \
    do {                              \
        if (!(condition)) {           \
            signal_status = __LINE__; \
            return;                   \
        }                             \
    } while (0)

static void handle_signal(int signo, siginfo_t *info, void *raw_context)
{
    (void)signo;
    (void)info;
    const ucontext_t *interrupted = raw_context;
    const unw_word_t ip = interrupted->uc_mcontext.pc;
    const unw_word_t sp = interrupted->uc_mcontext.sp;
    const unw_word_t x19 = interrupted->uc_mcontext.regs[UNW_AARCH64_X19];
    unw_context_t context = {0};
    unw_cursor_t cursor;
    sigset_t mask;

    SIGNAL_CHECK((unw_word_t)&context >= (unw_word_t)altstack);
    SIGNAL_CHECK((unw_word_t)&context < (unw_word_t)(altstack + sizeof(altstack)));
    SIGNAL_CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    SIGNAL_CHECK(sigismember(&mask, SIGUSR1) == 1 && sigismember(&mask, SIGUSR2) == 1);
    SIGNAL_CHECK(unw_init_local2(&cursor, raw_context, UNW_INIT_SIGNAL_FRAME) == 0);
    SIGNAL_CHECK(unw_is_signal_frame(&cursor) == 0);
    SIGNAL_CHECK(reg_equals(&cursor, UNW_REG_IP, ip));
    SIGNAL_CHECK(reg_equals(&cursor, UNW_AARCH64_PC, ip));
    SIGNAL_CHECK(reg_equals(&cursor, UNW_REG_SP, sp));
    SIGNAL_CHECK(reg_equals(&cursor, UNW_AARCH64_X19, x19));
    SIGNAL_CHECK(unw_step(&cursor) == 1);

    SIGNAL_CHECK(unw_getcontext(&context) == 0);
    SIGNAL_CHECK(unw_init_local(&cursor, &context) == 0);
    SIGNAL_CHECK(unw_is_signal_frame(&cursor) == 0);
    SIGNAL_CHECK(unw_step(&cursor) == 1);
    SIGNAL_CHECK(unw_is_signal_frame(&cursor) > 0);
    SIGNAL_CHECK(unw_step(&cursor) == 1);
    SIGNAL_CHECK(unw_is_signal_frame(&cursor) == 0);
    SIGNAL_CHECK(reg_equals(&cursor, UNW_REG_IP, ip));
    SIGNAL_CHECK(reg_equals(&cursor, UNW_AARCH64_PC, ip));
    SIGNAL_CHECK(reg_equals(&cursor, UNW_REG_SP, sp));
    SIGNAL_CHECK(reg_equals(&cursor, UNW_AARCH64_X19, x19));

    /* SIGUSR2 stays pending until unw_resume restores the interrupted mask. */
    atomic_store_explicit(&resume_ip, ip, memory_order_relaxed);
    atomic_store_explicit(&resume_sp, sp, memory_order_relaxed);
    SIGNAL_CHECK(raise(SIGUSR2) == 0);
    signal_status = 0;
    unw_resume(&cursor);
    signal_status = __LINE__;
}

static void handle_pending_signal(int signo, siginfo_t *info, void *raw_context)
{
    (void)signo;
    (void)info;
    const ucontext_t *interrupted = raw_context;

    pending_signal_status =
        interrupted->uc_mcontext.pc == atomic_load_explicit(&resume_ip, memory_order_relaxed) &&
        interrupted->uc_mcontext.sp == atomic_load_explicit(&resume_sp, memory_order_relaxed) &&
        sigismember(&interrupted->uc_sigmask, SIGUSR1) == 0 &&
        sigismember(&interrupted->uc_sigmask, SIGUSR2) == 0;
}

static void check_signal(void)
{
    stack_t stack = {.ss_sp = altstack, .ss_size = sizeof(altstack)};
    struct sigaction action = {.sa_flags = SA_SIGINFO | SA_ONSTACK,
                               .sa_sigaction = handle_signal};
    struct sigaction pending_action = {.sa_flags = SA_SIGINFO,
                                       .sa_sigaction = handle_pending_signal};
    sigset_t unblocked;
    sigset_t mask;

    assert(sigemptyset(&unblocked) == 0);
    assert(sigaddset(&unblocked, SIGUSR1) == 0);
    assert(sigaddset(&unblocked, SIGUSR2) == 0);
    assert(sigprocmask(SIG_UNBLOCK, &unblocked, NULL) == 0);
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaddset(&action.sa_mask, SIGUSR2) == 0);
    assert(sigaltstack(&stack, NULL) == 0);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);
    assert(sigemptyset(&pending_action.sa_mask) == 0);
    assert(sigaction(SIGUSR2, &pending_action, NULL) == 0);

    signal_status = -1;
    pending_signal_status = -1;
    assert(raise(SIGUSR1) == 0);
    if (signal_status != 0)
        fprintf(stderr, "AArch64 signal check failed on line %d\n", (int)signal_status);
    assert(signal_status == 0);
    assert(pending_signal_status == 1);
    assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    assert(sigismember(&mask, SIGUSR1) == 0 && sigismember(&mask, SIGUSR2) == 0);
}

extern void aarch64_null_outer(void);
extern const char aarch64_after_zero[], aarch64_null_outer_start[], aarch64_null_outer_end[];
static volatile sig_atomic_t saw_null_call;

__asm__(".text\n"
        ".balign 4\n"
        ".type aarch64_null_caller,@function\n"
        "aarch64_null_caller:\n.cfi_startproc\n"
        "stp x29, x30, [sp, #-16]!\n.cfi_def_cfa_offset 16\n"
        ".cfi_offset 29, -16\n.cfi_offset 30, -8\n"
        "mov x16, xzr\nblr x16\n"
        ".globl aarch64_after_zero\naarch64_after_zero:\n"
        "ldp x29, x30, [sp], #16\n.cfi_def_cfa_offset 0\n"
        ".cfi_restore 29\n.cfi_restore 30\nret\n.cfi_endproc\n"
        ".size aarch64_null_caller,.-aarch64_null_caller\n"
        ".globl aarch64_null_outer\n.type aarch64_null_outer,@function\n"
        "aarch64_null_outer:\n.globl aarch64_null_outer_start\naarch64_null_outer_start:\n"
        ".cfi_startproc\n"
        "stp x29, x30, [sp, #-16]!\n.cfi_def_cfa_offset 16\n"
        ".cfi_offset 29, -16\n.cfi_offset 30, -8\n"
        "bl aarch64_null_caller\n"
        "ldp x29, x30, [sp], #16\n.cfi_def_cfa_offset 0\n"
        ".cfi_restore 29\n.cfi_restore 30\nret\n.cfi_endproc\n"
        ".globl aarch64_null_outer_end\naarch64_null_outer_end:\n"
        ".size aarch64_null_outer,.-aarch64_null_outer\n");

static void handle_null_call(int sig, siginfo_t *info, void *arg)
{
    ucontext_t *uc = arg;
    unw_context_t cap;
    unw_cursor_t c;
    unw_word_t pc = 0;
    assert(sig == SIGSEGV && info != NULL && uc->uc_mcontext.pc == 0);

    /* Walk 1: initialized directly from the signal ucontext. */
    assert(unw_init_local2(&c, arg, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)aarch64_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)aarch64_null_outer_start && pc < (uintptr_t)aarch64_null_outer_end);
    assert(unw_step(&c) == 1);

    /* Walk 2: starting inside the handler and crossing the signal trampoline. */
    assert(unw_getcontext(&cap) == 0 && unw_init_local(&c, &cap) == 0);
    int depth = 0;
    while (unw_is_signal_frame(&c) == 0) {
        assert(depth++ < 8 && unw_step(&c) == 1);
    }
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc == (uintptr_t)aarch64_after_zero);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(pc > (uintptr_t)aarch64_null_outer_start && pc < (uintptr_t)aarch64_null_outer_end);
    assert(unw_step(&c) == 1);

    uc->uc_mcontext.pc = (uintptr_t)aarch64_after_zero;
    saw_null_call = 1;
}

static void check_null_call(void)
{
    struct sigaction act = {.sa_flags = SA_SIGINFO | SA_ONSTACK, .sa_sigaction = handle_null_call};
    struct sigaction old;
    assert(sigemptyset(&act.sa_mask) == 0 && sigaction(SIGSEGV, &act, &old) == 0);
    aarch64_null_outer();
    assert(sigaction(SIGSEGV, &old, NULL) == 0 && saw_null_call == 1);
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    check_local(pinned);
    if (!pinned)
        check_unreadable_pc();
    int check_d8 = 1;
#ifndef UNW_LOCAL_ONLY
    check_d8 = !pinned;
#endif
    check_resume(check_d8);
    check_signal();
    check_null_call();
    return 0;
}
