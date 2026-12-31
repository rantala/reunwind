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
 * - For a non-trampoline `.cfi_signal_frame` helper, unw_apply_reg_state and
 *   unw_step agree on UNW_AARCH64_PC, UNW_REG_IP and UNW_REG_SP.
 * - On Linux, unw_resume rejects synthetic signal frames with a damaged
 *   trailing record after FPSIMD or SVE.
 * --pinned expects no VG save location and skips the PROT_NONE,
 * .cfi_signal_frame, and damaged-resume checks. */

#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <libunwind.h>

#include "aarch64_context.h"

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
    assert(CONTEXT_X(&context)[UNW_AARCH64_X19] == callee_x19);
    assert(unw_init_local2(&cursor, &context, 99) == -UNW_EINVAL);
    assert(unw_init_local2(&cursor, &context, 0) == 0);
    assert(reg_equals(&cursor, UNW_REG_IP, CONTEXT_PC(&context)));

    assert(unw_init_local(&cursor, &context) == 0);
    assert(reg_equals(&cursor, UNW_REG_IP, CONTEXT_PC(&context)));
    assert(reg_equals(&cursor, UNW_AARCH64_PC, CONTEXT_PC(&context)));
    assert(reg_equals(&cursor, UNW_REG_SP, CONTEXT_SP(&context)));
    assert(reg_equals(&cursor, UNW_AARCH64_X19, callee_x19));
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_X19, &location) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(location.type == UNW_SLT_MEMORY);
    assert(location.u.addr == (unw_word_t)&CONTEXT_X(&context)[UNW_AARCH64_X19]);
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
    assert(reg_equals(&cursor, UNW_AARCH64_PC, CONTEXT_PC(&context)));
    assert(reg_equals(&cursor, UNW_REG_SP, caller_sp));
    assert(reg_equals(&cursor, UNW_AARCH64_X19, caller_x19));
    assert(reg_equals(&cursor, UNW_AARCH64_X1, CONTEXT_X(&context)[UNW_AARCH64_X1]));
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
        assert(location.u.addr == (unw_word_t)&CONTEXT_X(&context)[UNW_AARCH64_X19]);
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
    CONTEXT_PC(&context) = (unw_word_t)page;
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

static void check_resume(void)
{
    register unw_word_t x19 __asm__("x19") = caller_x19;
    register double d8 __asm__("d8") = 51.0;
    __asm__ volatile ("" : "+r"(x19), "+w"(d8));
    unw_word_t x0 = resume_caller();
    __asm__ volatile ("" : "+r"(x19), "+w"(d8));
    assert(x0 == resume_x0);
    assert(x19 == caller_x19);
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
    const unw_word_t ip = CONTEXT_PC(interrupted);
    const unw_word_t sp = CONTEXT_SP(interrupted);
    const unw_word_t x19 = CONTEXT_X(interrupted)[UNW_AARCH64_X19];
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
#ifdef __FreeBSD__
    /* The thread library calls the handler. */
    while (unw_is_signal_frame(&cursor) == 0)
        SIGNAL_CHECK(unw_step(&cursor) == 1);
#endif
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
        (unw_word_t)CONTEXT_PC(interrupted) == atomic_load_explicit(&resume_ip, memory_order_relaxed) &&
        (unw_word_t)CONTEXT_SP(interrupted) == atomic_load_explicit(&resume_sp, memory_order_relaxed) &&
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
    assert(sig == SIGSEGV && info != NULL && CONTEXT_PC(uc) == 0);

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

    CONTEXT_PC(uc) = (uintptr_t)aarch64_after_zero;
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

extern void aarch64_cfi_signal_frame_call(void (*fn)(void));

__asm__(".text\n"
        ".balign 4\n"
        ".globl aarch64_cfi_signal_frame_call\n"
        ".type aarch64_cfi_signal_frame_call,@function\n"
        "aarch64_cfi_signal_frame_call:\n"
        ".cfi_startproc\n"
        ".cfi_signal_frame\n"
        "stp x29, x30, [sp, #-16]!\n"
        ".cfi_def_cfa_offset 16\n"
        ".cfi_offset 29, -16\n"
        ".cfi_offset 30, -8\n"
        "mov x29, sp\n"
        "blr x0\n"
        "ldp x29, x30, [sp], #16\n"
        ".cfi_def_cfa_offset 0\n"
        ".cfi_restore 29\n"
        ".cfi_restore 30\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size aarch64_cfi_signal_frame_call,.-aarch64_cfi_signal_frame_call\n");

struct signal_row_capture {
    unw_word_t ip;
    unsigned char state[4096];
    int found;
};

static int capture_signal_row(void *token, void *row, size_t size,
                              unw_word_t start, unw_word_t end)
{
    struct signal_row_capture *cap = token;
    if (!cap->found && start <= cap->ip && cap->ip < end) {
        assert(size > 0 && size <= sizeof(cap->state));
        memcpy(cap->state, row, size);
        cap->found = 1;
        return 1;
    }
    return 0;
}

__attribute__((noinline)) static void check_inside_cfi_signal_frame(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor, stepped, applied;
    unw_word_t initial_pc = 0, ip = 0;
    unw_word_t step_ip = 0, step_sp = 0, step_pc = 0;
    unw_word_t app_ip = 0, app_sp = 0, app_pc = 0;
    struct signal_row_capture cap = {0};

    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_get_reg(&cursor, UNW_AARCH64_PC, &initial_pc) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_is_signal_frame(&cursor) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    cap.ip = ip - 1;
    assert(unw_reg_states_iterate(&cursor, capture_signal_row, &cap) == 1);
    assert(cap.found == 1);

    stepped = cursor;
    applied = cursor;
    assert(unw_step(&stepped) == 1);
    assert(unw_get_reg(&stepped, UNW_REG_IP, &step_ip) == 0);
    assert(unw_get_reg(&stepped, UNW_REG_SP, &step_sp) == 0);
    assert(unw_get_reg(&stepped, UNW_AARCH64_PC, &step_pc) == 0);

    assert(unw_apply_reg_state(&applied, cap.state) == 1);
    assert(unw_get_reg(&applied, UNW_REG_IP, &app_ip) == 0);
    assert(unw_get_reg(&applied, UNW_REG_SP, &app_sp) == 0);
    assert(unw_get_reg(&applied, UNW_AARCH64_PC, &app_pc) == 0);

    assert(step_ip == app_ip && step_sp == app_sp);
    assert(step_pc == initial_pc && app_pc == initial_pc);
}

static void check_cfi_signal_frame_reg_state(void)
{
    aarch64_cfi_signal_frame_call(check_inside_cfi_signal_frame);
}

#ifndef __FreeBSD__
static void check_damaged_signal_resume(void)
{
    enum {
        SIGINFO_BYTES = 128,
        UCONTEXT_GPRS_OFF = 184,
        SIGNAL_RECORDS_OFF = 176 + 288,
        FPSIMD_MAGIC_VAL = 0x46508001u,
        FPSIMD_BYTES = 528,
        SVE_MAGIC_VAL = 0x53564501u,
        SVE_VL_VAL = 16,
        SVE_BYTES = 576
    };
    _Alignas(16) unsigned char frame[SIGINFO_BYTES + SIGNAL_RECORDS_OFF + 4096];
    unsigned char *uc = frame + SIGINFO_BYTES;
    unsigned char *recs = uc + SIGNAL_RECORDS_OFF;
    uint64_t sp = 0x20000;
    uint64_t pc = (uint64_t)(uintptr_t)check_damaged_signal_resume;
    uint32_t magic, size;
    uint16_t vl = SVE_VL_VAL;
    unw_cursor_t cursor;

    for (int with_sve = 0; with_sve <= 1; ++with_sve) {
        size_t tail = FPSIMD_BYTES;
        memset(frame, 0, sizeof(frame));
        memcpy(uc + UCONTEXT_GPRS_OFF + UNW_AARCH64_SP * 8, &sp, sizeof(sp));
        memcpy(uc + UCONTEXT_GPRS_OFF + UNW_AARCH64_PC * 8, &pc, sizeof(pc));
        magic = FPSIMD_MAGIC_VAL;
        size = FPSIMD_BYTES;
        memcpy(recs, &magic, sizeof(magic));
        memcpy(recs + 4, &size, sizeof(size));
        if (with_sve) {
            magic = SVE_MAGIC_VAL;
            size = SVE_BYTES;
            memcpy(recs + tail, &magic, sizeof(magic));
            memcpy(recs + tail + 4, &size, sizeof(size));
            memcpy(recs + tail + 8, &vl, sizeof(vl));
            tail += SVE_BYTES;
        }
        magic = 0xdeadbeefu;
        size = 12;
        memcpy(recs + tail, &magic, sizeof(magic));
        memcpy(recs + tail + 4, &size, sizeof(size));

        assert(unw_init_local2(&cursor, (unw_context_t *)(void *)uc, UNW_INIT_SIGNAL_FRAME) == 0);
        assert(unw_resume(&cursor) == -UNW_EBADFRAME);
    }
}
#endif

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    check_local(pinned);
    if (!pinned)
        check_unreadable_pc();
    check_resume();
    check_signal();
    check_null_call();
    if (!pinned) {
        check_cfi_signal_frame_reg_state();
#ifndef __FreeBSD__
        check_damaged_signal_resume();
#endif
    }
    return 0;
}
