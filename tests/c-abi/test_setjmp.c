/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Non-local gotos in a program linked with libunwind-setjmp: return values,
   preserved registers, a caller that extends its frame after setjmp, also in
   a function that the compiler splits into hot and cold parts, signal masks, and jumps out of handlers on alternate stacks below and above the
   thread's stack. With -DUNWIND_LONGJMP (x86-64 musl and FreeBSD) also check that
   longjmp aborts when the frame of setjmp has returned. On Linux x86-64 also
   single-steps into the signal restorer so a nested SIGTRAP interrupts the
   outer signal trampoline (both active and stale lower-altstack cases) and
   checks that longjmp and siglongjmp abort across an untracked (CFI-less,
   frame-pointerless) intermediate frame.
   Deviation: setjmp-extended-frame. */
#define _GNU_SOURCE
/* In a handler on an alternate stack, __longjmp_chk of armhf glibc 2.39 loses
   the return value. */
#undef _FORTIFY_SOURCE
#ifndef __FreeBSD__
#include <alloca.h>
#endif
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__) && defined(__x86_64__)
#include <ucontext.h>
#endif

#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);      \
            exit(1);                                                     \
        }                                                                \
    } while (0)
#define NOINLINE __attribute__((noinline))
#if defined(__x86_64__) || defined(__i386__)
/* Interrupt code that has unwind information, unlike raise in musl. */
#define TRAP() __asm__ volatile("ud2")
#define TRAP_SIGNAL SIGILL
#elif defined(__FreeBSD__)
#define TRAP() __builtin_trap()
#if defined(__riscv) || defined(__thumb__)
#define TRAP_SIGNAL SIGILL
#else
#define TRAP_SIGNAL SIGTRAP
#endif
#else
#define TRAP() raise(SIGUSR2)
#define TRAP_SIGNAL SIGUSR2
#endif
#if defined(__x86_64__) || defined(__i386__)
/* Poison raise so x86 tests use TRAP() and cannot rely on a distro musl
   happening to keep frame pointers. */
#pragma GCC poison raise
#endif

enum { STACK = 256 * 1024 };
static jmp_buf plain;
static sigjmp_buf masked;
/* Never set. The compiler must assume that the recursive functions can return. */
static volatile int stop;
static volatile unsigned sink;

NOINLINE static void descend(int depth, int value, int underscore)
{
    volatile char pad[48];
    if (stop) return;
    pad[depth % 48] = (char)depth;
    if (depth) descend(depth - 1, value, underscore);
    if (underscore) _longjmp(plain, value);
    longjmp(plain, value);
    sink += (unsigned)pad[0];
}

static void test_values(void)
{
    static const int values[] = {0, 1, -1, 42, INT32_MIN};
    for (volatile unsigned i = 0; i < sizeof(values) / sizeof(*values); ++i)
        for (volatile int underscore = 0; underscore < 2; ++underscore) {
            int got;
            /* On FreeBSD, _longjmp needs a buffer from _setjmp except on x86-64. */
            if (underscore) got = _setjmp(plain);
            else got = setjmp(plain);
            if (!got) {
                descend((int)i * 7, values[i], underscore);
                CHECK(!"longjmp returned");
            }
            CHECK(got == (values[i] ? values[i] : 1));
        }
    /* Exercise a jmp_buf placed at an 8-byte (non-16-byte) offset. */
    struct { long tag; jmp_buf env; } offset_buf;
    offset_buf.tag = 0x55aa;
    if (!setjmp(offset_buf.env)) {
        longjmp(offset_buf.env, 7);
        CHECK(!"longjmp returned");
    }
    CHECK(offset_buf.tag == 0x55aa);
}

/* The locals do not change after setjmp, so C17 7.13.2.1p3 preserves them. */
NOINLINE static unsigned preserved(unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f)
{
    if (!setjmp(plain)) descend(9, 1, 0);
    return a + 2 * b + 3 * c + 5 * d + 7 * e + 11 * f;
}

NOINLINE static double preserved_double(double a, double b, double c, double d)
{
    if (!setjmp(plain)) descend(9, 1, 0);
    return a + 2 * b + 3 * c + 5 * d;
}

/* The stack pointer at the second call is below the one that setjmp saved. */
NOINLINE static void extended_frame(size_t size)
{
    if (setjmp(plain)) return;
    volatile char *more = alloca(size);
    more[0] = more[size - 1] = 1;
    descend(3, 1, 0);
}

__attribute__((cold, noinline)) static void unlikely(void)
{
    sink += 1;
}

/* At -O2, GCC moves the unlikely block with longjmp into split_frame.cold, which has its
   own unwind information. */
NOINLINE static int split_frame(int size)
{
    if (setjmp(plain)) return 7;
    volatile char *more = alloca((size_t)size);
    more[0] = 1;
    if (__builtin_expect(!stop, 0)) {
        unlikely();
        longjmp(plain, 1);
    }
    for (int i = 0; i < size; ++i) more[i] = (char)i;
    return more[size - 1];
}

/* The same with setjmp in the cold part and longjmp in the hot one. */
NOINLINE static int split_setjmp(int size)
{
    if (__builtin_expect(!stop, 0)) {
        unlikely();
        if (setjmp(plain)) return 7;
        unlikely();
    }
    volatile char *more = alloca((size_t)size);
    for (int i = 0; i < size; ++i) more[i] = (char)i;
    if (__builtin_expect(more[1] == 1, 1)) longjmp(plain, 1);
    return more[size - 1];
}

static sigset_t only(int sig)
{
    sigset_t set;
    sigemptyset(&set);
    if (sig) sigaddset(&set, sig);
    return set;
}

static void check_mask(int usr1, int usr2)
{
    sigset_t now;
    CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &now));
    CHECK(sigismember(&now, SIGUSR1) == usr1 && sigismember(&now, SIGUSR2) == usr2);
}

static void test_masks(void)
{
    const sigset_t one = only(SIGUSR1), two = only(SIGUSR2), none = only(0);
    for (volatile int save = 0; save < 2; ++save) {
        CHECK(!pthread_sigmask(SIG_SETMASK, &one, NULL));
        int got = sigsetjmp(masked, save);
        if (!got) {
            CHECK(!pthread_sigmask(SIG_SETMASK, &two, NULL));
            siglongjmp(masked, 0);
        }
        CHECK(got == 1);
        check_mask(save, !save);
    }
    CHECK(!pthread_sigmask(SIG_SETMASK, &one, NULL));
    if (!_setjmp(plain)) {
        CHECK(!pthread_sigmask(SIG_SETMASK, &two, NULL));
        _longjmp(plain, 1);
    }
    check_mask(0, 1);
#ifdef __FreeBSD__
    CHECK(!pthread_sigmask(SIG_SETMASK, &one, NULL));
    if (!setjmp(plain)) {
        CHECK(!pthread_sigmask(SIG_SETMASK, &two, NULL));
        longjmp(plain, 1);
    }
    check_mask(1, 0);
#endif
    CHECK(!pthread_sigmask(SIG_SETMASK, &none, NULL));
}

#if defined(__FreeBSD__) && defined(__x86_64__)
static void set_rounding(unsigned mode)
{
    unsigned short x87;
    unsigned sse;
    __asm__ volatile("fnstcw %0\n\tstmxcsr %1" : "=m"(x87), "=m"(sse));
    x87 = (unsigned short)((x87 & ~0xc00u) | mode << 10);
    sse = (sse & ~0x6000u) | mode << 13;
    __asm__ volatile("fldcw %0\n\tldmxcsr %1" : : "m"(x87), "m"(sse));
}

static void check_rounding(unsigned x87_mode, unsigned sse_mode)
{
    unsigned short x87;
    unsigned sse;
    __asm__ volatile("fnstcw %0\n\tstmxcsr %1" : "=m"(x87), "=m"(sse));
    CHECK((x87 >> 10 & 3) == x87_mode && (sse >> 13 & 3) == sse_mode);
}

/* sigsetjmp of FreeBSD does not save MXCSR. */
static void test_rounding(void)
{
    if (!setjmp(plain)) {
        set_rounding(2);
        longjmp(plain, 1);
    }
    check_rounding(0, 0);
    if (!_setjmp(plain)) {
        set_rounding(2);
        _longjmp(plain, 1);
    }
    check_rounding(0, 0);
    if (!sigsetjmp(masked, 1)) {
        set_rounding(2);
        siglongjmp(masked, 1);
    }
    check_rounding(0, 2);
    set_rounding(0);
}
#endif

static void handler(int sig)
{
    siglongjmp(masked, sig);
}

#if defined(__linux__) && defined(__x86_64__)
static volatile uintptr_t restorer_ip;
static volatile int restorer_steps;

NOINLINE static void outer_restorer_handler(int sig)
{
    (void)sig;
    restorer_ip = (uintptr_t)__builtin_extract_return_addr(__builtin_return_address(0));
    restorer_steps = 0;
    /* Enable x86-64 EFLAGS.TF (bit 8) so SIGTRAP fires returning into __restore_rt. */
    __asm__ volatile("pushfq\n\torq $0x100, (%%rsp)\n\tpopfq" ::: "cc", "memory");
}

static void nested_restorer_trap(int sig, siginfo_t *info, void *uap)
{
    ucontext_t *uc = uap;
    (void)info;
    CHECK(++restorer_steps < 64);
    if ((uintptr_t)uc->uc_mcontext.gregs[REG_RIP] != restorer_ip) {
        uc->uc_mcontext.gregs[REG_EFL] |= 0x100;
        return;
    }
    uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
    siglongjmp(masked, sig);
}

static void test_nested_restorer_active(void)
{
    /* Use TRAP() rather than raise(), which lacks unwind info in musl. */
    struct sigaction outer = {.sa_handler = outer_restorer_handler, .sa_flags = SA_ONSTACK};
    struct sigaction trap = {.sa_sigaction = nested_restorer_trap,
                             .sa_flags = SA_SIGINFO | SA_ONSTACK};
    struct sigaction old_outer, old_trap;
    sigemptyset(&outer.sa_mask);
    sigemptyset(&trap.sa_mask);
    CHECK(!sigaction(TRAP_SIGNAL, &outer, &old_outer));
    CHECK(!sigaction(SIGTRAP, &trap, &old_trap));
    int got = sigsetjmp(masked, 1);
    if (!got)
        TRAP();
    CHECK(got == SIGTRAP && restorer_steps >= 1);
    sigset_t now;
    CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &now));
    CHECK(!sigismember(&now, TRAP_SIGNAL) && !sigismember(&now, SIGTRAP));
    CHECK(!sigaction(TRAP_SIGNAL, &old_outer, NULL));
    CHECK(!sigaction(SIGTRAP, &old_trap, NULL));
}
#endif

NOINLINE static void trap(int depth)
{
    volatile char pad[32];
    if (stop) return;
    pad[depth % 32] = 0;
    if (depth) trap(depth - 1);
    else TRAP();
    sink += (unsigned)pad[0];
}

NOINLINE static void direct_trap_in_setjmp_frame(int use_alloca)
{
    int got = sigsetjmp(masked, 1);
    if (!got) {
        if (use_alloca) {
            volatile char *buf = alloca(256);
            buf[0] = 7;
            sink += (unsigned)buf[0];
        }
        TRAP();
    }
    CHECK(got == TRAP_SIGNAL);
    sigset_t now;
    CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &now) && !sigismember(&now, got));
}

static void *jump_from_handlers(void *alternate)
{
    stack_t stack = {.ss_sp = alternate, .ss_size = STACK};
    CHECK(!sigaltstack(&stack, NULL));
    direct_trap_in_setjmp_frame(0);
    direct_trap_in_setjmp_frame(1);
    for (volatile int i = 0; i < 20; ++i) {
        int got = sigsetjmp(masked, 1);
        if (!got) trap(i);
        CHECK(got == TRAP_SIGNAL);
        /* The kernel blocked the signal for the handler. */
        sigset_t now;
        CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &now) && !sigismember(&now, got));
    }
#if defined(__linux__) && defined(__x86_64__)
    test_nested_restorer_active();
#endif
    stack.ss_flags = SS_DISABLE;
    CHECK(!sigaltstack(&stack, NULL));
    return NULL;
}

static void test_handlers(void)
{
    struct sigaction action = {.sa_handler = handler, .sa_flags = SA_ONSTACK};
    CHECK(!sigaction(TRAP_SIGNAL, &action, NULL));
    /* Also test a direct trap on the ordinary thread stack (no SA_ONSTACK altstack). */
    struct sigaction plain_action = {.sa_handler = handler};
    CHECK(!sigaction(TRAP_SIGNAL, &plain_action, NULL));
    direct_trap_in_setjmp_frame(0);
    direct_trap_in_setjmp_frame(1);
    CHECK(!sigaction(TRAP_SIGNAL, &action, NULL));
    char *area = mmap(NULL, 3 * STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    for (int above = 0; above < 2; ++above) {
        pthread_attr_t attr;
        pthread_t thread;
        CHECK(!pthread_attr_init(&attr) && !pthread_attr_setstack(&attr, area + STACK, STACK));
        CHECK(!pthread_create(&thread, &attr, jump_from_handlers, area + (above ? 2 * STACK : 0)));
        CHECK(!pthread_join(thread, NULL) && !pthread_attr_destroy(&attr));
    }
    CHECK(!munmap(area, 3 * STACK));
}

#ifdef UNWIND_LONGJMP
NOINLINE static void returned(void)
{
    volatile char pad[256];
    pad[0] = 0;
    if (setjmp(plain)) _exit(3);
    sink += (unsigned)pad[0];
}

#ifdef __FreeBSD__
/* longjmp(3): replaces the version in libc. */
static int error_returns;
void longjmperror(void)
{
    if (!error_returns) _exit(4);
}
#endif

static void run_stale_case(void (*fn)(void))
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        const struct rlimit no_core = {0, 0};
        setrlimit(RLIMIT_CORE, &no_core);
        fn();
        _exit(2);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
#ifdef __FreeBSD__
    if (!error_returns) {
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 4);
        error_returns = 1;
        run_stale_case(fn);
        return;
    }
#endif
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}

static void stale_direct(void)
{
    returned();
    longjmp(plain, 1);
}

NOINLINE static void stale_sibling_inner(void)
{
    volatile char pad[512];
    pad[0] = 1;
    pad[511] = 2;
    longjmp(plain, 1);
    sink += (unsigned)pad[0];
}

static void stale_sibling(void)
{
    returned();
    stale_sibling_inner();
}

/* Writing the whole array keeps the compiler from shrinking it. */
NOINLINE static void returned_large(void)
{
    volatile char pad[256];
    for (size_t i = 0; i < sizeof(pad); ++i) pad[i] = (char)i;
    if (setjmp(plain)) _exit(3);
    sink += (unsigned)pad[1];
}

static size_t sibling_size;
NOINLINE static void stale_sized_inner(size_t size)
{
    volatile char *more = alloca(size);
    more[0] = more[size - 1] = 1;
    longjmp(plain, 1);
    sink += (unsigned)more[0];
}

static void stale_sized_sibling(void)
{
    returned_large();
    stale_sized_inner(sibling_size);
}

static void stale_handler(int sig)
{
    (void)sig;
    siglongjmp(masked, 1);
}

NOINLINE static void returned_sig(void)
{
    volatile char pad[256];
    pad[0] = 0;
    if (sigsetjmp(masked, 1)) _exit(3);
    sink += (unsigned)pad[0];
}

static void *stale_altstack_thread(void *alternate)
{
    stack_t stack = {.ss_sp = alternate, .ss_size = STACK};
    CHECK(!sigaltstack(&stack, NULL));
    struct sigaction action = {.sa_handler = stale_handler, .sa_flags = SA_ONSTACK};
    CHECK(!sigaction(TRAP_SIGNAL, &action, NULL));
    returned_sig();
    TRAP();
    return NULL;
}

static void stale_lower_altstack(void)
{
    char *area = mmap(NULL, 2 * STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    pthread_attr_t attr;
    pthread_t thread;
    /* Alternate stack at [area, area + STACK) sits below thread stack [area + STACK, area + 2*STACK). */
    CHECK(!pthread_attr_init(&attr) && !pthread_attr_setstack(&attr, area + STACK, STACK));
    CHECK(!pthread_create(&thread, &attr, stale_altstack_thread, area));
    CHECK(!pthread_join(thread, NULL));
}

#if defined(__linux__) && defined(__x86_64__)
static void *stale_nested_restorer_thread(void *alternate)
{
    stack_t stack = {.ss_sp = alternate, .ss_size = STACK};
    CHECK(!sigaltstack(&stack, NULL));
    struct sigaction outer = {.sa_handler = outer_restorer_handler, .sa_flags = SA_ONSTACK};
    struct sigaction trap = {.sa_sigaction = nested_restorer_trap,
                             .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigemptyset(&outer.sa_mask);
    sigemptyset(&trap.sa_mask);
    CHECK(!sigaction(TRAP_SIGNAL, &outer, NULL));
    CHECK(!sigaction(SIGTRAP, &trap, NULL));
    returned_sig();
    TRAP();
    return NULL;
}

static void stale_nested_restorer_lower_altstack(void)
{
    char *area = mmap(NULL, 2 * STACK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    pthread_attr_t attr;
    pthread_t thread;
    CHECK(!pthread_attr_init(&attr) && !pthread_attr_setstack(&attr, area + STACK, STACK));
    CHECK(!pthread_create(&thread, &attr, stale_nested_restorer_thread, area));
    CHECK(!pthread_join(thread, NULL));
}
#endif

#ifdef __x86_64__
/* An intermediate call frame without .eh_frame CFI and with %rbp cleared,
   matching a libc wrapper built with -fomit-frame-pointer and no unwind
   tables. Both direct longjmp and signal-handler siglongjmp must abort
   even while the setjmp caller above it is still active. */
extern void untracked_call(void (*fn)(void));
__asm__(".pushsection .text\n"
        ".globl untracked_call\n"
        ".hidden untracked_call\n"
        ".type untracked_call,@function\n"
        "untracked_call:\n"
        "push %rbp\n"
        "xor %ebp,%ebp\n"
        "sub $16,%rsp\n"
        "call *%rdi\n"
        "add $16,%rsp\n"
        "pop %rbp\n"
        "ret\n"
        ".size untracked_call,.-untracked_call\n"
        ".popsection\n");

NOINLINE static void untracked_longjmp_leaf(void)
{
    volatile char pad[16];
    pad[0] = 1;
    longjmp(plain, 1);
    sink += (unsigned)pad[0];
}

static void stale_untracked_direct(void)
{
    if (setjmp(plain)) _exit(3);
    untracked_call(untracked_longjmp_leaf);
}

NOINLINE static void untracked_trap_leaf(void)
{
    volatile char pad[16];
    pad[0] = 1;
    TRAP();
    sink += (unsigned)pad[0];
}

static void stale_untracked_signal(void)
{
    struct sigaction action = {.sa_handler = stale_handler};
    CHECK(!sigaction(TRAP_SIGNAL, &action, NULL));
    if (sigsetjmp(masked, 1)) _exit(3);
    untracked_call(untracked_trap_leaf);
}
#endif

static void test_stale_frame(void)
{
    run_stale_case(stale_direct);
    run_stale_case(stale_sibling);
    /* The frame of the sibling is first smaller than that of returned_large, then equal, then
       larger. */
    for (sibling_size = 16; sibling_size <= 512; sibling_size += 16) run_stale_case(stale_sized_sibling);
    run_stale_case(stale_lower_altstack);
#if defined(__linux__) && defined(__x86_64__)
    run_stale_case(stale_nested_restorer_lower_altstack);
#endif
#ifdef __x86_64__
    run_stale_case(stale_untracked_direct);
    run_stale_case(stale_untracked_signal);
#endif
}
#endif

int main(void)
{
    test_values();
    CHECK(preserved(1, 2, 3, 4, 5, 6) == 1 + 4 + 9 + 20 + 35 + 66);
    CHECK(preserved_double(1, 2, 3, 4) == 1 + 4 + 9 + 20);
    extended_frame(100);
    extended_frame(5000);
    CHECK(split_frame(5000) == 7);
    CHECK(split_setjmp(5000) == 7);
    test_masks();
#if defined(__FreeBSD__) && defined(__x86_64__)
    test_rounding();
#endif
    test_handlers();
#ifdef UNWIND_LONGJMP
    test_stale_frame();
#endif
    puts("PASS: setjmp and longjmp");
    return 0;
}
