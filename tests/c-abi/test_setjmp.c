/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Non-local gotos in a program linked with libunwind-setjmp: return values,
   preserved registers, a caller that extends its frame after setjmp, signal
   masks, and jumps out of handlers on alternate stacks below and above the
   thread's stack. With -DUNWIND_LONGJMP (x86-64 musl and FreeBSD) also check that
   longjmp aborts when the frame of setjmp has returned.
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

NOINLINE static void trap(int depth)
{
    volatile char pad[32];
    if (stop) return;
    pad[depth % 32] = 0;
    if (depth) trap(depth - 1);
    else TRAP();
    sink += (unsigned)pad[0];
}

static void *jump_from_handlers(void *alternate)
{
    stack_t stack = {.ss_sp = alternate, .ss_size = STACK};
    CHECK(!sigaltstack(&stack, NULL));
    for (volatile int i = 0; i < 20; ++i) {
        int got = sigsetjmp(masked, 1);
        if (!got) trap(i);
        CHECK(got == TRAP_SIGNAL);
        /* The kernel blocked the signal for the handler. */
        sigset_t now;
        CHECK(!pthread_sigmask(SIG_SETMASK, NULL, &now) && !sigismember(&now, got));
    }
    stack.ss_flags = SS_DISABLE;
    CHECK(!sigaltstack(&stack, NULL));
    return NULL;
}

static void test_handlers(void)
{
    struct sigaction action = {.sa_handler = handler, .sa_flags = SA_ONSTACK};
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

static void test_stale_frame(void)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        const struct rlimit no_core = {0, 0};
        setrlimit(RLIMIT_CORE, &no_core);
        returned();
        longjmp(plain, 1);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
#ifdef __FreeBSD__
    if (!error_returns) {
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 4);
        error_returns = 1;
        test_stale_frame();
        return;
    }
#endif
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}
#endif

int main(void)
{
    test_values();
    CHECK(preserved(1, 2, 3, 4, 5, 6) == 1 + 4 + 9 + 20 + 35 + 66);
    CHECK(preserved_double(1, 2, 3, 4) == 1 + 4 + 9 + 20);
    extended_frame(100);
    extended_frame(5000);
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
