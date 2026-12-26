/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 libunwind.so on dynamic musl. The program (main) calls a shared
   library, both built from this file with -DLIBRARY for the latter. The
   library executes an undefined instruction, and the program's SIGILL handler
   runs on an alternate stack.

   - unw_init_local walks from the handler through musl's signal trampoline,
     which has no CFI, to the faulting function, its caller and main. Each
     frame has the right name. Only the trampoline and the faulting function
     count as signal frames.
   - unw_init_local2 with UNW_INIT_SIGNAL_FRAME and unw_backtrace2 report the
     same frames from the signal context.
   - unw_backtrace in the library reports the same callers.
   - The script links both files with and without .eh_frame_hdr.
   - unw_resume returns to a caller from an inner frame. */
#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

typedef int callback(void);
int library_call(callback *function);

#ifdef LIBRARY

__attribute__((noinline)) static void library_fault(void)
{
    __asm__ volatile("ud2" ::: "memory");
}

__attribute__((noinline)) int library_call(callback *function)
{
    library_fault();
    return function() + 1;
}

#else

enum { MAX_FRAMES = 32 };
static volatile sig_atomic_t handled;

static void expect_name(unw_cursor_t *cursor, const char *want)
{
    char name[64];
    unw_word_t offset;
    assert(unw_get_proc_name(cursor, name, sizeof(name), &offset) == 0);
    assert(strcmp(name, want) == 0);
}

static void handler(int sig, siginfo_t *info, void *context)
{
    (void)info;
    static const char *const names[] = {"library_fault", "library_call", "main"};
    ucontext_t *uc = context;
    unw_word_t fault = uc->uc_mcontext.gregs[REG_RIP], ip, ips[3];
    unw_context_t here;
    unw_cursor_t cursor;
    assert(sig == SIGILL);

    assert(unw_getcontext(&here) == 0 && unw_init_local(&cursor, &here) == 0);
    expect_name(&cursor, "handler");
    assert(unw_step(&cursor) > 0 && unw_is_signal_frame(&cursor) > 0);
    for (int i = 0; i < 3; i++) {
        assert(unw_step(&cursor) > 0 && unw_is_signal_frame(&cursor) == (i == 0));
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ips[i]) == 0);
        expect_name(&cursor, names[i]);
    }
    assert(ips[0] == fault);

    void *addresses[MAX_FRAMES];
    assert(unw_init_local2(&cursor, context, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_backtrace2(addresses, MAX_FRAMES, context, UNW_INIT_SIGNAL_FRAME) >= 3);
    for (int i = 0; i < 3; i++) {
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == ips[i]);
        assert((uintptr_t)addresses[i] == ip);
        expect_name(&cursor, names[i]);
        assert(i == 2 || unw_step(&cursor) > 0);
    }
    /* Skip the two bytes of UD2. */
    uc->uc_mcontext.gregs[REG_RIP] += 2;
    handled = 1;
}

/* The condition keeps the compiler from dropping the code after the call. */
__attribute__((noinline)) static void resume_in_caller(volatile int *resume)
{
    if (!*resume)
        return;
    unw_context_t context;
    unw_cursor_t cursor;
    assert(unw_getcontext(&context) == 0 && unw_init_local(&cursor, &context) == 0);
    assert(unw_step(&cursor) > 0);
    unw_resume(&cursor);
    assert(!"unw_resume returned");
}

__attribute__((noinline)) static int from_library(void)
{
    void *addresses[MAX_FRAMES];
    static const char *const names[] = {"from_library", "library_call", "main"};
    int count = unw_backtrace(addresses, MAX_FRAMES);
    assert(count >= 3);
    for (int i = 0; i < 3; i++) {
        char name[64];
        unw_word_t offset;
        assert(unw_get_proc_name_by_ip(unw_local_addr_space, (uintptr_t)addresses[i] - 1,
                                       name, sizeof(name), &offset, NULL) == 0);
        assert(strcmp(name, names[i]) == 0);
    }
    volatile int guard = 41, resume = 1;
    resume_in_caller(&resume);
    return guard;
}

int main(void)
{
    static unsigned char stack[65536];
    stack_t alternate = {.ss_sp = stack, .ss_size = sizeof(stack)};
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_ONSTACK | SA_SIGINFO};
    assert(sigaltstack(&alternate, NULL) == 0 && sigaction(SIGILL, &action, NULL) == 0);
    alarm(10);
    int result = library_call(from_library);
    assert(result == 42 && handled);
    puts("PASS: walks and resume on dynamic musl");
    return 0;
}

#endif
