/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Measure seven uncached local steps on a Linux x86-64 signal stack.
 * Include the kernel signal frame, context and cursor in the release budget.
 */
#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

static unsigned char alt[256 * 1024];
static volatile sig_atomic_t steps;

__attribute__((noinline)) static void walk(void)
{
    unw_context_t context;
    unw_cursor_t cursor;
    if (unw_getcontext(&context) == 0 && unw_init_local(&cursor, &context) == 0)
        while (steps < 7 && unw_step(&cursor) > 0)
            ++steps;
}

__attribute__((noinline)) static void descend(int n)
{
    if (n == 0)
        walk();
    else
        descend(n - 1);
}

static void handler(int sig)
{
    (void)sig;
    descend(7);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_NONE) == 0);
    memset(alt, 0xa5, sizeof(alt));
    stack_t stack = {.ss_sp = alt, .ss_size = sizeof(alt)};
    struct sigaction action = {.sa_handler = handler, .sa_flags = SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    assert(sigaltstack(&stack, NULL) == 0);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);
    assert(raise(SIGUSR1) == 0);
    assert(steps == 7);
    stack.ss_flags = SS_DISABLE;
    assert(sigaltstack(&stack, NULL) == 0);
    size_t unused = 0;
    while (unused < sizeof(alt) && alt[unused] == 0xa5)
        ++unused;
    assert(unused && unused < sizeof(alt));
    size_t used = sizeof(alt) - unused;
    fprintf(stderr, "Seven uncached local steps used %zu alternate-stack bytes\n", used);
    if (strcmp(argv[1], "release") == 0)
        assert(used <= 28 * 1024);
    return 0;
}
