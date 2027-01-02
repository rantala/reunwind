/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 backtrace fixture for the local libunwind.so.11 under QEMU,
 * also linked statically with GCC's ASan runtime by verify-aarch64-asan.sh.
 * - backtrace resolves to the same symbol as unw_backtrace (weak alias).
 * - Implicit context: unw_backtrace, backtrace and unw_backtrace2(NULL) called
 *   through a BLR whose return address ends the caller's FDE report the
 *   expected return addresses. unw_backtrace2 ignores flags without a context,
 *   reports itself first, and never writes past one- and three-slot buffers.
 * - Explicit context: the first frame is the context PC. Invalid flags, a zero
 *   size and a negative unw_backtrace size return 0 without writing. A zeroed
 *   context still contributes its initial IP.
 * - Signal context: UNW_INIT_SIGNAL_FRAME starts at the interrupted PC.
 * With --dump it prints frame addresses relative to their ELF objects so
 * verify-aarch64-native.sh can diff them against libunwind. */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNW_LOCAL_ONLY
#include <libunwind.h>

#include "aarch64_context.h"
#include "asan.h"

/* AAPCS64 §6.5: BLR places its exact continuation in X30. End
 * the FDE at that address so finding the caller's row requires looking
 * inside the call instruction. X29 still belongs to the outer frame. */
int capture_call(void **buffer, int size, unw_context_t *context, int flags,
                 void (*capture)(void), void **expected);

__asm__(
    ".pushsection .text\n"
    ".type capture_call, %function\n"
    "capture_call:\n"
    ".cfi_startproc\n"
    "adr x9, .Lcapture_return\n"
    "stp x9, x30, [x5]\n"
    "str x30, [sp, #-16]!\n"
    ".cfi_def_cfa_offset 16\n"
    ".cfi_offset x30, -16\n"
    "blr x4\n"
    ".cfi_endproc\n"
    ".Lcapture_return:\n"
    "ldr x30, [sp], #16\n"
    "ret\n"
    ".size capture_call, .-capture_call\n"
    ".popsection\n");

static int dump_trace;

static void print_frames(const char *scenario, void *const *frames, int count,
                         const char *entry)
{
    if (!dump_trace)
        return;
    fputs(scenario, stdout);
    if (entry != NULL)
        printf(" %s", entry);
    for (int i = 0; i < count; ++i) {
        if (frames[i] == NULL) {
            fputs(" null", stdout);
            continue;
        }
        Dl_info info;
        assert(dladdr(frames[i], &info) != 0);
        const char *name = strrchr(info.dli_fname, '/');
        printf(" %s+%#" PRIxPTR, name != NULL ? name + 1 : info.dli_fname,
               (uintptr_t)frames[i] - (uintptr_t)info.dli_fbase);
    }
    putchar('\n');
}

static void check_implicit_context(void)
{
    void **buffer = calloc(4, sizeof(*buffer));
    assert(buffer);
    void *expected[2];
    void *const sentinel = &buffer[3];
    Dl_info entry, first;
    buffer[3] = sentinel;

    assert(dladdr((void *)(uintptr_t)unw_backtrace, &entry) != 0);
    assert(dladdr((void *)(uintptr_t)backtrace, &first) != 0);
    assert(first.dli_saddr != NULL && first.dli_saddr == entry.dli_saddr);

    poison_region(buffer + 2, 2 * sizeof(*buffer));
    assert(capture_call(buffer, 2, NULL, 0,
                        (void (*)(void))unw_backtrace, expected) == 2);
    unpoison_region(buffer + 2, 2 * sizeof(*buffer));
    assert(buffer[0] == expected[0]);
    assert(buffer[1] == expected[1]);
    assert(buffer[2] == NULL && buffer[3] == sentinel);
    print_frames("unw_backtrace", buffer, 2, NULL);

    poison_region(buffer + 2, 2 * sizeof(*buffer));
    assert(capture_call(buffer, 2, NULL, 0,
                        (void (*)(void))backtrace, expected) == 2);
    unpoison_region(buffer + 2, 2 * sizeof(*buffer));
    assert(buffer[0] == expected[0]);
    assert(buffer[1] == expected[1]);
    print_frames("backtrace", buffer, 2, NULL);

    poison_region(buffer + 3, sizeof(*buffer));
    assert(capture_call(buffer, 3, NULL, 99,
                        (void (*)(void))unw_backtrace2, expected) == 3);
    unpoison_region(buffer + 3, sizeof(*buffer));
    assert(dladdr((void *)(uintptr_t)unw_backtrace2, &entry) != 0);
    assert(dladdr(buffer[0], &first) != 0);
    assert(first.dli_saddr != NULL && first.dli_saddr == entry.dli_saddr);
    assert(buffer[1] == expected[0]);
    assert(buffer[2] == expected[1]);
    assert(buffer[3] == sentinel);
    print_frames("unw_backtrace2(null)", buffer + 1, 2, "unw_backtrace2");

    void *first_pc = buffer[0];
    buffer[1] = sentinel;
    poison_region(buffer + 1, 3 * sizeof(*buffer));
    assert(capture_call(buffer, 1, NULL, 0,
                        (void (*)(void))unw_backtrace2, expected) == 1);
    unpoison_region(buffer + 1, 3 * sizeof(*buffer));
    assert(buffer[0] == first_pc);
    assert(buffer[1] == sentinel);
    free(buffer);
}

__attribute__((noinline))
static void check_explicit_context(void)
{
    void **buffer = calloc(4, sizeof(*buffer));
    assert(buffer);
    unw_context_t context = {0};
    assert(unw_getcontext(&context) == 0);

    poison_region(buffer + 2, 2 * sizeof(*buffer));
    assert(unw_backtrace2(buffer, 2, &context, 0) == 2);
    unpoison_region(buffer + 2, 2 * sizeof(*buffer));
    assert(buffer[0] == (void *)(uintptr_t)CONTEXT_PC(&context));
    assert(buffer[1] == __builtin_extract_return_addr(__builtin_return_address(0)));
    assert(buffer[2] == NULL);
    print_frames("unw_backtrace2(context)", buffer, 2, NULL);

    assert(unw_backtrace2(buffer, 4, &context, 99) == 0);
    assert(buffer[0] == (void *)(uintptr_t)CONTEXT_PC(&context));
    poison_region(buffer, 4 * sizeof(*buffer));
    assert(unw_backtrace2(buffer, 0, &context, 0) == 0);
    assert(unw_backtrace(buffer, -1) == 0);
    unpoison_region(buffer, 4 * sizeof(*buffer));

    /* A stopped cursor still contributes its initial context IP. */
    unw_context_t stopped = {0};
    assert(unw_backtrace2(buffer, 4, &stopped, 0) == 1);
    assert(buffer[0] == NULL);
    assert(buffer[1] == __builtin_extract_return_addr(__builtin_return_address(0)));
    print_frames("unw_backtrace2(stopped)", buffer, 1, NULL);
    free(buffer);
}

static volatile sig_atomic_t signal_ok;
static void **signal_frames;
static void *signal_bt_ref[16];
static int signal_bt_ref_n;
static int signal_bt_warm;

__attribute__((noinline))
static int capture_bt(void **frames, int max_frames)
{
    return unw_backtrace(frames, max_frames);
}

static void check_signal_context(int signal, siginfo_t *info, void *raw_context)
{
    (void)signal;
    (void)info;
    const ucontext_t *context = raw_context;
    signal_ok = unw_backtrace2(signal_frames, 2, raw_context, UNW_INIT_SIGNAL_FRAME) == 2 &&
                signal_frames[0] == (void *)(uintptr_t)CONTEXT_PC(context) &&
                signal_frames[1] != NULL;
    void *frames[16];
    int n = capture_bt(frames, 16);
    if (!signal_bt_warm) {
        signal_bt_ref_n = n;
        if (n >= 2)
            memcpy(signal_bt_ref, frames, (size_t)n * sizeof(void *));
        signal_ok = signal_ok && n >= 2;
    } else {
        signal_ok = signal_ok && n == signal_bt_ref_n &&
                    memcmp(frames, signal_bt_ref, (size_t)n * sizeof(void *)) == 0;
    }
}

__attribute__((noinline))
static void check_cache_parity(void)
{
    static const struct {
        unw_caching_policy_t policy;
        int flush;
    } cases[] = {
        {UNW_CACHE_NONE, 0},
        {UNW_CACHE_GLOBAL, 1},
        {UNW_CACHE_GLOBAL, 0},
        {UNW_CACHE_PER_THREAD, 1},
        {UNW_CACHE_PER_THREAD, 0},
    };
    void *ref[16], *got[16];
    int ref_n = 0;
    /* Prevent loop unrolling from splitting capture_bt into distinct return addresses. */
    for (volatile size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        assert(unw_set_caching_policy(unw_local_addr_space, cases[i].policy) == 0);
        if (cases[i].flush)
            unw_flush_cache(unw_local_addr_space, 0, 0);
        int n = capture_bt(got, 16);
        assert(n >= 2);
        if (i == 0) {
            ref_n = n;
            memcpy(ref, got, (size_t)n * sizeof(void *));
        } else {
            assert(n == ref_n);
            assert(memcmp(got, ref, (size_t)ref_n * sizeof(void *)) == 0);
        }
    }
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
}

int main(int argc, char **argv)
{
    dump_trace = argc == 2 && strcmp(argv[1], "--dump") == 0;
    check_implicit_context();
    check_explicit_context();
    check_cache_parity();

    signal_frames = calloc(3, sizeof(*signal_frames));
    assert(signal_frames);
    struct sigaction previous;
    struct sigaction action = {.sa_sigaction = check_signal_context, .sa_flags = SA_SIGINFO};
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaction(SIGUSR1, &action, &previous) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    /* Prevent loop unrolling from giving raise(SIGUSR1) distinct return addresses. */
    for (volatile int w = 0; w < 2; w++) {
        signal_bt_warm = w;
        signal_ok = 0;
        poison_region(signal_frames + 2, sizeof(*signal_frames));
        assert(raise(SIGUSR1) == 0);
        unpoison_region(signal_frames + 2, sizeof(*signal_frames));
        assert(signal_ok && signal_frames[2] == NULL);
    }
    assert(sigaction(SIGUSR1, &previous, NULL) == 0);
    print_frames("unw_backtrace2(signal)", signal_frames, 2, NULL);
    free(signal_frames);
    return 0;
}
