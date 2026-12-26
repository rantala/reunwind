/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Oracle for scripts/diff-test.sh, built against the local libunwind.so.11 and a reference
 * library: prints unw_strerror, unw_regname and unw_is_fpreg tables and named local
 * backtraces from ordinary code and a SIGUSR1 handler, for a text comparison. */

#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <dlfcn.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "test_alloc.h"

/* Both walks use this buffer. Allocate it before installing the handler. */
static char *name;
static const size_t name_len = 128;

/* Return " lib" when ip lies outside the executable, so scripts/diff-test.sh can tell
   frames in system libraries apart without relying on libunwind. */
static const char *object_tag(unw_word_t ip) {
    Dl_info exe, frame;
    if (dladdr((void *)(uintptr_t)&object_tag, &exe) == 0 || dladdr((void *)(uintptr_t)ip, &frame) == 0) {
        return " lib";
    }
    return frame.dli_fbase == exe.dli_fbase ? "" : " lib";
}

static void dump_frames(const char *tag) {
    unw_context_t uc;
    unw_cursor_t c;
    printf("=== %s ===\n", tag);
    if (unw_getcontext(&uc) != 0 || unw_init_local(&c, &uc) != 0) {
        printf("INIT_ERROR\n");
        return;
    }

    int idx = 0;
    do {
        name[0] = 0;
        unw_word_t off = 0, ip = 0;
        int sig = unw_is_signal_frame(&c);
        int rc = unw_get_proc_name(&c, name, name_len, &off);
        unw_get_reg(&c, UNW_REG_IP, &ip);
        if (rc == 0) {
            /* Stop at main: the startup frames below it vary with the C library. */
            printf("  #%d %s+0x%lx sig=%d%s\n", idx, name, (unsigned long)off, sig, object_tag(ip));
            if (strcmp(name, "main") == 0) {
                break;
            }
        } else {
            printf("  #%d <unknown> sig=%d%s\n", idx, sig, object_tag(ip));
        }
        idx++;
    } while (unw_step(&c) > 0 && idx < 32);
}

__attribute__((noinline))
static void level3(void) {
    dump_frames("normal");
    __asm__ __volatile__("" ::: "memory");
}

__attribute__((noinline))
static void level2(void) {
    level3();
    __asm__ __volatile__("" ::: "memory");
}

__attribute__((noinline))
static void level1(void) {
    level2();
    __asm__ __volatile__("" ::: "memory");
}

static void sig_handler(int sig) {
    (void)sig;
    dump_frames("signal");
}

__attribute__((noinline))
static void trigger_sig(void) {
    kill(getpid(), SIGUSR1);
    __asm__ __volatile__("" ::: "memory");
}

int main(void) {
    printf("=== strerror ===\n");
    for (int e = -15; e <= 5; e++) {
        printf("  %d: %s\n", e, unw_strerror(e));
    }

    printf("=== regname & is_fpreg ===\n");
    for (int r = 0; r <= 34; r++) {
        printf("  %d: %s fpreg=%d\n", r, unw_regname(r), unw_is_fpreg(r));
    }

    name = test_alloc(name_len);
    level1();

    struct sigaction sa, previous;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    if (sigaction(SIGUSR1, &sa, &previous) == 0) {
        trigger_sig();
        assert(sigaction(SIGUSR1, &previous, NULL) == 0);
    }
    free(name);
    return 0;
}
