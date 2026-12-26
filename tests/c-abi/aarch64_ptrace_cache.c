/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */
/* PTRACE_REGSET_EXPERIMENT for test_ptrace.c (AArch64 baseline, --regsets).
   Times walks of the same stopped thread with pinned register access and with
   a cold, lazily cached NT_PRSTATUS and NT_ARM_PAC_MASK snapshot. */
#define _GNU_SOURCE
#include <asm/ptrace.h>
#include <assert.h>
#include <elf.h>
#include <libunwind-ptrace.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <time.h>

void check_ptrace_walk(unw_addr_space_t, void *, unw_cursor_t *, int);
static pid_t tid;
static struct user_pt_regs gprs;
static struct user_pac_mask pac;
static int have_gprs, tried_pac;

/* Linux arm64 UAPI asm/ptrace.h defines both NT_PRSTATUS and
   NT_ARM_PAC_MASK layouts. This fixture owns one stopped thread. */
static int fetch(int note, void *buf, size_t size)
{
    struct iovec io = {buf, size};
    return ptrace(PTRACE_GETREGSET, tid, (void *)(uintptr_t)note, &io) == 0 &&
           io.iov_len == size;
}

static int cached_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *val,
                      int write, void *ui)
{
    if (write || reg < UNW_AARCH64_X0 || reg > UNW_AARCH64_PC) {
        have_gprs = 0;
        return _UPT_access_reg(as, reg, val, write, ui);
    }
    if (!have_gprs && !(have_gprs = fetch(NT_PRSTATUS, &gprs, sizeof(gprs))))
        return _UPT_access_reg(as, reg, val, 0, ui);
    *val = reg == UNW_AARCH64_PC ? gprs.pc :
           reg == UNW_AARCH64_SP ? gprs.sp : gprs.regs[reg];
    return 0;
}

static unw_word_t cached_mask(unw_addr_space_t as, void *ui)
{
    (void)as;
    (void)ui;
    if (!tried_pac) {
        if (!fetch(NT_ARM_PAC_MASK, &pac, sizeof(pac)))
            pac.insn_mask = 0;
        tried_pac = 1;
    }
    return pac.insn_mask;
}

static uint64_t ns(void)
{
    struct timespec t;
    assert(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

void compare_regsets(pid_t child)
{
    tid = child;
    unw_accessors_t acc = _UPT_accessors;
    acc.access_reg = cached_reg;
    acc.ptrauth_insn_mask = cached_mask;
    unw_addr_space_t spaces[] = {unw_create_addr_space(&_UPT_accessors, 0),
                                 unw_create_addr_space(&acc, 0)};
    void *handles[] = {_UPT_create(child), _UPT_create(child)};
    for (int i = 0; i < 2; ++i)
        assert(handles[i] && spaces[i] && unw_set_caching_policy(spaces[i], UNW_CACHE_NONE) == 0);
    int trace = getenv("PTRACE_REGSET_TRACE") != NULL;
    int pairs = trace ? 1 : 100;
    uint64_t elapsed[2] = {0, 0};
    for (int p = 0; p < pairs; ++p) {
        for (int j = 0; j < 2; ++j) {
            int i = (p + j) % 2;
            if (trace)
                fprintf(stderr, "BEGIN %s walk\n", i ? "cached" : "pinned");
            unw_cursor_t cursor;
            uint64_t start = ns();
            /* Measure the first walk of each stop, including both lazy fetches. */
            have_gprs = tried_pac = 0;
            check_ptrace_walk(spaces[i], handles[i], &cursor, 0);
            elapsed[i] += ns() - start;
        }
    }
    if (trace)
        fputs("END walks\n", stderr);
    else
        printf("mean ns/walk over %d pairs: pinned=%lu cached=%lu\n", pairs,
               (unsigned long)(elapsed[0] / pairs), (unsigned long)(elapsed[1] / pairs));
    have_gprs = tried_pac = 0;
    for (int i = 0; i < 2; ++i) {
        unw_destroy_addr_space(spaces[i]);
        _UPT_destroy(handles[i]);
    }
}
