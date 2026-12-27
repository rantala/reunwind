/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 SIMD and FP register fixture under QEMU, built for the local
   libunwind.so.11 (UNW_LOCAL_ONLY) and the generic libunwind-aarch64.so.11.
   - X0 and -1 are rejected as FP registers. After a step, V8 and V9 read the
     caller's 8-byte D8 and D9 spills with a zero upper half, and a V8 write
     reaches the caller's d8 while d9 is preserved (`aarch64-fpreg-width`).
   - In captured and signal-frame contexts, all of V0-V31 accept distinct
     binary128 writes without overwriting their neighbours
     (`aarch64-fpreg-width`).
   - After X30 and X19 move to D0 and D1 (.cfi_register), a BRK handler must
     recover both in each C namespace (`aarch64-simd-sources`).
   --pinned skips the rejection and D-spill checks. It expects the pin's
   aliased neighbouring vectors, X19 read as zero from V0's high lane (local)
   and -UNW_EBADREG from the generic step. */

#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <libunwind.h>

#include "aarch64_context.h"

/* Keep both halves nonzero to exercise AAPCS64 §6.8.2 (quad precision in q0). */
static unw_fpreg_t pattern(unsigned n)
{
    uint64_t bits[] = {0x123456789abc0000ULL + n, 0x4000123456780000ULL + n};
    unw_fpreg_t value;
    _Static_assert(sizeof(bits) == sizeof(value), "AArch64 binary128");
    memcpy(&value, bits, sizeof(value));
    return value;
}

static int pinned;

static void check_context(unw_cursor_t *cursor)
{
    unw_fpreg_t value;
    for (int i = 0; i < 32; ++i) {
        assert(unw_set_fpreg(cursor, UNW_AARCH64_V0 + i, pattern(i)) == 0);
        assert(unw_get_fpreg(cursor, UNW_AARCH64_V0 + i, &value) == 0);
        assert(value == pattern(i));
    }
    /* aarch64-fpreg-width: the pinned context aliases neighboring vectors. */
    for (int i = 0; i < 31; ++i) {
        assert(unw_get_fpreg(cursor, UNW_AARCH64_V0 + i, &value) == 0);
        assert((value == pattern(i)) == !pinned);
    }
}

/* AAPCS64 §6.1 and AADWARF64 §4.1: keep both X30 and X19 only in
   D registers across the trap. X2 and X3 supply independent expectations. */
extern void simd_sources(void);
__asm__(".text\n"
        ".type simd_sources,%function\n"
        "simd_sources:\n"
        ".cfi_startproc\n"
        "mov x2, x30\n"
        "mov x3, x19\n"
        "fmov d0, x30\n"
        "fmov d1, x19\n"
        ".cfi_register 30, 64\n"
        ".cfi_register 19, 65\n"
        "mov x30, xzr\n"
        "mov x19, xzr\n"
        "brk #0\n"
        "fmov x19, d1\n"
        "fmov x30, d0\n"
        ".cfi_restore 19\n"
        ".cfi_restore 30\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size simd_sources,.-simd_sources\n");

static void handler(int sig, siginfo_t *info, void *raw)
{
    (void)info;
    unw_cursor_t cursor;
    /* Use a copy so testing the reference's overlapping slots is harmless. */
    ucontext_t ctx = *(ucontext_t *)raw;
    assert(unw_init_local2(&cursor, (unw_context_t *)&ctx, UNW_INIT_SIGNAL_FRAME) == 0);
    if (sig == SIGTRAP) {
        unw_word_t word;
        assert(CONTEXT_X(&ctx)[30] == 0 && CONTEXT_X(&ctx)[19] == 0);
        CONTEXT_PC((ucontext_t *)raw) += 4; /* A64 BRK instruction */
#ifndef UNW_LOCAL_ONLY
        /* aarch64-simd-sources: the pinned generic library rejects V0. */
        if (pinned) {
            assert(unw_step(&cursor) == -UNW_EBADREG);
            return;
        }
#endif
        assert(unw_step(&cursor) == 1);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &word) == 0 && word == CONTEXT_X(&ctx)[2]);
        assert(unw_get_reg(&cursor, UNW_AARCH64_X19, &word) == 0);
        /* aarch64-fpreg-width: the pinned D1 slot reads V0’s high lane. */
        assert(word == (pinned ? 0 : CONTEXT_X(&ctx)[3]));
        return;
    }
    check_context(&cursor);
}

__attribute__((noinline)) static void check_saved(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    unw_fpreg_t value;
    /* AAPCS64 §6.1.2: force this frame to spill the caller's d8 and d9. */
    __asm__ volatile ("movi v8.8b, #42\n\tmovi v9.8b, #43" ::: "v8", "v9");
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    if (!pinned) {
        assert(unw_get_fpreg(&cursor, UNW_AARCH64_X0, &value) == -UNW_EBADREG);
        assert(unw_set_fpreg(&cursor, -1, pattern(0)) == -UNW_EBADREG);
        assert(unw_get_fpreg(&cursor, UNW_AARCH64_V8, &value) == 0);
#ifndef __FreeBSD__
        /* On FreeBSD unw_getcontext() captures no V registers. */
        uint64_t bits;
        memcpy(&bits, &value, sizeof(bits));
        assert(bits == UINT64_C(0x2a2a2a2a2a2a2a2a));
#endif
    }
    check_context(&cursor);
    assert(unw_step(&cursor) == 1);
    /* Pinned DWARF saves use a wider transfer than AADWARF64 §4.1 Note 5. */
    if (!pinned) {
        uint64_t words[2];
        assert(unw_get_fpreg(&cursor, UNW_AARCH64_V8, &value) == 0);
        memcpy(words, &value, sizeof(words));
        assert(words[0] == 81 && words[1] == 0);
        assert(unw_set_fpreg(&cursor, UNW_AARCH64_V8, pattern(8)) == 0);
        assert(unw_get_fpreg(&cursor, UNW_AARCH64_V9, &value) == 0);
        memcpy(words, &value, sizeof(words));
        assert(words[0] == 82 && words[1] == 0);
    }
}

int main(int argc, char **argv)
{
    pinned = argc == 2 && strcmp(argv[1], "--pinned") == 0;
    register uint64_t d8 __asm__("d8") = 81, d9 __asm__("d9") = 82;
    __asm__ volatile ("" : "+w"(d8), "+w"(d9));
    check_saved();
    __asm__ volatile ("" : "+w"(d8), "+w"(d9));
    assert(d8 == (pinned ? 81 : UINT64_C(0x123456789abc0008)) && d9 == 82);
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);
    assert(raise(SIGUSR1) == 0);
    assert(sigaction(SIGTRAP, &action, NULL) == 0);
    simd_sources();
}
