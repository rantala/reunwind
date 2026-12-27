/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* x86-64 dynamic-registration fixture, built against libunwind.so (local), against
 * libunwind-x86_64.so (generic), whose registration list lives in libunwind.so, and
 * against both static archives.
 *
 * _U_dyn_register() and _U_dyn_cancel() take effect on the next unw_step() without the
 * caller flushing the register-state cache (`dyn-registration-flushes-cache`).
 * ru_nofp_middle() has correct DWARF CFI but no frame pointer, so stepping out of it with
 * its CFI reaches outer(), while the frame-pointer walk used for frames without DWARF info
 * skips outer() and lands in its caller. The test unwinds once with the CFI, which caches
 * the register state for ru_nofp_middle(), then registers an UNW_INFO_FORMAT_DYNAMIC entry
 * for it: a stale cache would still step to outer(). After _U_dyn_cancel() the CFI applies
 * again while the cancelled descriptor is poisoned (asan.h).
 *
 * The fixture also checks that:
 * - unw_get_proc_name_by_ip() resolves the oldest of 4,097 registrations;
 * - unw_reg_states_iterate() over a registered two-row .debug_frame table, which a second
 *   thread cancels and unmaps from a callback, stops with -UNW_ENOINFO when cancelled in
 *   the first callback and succeeds when cancelled in the last, with trailing CFI padding
 *   with or without an explicit final DW_CFA_advance_loc;
 * - an ordinary ELF walk delivers all rows across unrelated JIT list changes made by its
 *   callbacks.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <libunwind.h>
#include <pthread.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "asan.h"
#include "x86_64_context.h"

#define CHECK(cond)                                                                       \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                                      \
        }                                                                                 \
    } while (0)

/* Calls the function in %rdi with a stack frame but without touching %rbp. */
void ru_nofp_middle(void (*fn)(void));
__asm__(".text\n"
        ".globl ru_nofp_middle\n"
        ".type ru_nofp_middle, @function\n"
        "ru_nofp_middle:\n"
        ".cfi_startproc\n"
        "  sub $8, %rsp\n"
        "  .cfi_adjust_cfa_offset 8\n"
        "  call *%rdi\n"
        "  add $8, %rsp\n"
        "  .cfi_adjust_cfa_offset -8\n"
        "  ret\n"
        ".cfi_endproc\n"
        ".size ru_nofp_middle, .-ru_nofp_middle\n");

/* Step twice from the caller's context: out of inner() into ru_nofp_middle(), then out of
 * ru_nofp_middle(). Returns the result of the second step and stores the IP it reached. */
static int step_out_of_middle(unw_context_t *uc, unw_word_t *ip) {
    unw_cursor_t c;
    CHECK(unw_init_local(&c, uc) == 0);
    CHECK(unw_step(&c) > 0);
    int rc = unw_step(&c);
    *ip = 0;
    if (rc > 0)
        CHECK(unw_get_reg(&c, UNW_REG_IP, ip) == 0);
    return rc;
}

__attribute__((noinline)) static void inner(void) {
    unw_context_t uc;
    unw_cursor_t c;
    unw_proc_info_t pi;
    unw_word_t cfi_ip, ip;

    CHECK(unw_getcontext(&uc) == 0);

    /* Find ru_nofp_middle()'s procedure range. */
    CHECK(unw_init_local(&c, &uc) == 0);
    CHECK(unw_step(&c) > 0);
    CHECK(unw_get_proc_info(&c, &pi) == 0);
    CHECK(pi.start_ip == (unw_word_t)(uintptr_t)&ru_nofp_middle);

    /* With its CFI: steps to outer(). This caches ru_nofp_middle()'s register state. */
    CHECK(step_out_of_middle(&uc, &cfi_ip) > 0);
    CHECK(step_out_of_middle(&uc, &ip) > 0 && ip == cfi_ip);

    /* Register it as DYNAMIC (no DWARF): the frame-pointer walk now applies and must not
     * reach outer(). */
    unw_dyn_info_t *di = calloc(1, sizeof(*di));
    CHECK(di);
    di->start_ip = pi.start_ip;
    di->end_ip = pi.end_ip;
    di->format = UNW_INFO_FORMAT_DYNAMIC;
    _U_dyn_register(di);
    int rc = step_out_of_middle(&uc, &ip);
    if (rc > 0 && ip == cfi_ip) {
        fprintf(stderr, "stale cached register state used after _U_dyn_register\n");
        exit(1);
    }

    /* After cancelling, the CFI applies again. */
    _U_dyn_cancel(di);
    poison_region(di, sizeof(*di));
    CHECK(step_out_of_middle(&uc, &ip) > 0 && ip == cfi_ip);
    unpoison_region(di, sizeof(*di));
    free(di);
}

__attribute__((noinline)) static void outer(void) {
    ru_nofp_middle(inner);
    __asm__ __volatile__("" ::: "memory");
}

static void check_oldest_registration(void) {
    enum { count = 4097 };
    unw_dyn_info_t *entries = calloc(count, sizeof(*entries));
    CHECK(entries);
    for (size_t i = 0; i < count; ++i) {
        entries[i].start_ip = 0x10000 + i * 16;
        entries[i].end_ip = entries[i].start_ip + 16;
        entries[i].format = UNW_INFO_FORMAT_DYNAMIC;
        entries[i].u.pi.name_ptr = (unw_word_t)(i ? "newer" : "oldest");
        _U_dyn_register(&entries[i]);
    }
    char name[16];
    unw_word_t offset;
    CHECK(unw_get_proc_name_by_ip(unw_local_addr_space, entries[0].start_ip + 4,
                                  name, sizeof(name), &offset, NULL) == 0);
    CHECK(strcmp(name, "oldest") == 0 && offset == 4);
    for (size_t i = count; i > 0; --i)
        _U_dyn_cancel(&entries[i - 1]);
    free(entries);
}

/* An ordinary ELF FDE remains valid if a callback changes the JIT list. */
static int change_unrelated(void *arg, void *data, size_t size,
                            unw_word_t start, unw_word_t end) {
    int *rows = arg;
    CHECK(data && size && start < end);
    unw_dyn_info_t entry = {
        .start_ip = 0x1100, .end_ip = 0x1150, .format = UNW_INFO_FORMAT_DYNAMIC
    };
    _U_dyn_register(&entry);
    _U_dyn_cancel(&entry);
    ++*rows;
    return 0;
}

static void check_static_iteration(void) {
    unw_context_t uc = {0};
    CONTEXT_REGS(&uc)[REG_RIP] = (uintptr_t)ru_nofp_middle + 1;
    unw_cursor_t cursor;
    CHECK(unw_init_local(&cursor, &uc) == 0);
    int rows = 0;
    CHECK(unw_reg_states_iterate(&cursor, change_unrelated, &rows) == 0);
    CHECK(rows == 3);
}

struct retirement {
    unw_dyn_info_t entry;
    int rows, cancel_at;
};

static void *retire(void *arg) {
    unw_dyn_info_t *entry = arg;
    _U_dyn_cancel(entry);
    CHECK(munmap(entry->u.ti.table_data, entry->u.ti.table_len) == 0);
    return NULL;
}

static int retire_after_row(void *arg, void *data, size_t size,
                            unw_word_t start, unw_word_t end) {
    struct retirement *r = arg;
    CHECK(data && size);
    unw_word_t split = r->entry.start_ip + 4;
    CHECK(start == (r->rows == 0 ? r->entry.start_ip : split));
    CHECK(end == (r->rows == 0 ? split : r->entry.end_ip));
    if (++r->rows < r->cancel_at)
        return 0;
    CHECK(r->rows == r->cancel_at);
    /* A reader holding the list lock across user code would deadlock. */
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, retire, &r->entry) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    return 0;
}

static void check_iteration_cancellation(int cancel_at, int explicit_end) {
    /* DWARF 5 §6.4. A .debug_frame CIE and two rows at 0x1100 and 0x1104. */
    unsigned char section[] = {
        16,0,0,0, 0xff,0xff,0xff,0xff, 4,0,8,0, 1,0x78,16, 0x0c,7,8, 0x90,1,
        28,0,0,0, 0,0,0,0, 0,0x11,0,0,0,0,0,0, 8,0,0,0,0,0,0,0,
        0x44, 0x0e,16, 0, 0,0,0,0
    };
    /* An explicit final DW_CFA_advance_loc can precede alignment padding. */
    if (explicit_end)
        section[47] = 0x44;
    void *table = mmap(NULL, sizeof(section), PROT_READ | PROT_WRITE,
                       MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(table != MAP_FAILED);
    memcpy(table, section, sizeof(section));
    struct retirement r = {
        .cancel_at = cancel_at,
        .entry = { .start_ip = 0x1100, .end_ip = 0x1108, .format = UNW_INFO_FORMAT_TABLE,
                   .u.ti = { .table_len = sizeof(section), .table_data = table } }
    };
    _U_dyn_register(&r.entry);
    unw_context_t uc = {0};
    CONTEXT_REGS(&uc)[REG_RIP] = r.entry.start_ip + 1;
    unw_cursor_t cursor;
    CHECK(unw_init_local(&cursor, &uc) == 0);
    int rc = unw_reg_states_iterate(&cursor, retire_after_row, &r);
    CHECK(rc == (cancel_at == 1 ? -UNW_ENOINFO : 0));
    CHECK(r.rows == cancel_at);
}

int main(void) {
    /* The cache must be on for the test to mean anything. */
    CHECK(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    check_iteration_cancellation(1, 0);
    check_iteration_cancellation(2, 0);
    check_iteration_cancellation(2, 1);
    check_static_iteration();
    outer();
    check_oldest_registration();
    printf("PASS: _U_dyn_register/_U_dyn_cancel take effect without unw_flush_cache\n");
    return 0;
}
