/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 C ABI layout and smoke test, built with -DUNW_LOCAL_ONLY against the local
 * libunwind.so.11 and without it against the generic libunwind-x86_64.so.11, each under
 * both static and shared linkage. Checks:
 * - type sizes, alignments and offsets, unw_strerror, unw_regname and an unnamed caching
 *   policy value;
 * - local-only exports reject remote address-space creation and cursor initialization,
 *   while a generic remote cursor reads the same captured RIP as the local control;
 * - every ordinary save location against the context slot (local) or register number
 *   (generic), including the absence of initial scratch and CFA saves;
 * - `x86-64-scratch-saves` on a copied signal context and an ordinary FDE with an RDI
 *   spill, R8 saved in R12 and an explicit same-value rule for R10. Writes through the
 *   cursor must reach the reported slots, and the signal case checks the interrupted
 *   register addresses;
 * - in the local build, for a NULL context, the first unw_backtrace2 frame against dladdr
 *   and the boundary of one- and three-slot buffers, separately from ordinary unw_backtrace;
 * - in the local build, backtrace and unw_backtrace compare equal as function pointers.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libunwind.h>

#include "asan.h"
#include "x86_64_context.h"

/* Compile-time ABI layout assertions matching libunwind HEAD on Linux x86_64. */
_Static_assert(UNW_VERSION_MAJOR == 1, "UNW_VERSION_MAJOR");
_Static_assert(UNW_VERSION_MINOR == 11, "UNW_VERSION_MINOR");
_Static_assert(UNW_TDEP_CURSOR_LEN == 127, "UNW_TDEP_CURSOR_LEN");

_Static_assert(sizeof(unw_word_t) == 8, "sizeof(unw_word_t)");
_Static_assert(sizeof(unw_sword_t) == 8, "sizeof(unw_sword_t)");
_Static_assert(sizeof(unw_fpreg_t) == 16, "sizeof(unw_fpreg_t)");
_Static_assert(alignof(unw_fpreg_t) == 16, "alignof(unw_fpreg_t)");

_Static_assert(sizeof(unw_cursor_t) == 127 * 8, "sizeof(unw_cursor_t)");
_Static_assert(alignof(unw_cursor_t) == 8, "alignof(unw_cursor_t)");

_Static_assert(sizeof(unw_proc_info_t) == 72, "sizeof(unw_proc_info_t)");
_Static_assert(alignof(unw_proc_info_t) == 8, "alignof(unw_proc_info_t)");
_Static_assert(offsetof(unw_proc_info_t, format) == 48, "offsetof(proc_info.format)");
_Static_assert(offsetof(unw_proc_info_t, unwind_info_size) == 52, "offsetof(proc_info.unwind_info_size)");
_Static_assert(offsetof(unw_proc_info_t, unwind_info) == 56, "offsetof(proc_info.unwind_info)");
_Static_assert(offsetof(unw_proc_info_t, extra) == 64, "offsetof(proc_info.extra)");

_Static_assert(sizeof(unw_save_loc_t) == 24, "sizeof(unw_save_loc_t)");
_Static_assert(alignof(unw_save_loc_t) == 8, "alignof(unw_save_loc_t)");
_Static_assert(offsetof(unw_save_loc_t, u) == 8, "offsetof(save_loc.u)");
_Static_assert(offsetof(unw_save_loc_t, extra) == 16, "offsetof(save_loc.extra)");

_Static_assert(sizeof(unw_accessors_t) == 11 * 8, "sizeof(unw_accessors_t)");
_Static_assert(alignof(unw_accessors_t) == 8, "alignof(unw_accessors_t)");

_Static_assert(sizeof(unw_dyn_op_t) == 16, "sizeof(unw_dyn_op_t)");
_Static_assert(sizeof(unw_dyn_info_t) == 80, "sizeof(unw_dyn_info_t)");
_Static_assert(sizeof(unw_dyn_info_list_t) == 16, "sizeof(unw_dyn_info_list_t)");

_Static_assert(UNW_ESUCCESS == 0, "UNW_ESUCCESS");
_Static_assert(UNW_ENOINFO == 10, "UNW_ENOINFO");
_Static_assert((int)UNW_REG_IP == (int)UNW_X86_64_RIP, "UNW_REG_IP");
_Static_assert((int)UNW_REG_SP == (int)UNW_X86_64_RSP, "UNW_REG_SP");
_Static_assert((int)UNW_REG_EH == (int)UNW_X86_64_RAX, "UNW_REG_EH");
_Static_assert((int)UNW_REG_LAST == (int)UNW_X86_64_RIP, "UNW_REG_LAST");
_Static_assert(UNW_X86_64_CFA == 17, "UNW_X86_64_CFA");

#ifdef UNW_LOCAL_ONLY
static void check_backtrace2(void) {
    void *buf[4] = {0};
    Dl_info entry, first;
    void *entry_addr = dlsym(RTLD_NEXT, "unw_backtrace2");
    if (!entry_addr)
        entry_addr = (void *)(uintptr_t)unw_backtrace2;
    assert(dladdr(entry_addr, &entry) && entry.dli_saddr);
    buf[3] = buf;
    assert(unw_backtrace2(buf, 3, NULL, 0) == 3 && buf[3] == buf);
    assert(dladdr(buf[0], &first) && first.dli_saddr == entry.dli_saddr);
    void *pc = buf[0];
    buf[0] = NULL;
    buf[1] = buf;
    assert(unw_backtrace2(buf, 1, NULL, 0) == 1 && buf[1] == buf);
    assert(buf[0] == pc);
}

__attribute__((noinline))
static int bt_level3(void **buf, int n) {
    int count = backtrace(buf, n);
    __asm__ __volatile__("" ::: "memory");
    return count;
}

__attribute__((noinline))
static int bt_level2(void **buf, int n) {
    int count = bt_level3(buf, n);
    __asm__ __volatile__("" ::: "memory");
    return count;
}

__attribute__((noinline))
static int bt_level1(void **buf, int n) {
    int count = bt_level2(buf, n);
    __asm__ __volatile__("" ::: "memory");
    return count;
}
#endif

/* DWARF 5 §6.4.2.3, AMD64 psABI §3.6.2. Use a synthetic stack to
   check a spill, a redirected register and an explicit same-value rule. */
extern const char scratch_frame[];
__asm__(".text\n"
        ".type scratch_frame,@function\n"
        "scratch_frame:\n"
        ".cfi_startproc\n"
        ".cfi_offset %rdi, -16\n"
        ".cfi_register %r8, %r12\n"
        ".cfi_same_value %r10\n"
        "nop\n ret\n"
        ".cfi_endproc\n"
        ".size scratch_frame, .-scratch_frame\n");

/* x86-64-scratch-saves: the pin hides even explicit saves. */
static void check_scratch(unw_context_t *ctx, unw_addr_space_t remote) {
    unw_word_t stack[] = {0x2468, CONTEXT_REGS(ctx)[REG_RIP]};
    unw_context_t copy = *ctx;
    greg_t *regs = CONTEXT_REGS(&copy);
    regs[REG_RIP] = (uintptr_t)(scratch_frame + 1);
    regs[REG_RSP] = (uintptr_t)&stack[1];
    regs[REG_R12] = 0x1234;
    unw_cursor_t c;
    unw_save_loc_t loc;
    assert(unw_init_local2(&c, &copy, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_get_save_loc(&c, UNW_X86_64_RDI, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&regs[REG_RDI]);
#else
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_X86_64_RDI);
#endif
    if (remote)
        assert(unw_init_remote(&c, remote, &copy) == 0);
    else
        assert(unw_init_local(&c, &copy) == 0);
    assert(unw_step(&c) == 1);
    assert(unw_get_save_loc(&c, UNW_X86_64_RDI, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&stack[0]);
    assert(unw_set_reg(&c, UNW_X86_64_RDI, 0x5678) == 0 && stack[0] == 0x5678);
    assert(unw_get_save_loc(&c, UNW_X86_64_R8, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&regs[REG_R12]);
#else
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_X86_64_R12);
#endif
    assert(unw_set_reg(&c, UNW_X86_64_R8, 0x7890) == 0 && regs[REG_R12] == 0x7890);
    assert(unw_get_save_loc(&c, UNW_X86_64_R10, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&regs[REG_R10]);
#else
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_X86_64_R10);
#endif
    assert(unw_get_save_loc(&c, UNW_X86_64_R9, &loc) == 0 && loc.type == UNW_SLT_NONE);
}

static void check_locations(unw_context_t *ctx) {
    unw_cursor_t c;
    assert(unw_init_local(&c, ctx) == 0);
    /* AMD64 psABI §§3.2.1 and 3.6.2, Linux sys/ucontext.h. */
    const int indices[] = {
        -1, -1, -1, REG_RBX, -1, -1, REG_RBP, REG_RSP, -1, -1, -1, -1,
        REG_R12, REG_R13, REG_R14, REG_R15, REG_RIP, -1,
    };
    for (int reg = 0; reg <= UNW_X86_64_CFA; ++reg) {
        unw_save_loc_t loc;
        assert(unw_get_save_loc(&c, reg, &loc) == 0);
        if (indices[reg] < 0) {
            assert(loc.type == UNW_SLT_NONE);
            continue;
        }
#ifdef UNW_LOCAL_ONLY
        assert(loc.type == UNW_SLT_MEMORY);
        assert(loc.u.addr == (uintptr_t)&CONTEXT_REGS(ctx)[indices[reg]]);
#else
        assert(loc.type == UNW_SLT_REG && loc.u.regnum == reg);
#endif
    }
}

int main(void) {
    assert(strcmp(unw_strerror(UNW_ESUCCESS), "no error") == 0);
    assert(strcmp(unw_strerror(-UNW_EBADREG), "bad register number") == 0);
    assert(strcmp(unw_strerror(-UNW_ENOINFO), "no unwind info found") == 0);
    assert(strcmp(unw_strerror(UNW_EBADREG), "invalid error code") == 0);
    assert(strcmp(unw_strerror(1), "invalid error code") == 0);
    assert(strcmp(unw_strerror(-999), "invalid error code") == 0);

    assert(strcmp(unw_regname(UNW_X86_64_RAX), "RAX") == 0);
    assert(strcmp(unw_regname(UNW_X86_64_RSP), "RSP") == 0);
    assert(strcmp(unw_regname(UNW_X86_64_RIP), "RIP") == 0);
    assert(strcmp(unw_regname(-1), "???") == 0);
    assert(strcmp(unw_regname(99), "???") == 0);

    assert(unw_is_fpreg(UNW_X86_64_RAX) == 0);
    assert(unw_local_addr_space != NULL);

    unw_accessors_t *acc = unw_get_accessors(unw_local_addr_space);
    assert(acc != NULL);

    unw_cursor_t cursor;
    unw_context_t ctx = {0};
    CONTEXT_REGS(&ctx)[REG_RIP] = (greg_t)(uintptr_t)main;
    CONTEXT_REGS(&ctx)[REG_RSP] = (greg_t)(uintptr_t)&ctx;
    check_locations(&ctx);
    check_scratch(&ctx, NULL);
#ifdef UNW_LOCAL_ONLY
    assert(unw_create_addr_space(acc, 0) == NULL);
    assert(unw_init_remote(&cursor, unw_local_addr_space, &ctx) == -UNW_EINVAL);
    assert(unw_init_local(&cursor, &ctx) == 0);
#else
    unw_addr_space_t remote = unw_create_addr_space(acc, 0);
    assert(remote);
    check_scratch(&ctx, remote);
    assert(unw_init_remote(&cursor, remote, &ctx) == 0);
#endif
    unw_word_t ip;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(ip == (unw_word_t)CONTEXT_REGS(&ctx)[REG_RIP]);
    unw_save_loc_t none = {.type = UNW_SLT_REG};
    assert(unw_get_save_loc(&cursor, 998, &none) == 0 && none.type == UNW_SLT_NONE);
#ifndef UNW_LOCAL_ONLY
    unw_destroy_addr_space(remote);
#endif

    unw_flush_cache(unw_local_addr_space, 0, 0);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    /* Unnamed enum values must not trigger UB at the Rust FFI boundary. */
    assert(unw_set_caching_policy(unw_local_addr_space, (unw_caching_policy_t)99) == 0);
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    assert(unw_set_cache_size(unw_local_addr_space, 64, 0) == 0);

#ifdef UNW_LOCAL_ONLY
    check_backtrace2();
    /* In a non-PIE dynamic executable, taking the address of an imported
     * function yields its canonical PLT stub rather than libunwind.so.11.
     * Prefer RTLD_NEXT so shared builds inspect the library entry points,
     * and fall back to the direct symbols for static linkage. */
    void *unw_bt = dlsym(RTLD_NEXT, "unw_backtrace");
#ifndef RU_TEST_ASAN
    int shared_libunwind = unw_bt != NULL;
#endif
    if (!unw_bt)
        unw_bt = (void *)(uintptr_t)unw_backtrace;
    /* A signal can arrive at the entry, so it needs its own FDE. */
    unw_proc_info_t entry = {0};
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, (unw_word_t)(uintptr_t)unw_bt, &entry,
                                   NULL) == 0);
    assert(entry.start_ip == (unw_word_t)(uintptr_t)unw_bt && entry.end_ip > entry.start_ip);
    void **bt = malloc(16 * sizeof(*bt));
    assert(bt);
    int n_bt = bt_level1(bt, 16);
    assert(n_bt >= 4);
#ifndef RU_TEST_ASAN
    /* unw_backtrace(3): backtrace is an alias, not a separate wrapper.
     * The ASan runtime intercepts the name, so C code finds its wrapper. */
    void *volatile alias = shared_libunwind ? dlsym(RTLD_NEXT, "backtrace")
                                            : (void *)(uintptr_t)backtrace;
    void *volatile target = unw_bt;
    assert(alias != NULL && (uintptr_t)alias == (uintptr_t)target);
#endif
    int n_unw = unw_backtrace(bt, 16);
    assert(n_unw >= 1);
    free(bt);
    bt = malloc(sizeof(*bt));
    assert(bt);
    assert(unw_backtrace(bt, 1) == 1);
    free(bt);
    printf("PASS: C ABI layout & smoke test (local / libunwind.so.11, bt=%d)\n", n_bt);
#else
    printf("PASS: C ABI layout & smoke test (generic / libunwind-x86_64.so.11)\n");
#endif
    return 0;
}
