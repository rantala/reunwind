/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Local x86-64 API fixture for libunwind.so.11 (built with -DUNW_LOCAL_ONLY). It checks:
 * - procedure names, ELF filenames and _Ux86_64_get_elf_image paths, including truncation
 *   and the bytes on both sides of the output (`empty-name-buffer`, `elf-image-short-path`,
 *   `x86-64-truncated-filename-offset`);
 * - -UNW_EUNSPEC from _Ux86_64_get_elf_image for a negative process ID or an unmapped address;
 * - local access_reg error precedence (-UNW_EBADREG before -UNW_EINVAL for null arguments);
 * - _ULx86_64_dwarf_find_unwind_table and search, including .debug_frame and rejecting an
 *   oversized image (> PTRDIFF_MAX);
 * - _U_dyn_register/_U_dyn_cancel, and the frame-pointer fallback for DYNAMIC entries
 *   without operations;
 * - unw_reg_states_iterate (including deterministic, initialized padding bytes) and
 *   unw_apply_reg_state, _Ux86_64_setcontext and unw_resume;
 * - unw_set_iterate_phdr_function, unw_init_local2 flags and UNW_CACHE_PER_THREAD;
 * - unw_set_cache_size with size 0, combined error precedence, and -UNW_ENOMEM for 129 and
 *   SIZE_MAX (`fixed-rs-cache-capacity`).
 */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <libunwind.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "asan.h"

/* Internal ELF unwind-table structures matching upstream libunwind ABI. */
struct elf_image {
    void *image;
    size_t size;
};

struct elf_dyn_info {
    struct elf_image ei;
    unw_dyn_info_t di_cache;
    unw_dyn_info_t di_debug;
};

extern int _Ux86_64_setcontext(const unw_context_t *uc);
extern int _Ux86_64_get_elf_image(
    unw_addr_space_t as,
    struct elf_image *ei,
    pid_t pid,
    unw_word_t ip,
    unsigned long *segbase,
    unsigned long *mapoff,
    char *path,
    size_t pathlen,
    void *arg);
extern int _ULx86_64_dwarf_find_unwind_table(
    struct elf_dyn_info *edi,
    unw_addr_space_t as,
    const char *path,
    unw_word_t segbase,
    unw_word_t mapoff,
    unw_word_t ip);
extern int _ULx86_64_dwarf_search_unwind_table(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_dyn_info_t *di,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg);
extern unw_word_t _U_dyn_info_list_addr(void);

static volatile int phdr_hook_calls = 0;

static int custom_iterate_phdr(unw_iterate_phdr_callback_t cb, void *data) {
    phdr_hook_calls++;
    return dl_iterate_phdr(cb, data);
}

/* The caller need only supply writable storage. Leave the output bytes
   uninitialized and check both ends independently of the return code.
   empty-name-buffer and elf-image-short-path: at length zero
   libunwind can write before the output even when returning -UNW_ENOMEM. */
enum output_kind { JIT_NAME, ELF_FILENAME, ELF_IMAGE_PATH };

static void check_output_bounds(enum output_kind kind, unw_word_t ip, const char *expected) {
    size_t full = strlen(expected) + 1;
    const size_t sizes[] = {0, 1, full - 1, full};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        size_t len = sizes[i];
        char *storage = malloc(len + 2);
        assert(storage);
        storage[0] = '<';
        storage[len + 1] = '>';
        char *out = storage + 1;
        poison_region(out + len, 1);
        int rc;
        if (kind == JIT_NAME) {
            rc = unw_get_proc_name_by_ip(unw_local_addr_space, ip, out, len, NULL, NULL);
        } else if (kind == ELF_FILENAME) {
            rc = unw_get_elf_filename_by_ip(unw_local_addr_space, ip, out, len, NULL, NULL);
        } else {
            rc = _Ux86_64_get_elf_image(unw_local_addr_space, NULL, getpid(), ip,
                                        NULL, NULL, out, len, NULL);
        }
        unpoison_region(out + len, 1);
        assert(rc == (len == full ? 0 : -UNW_ENOMEM));
        assert(storage[0] == '<' && storage[len + 1] == '>');
        if (len) {
            assert(memcmp(out, expected, len - 1) == 0);
            assert(out[len - 1] == '\0');
        }
        free(storage);
    }
}

/* _Ux86_64_get_elf_image() has no process for a negative ID and no mapping at address 0. */
static void test_elf_image_misses(unw_word_t ip) {
    const pid_t pids[] = {-1, INT_MIN, -getpid(), getpid()};
    for (size_t i = 0; i < sizeof(pids) / sizeof(pids[0]); ++i) {
        unw_word_t at = pids[i] < 0 ? ip : 0;
        struct elf_image ei = {NULL, 0};
        char path[PATH_MAX + 32] = "x";
        assert(_Ux86_64_get_elf_image(unw_local_addr_space, NULL, pids[i], at, NULL, NULL,
                                      path, sizeof(path), NULL) == -UNW_EUNSPEC);
        assert(_Ux86_64_get_elf_image(unw_local_addr_space, &ei, pids[i], at, NULL, NULL,
                                      path, sizeof(path), NULL) == -UNW_EUNSPEC);
        assert(!ei.image && !strcmp(path, "x"));
    }
}

/* 1. Test unw_get_proc_name, unw_get_elf_filename, truncation (-UNW_ENOMEM), and PLT check. */
__attribute__((noinline))
static void test_names_and_files(void) {
    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local(&c, &uc) == 0);

    const size_t name_len = sizeof("test_names_and_files");
    char *name = malloc(name_len);
    assert(name);
    unw_word_t off = 0xdeadbeef;
    int rc = unw_get_proc_name(&c, name, name_len, &off);
    assert(rc == 0);
    assert(strcmp(name, "test_names_and_files") == 0);
    assert(off > 0 && off < 0x1000);

    /* Truncation check: buffer too small returns -UNW_ENOMEM and NUL-terminates prefix. */
    const size_t tiny_len = 5;
    char *tiny = malloc(tiny_len);
    assert(tiny);
    rc = unw_get_proc_name(&c, tiny, tiny_len, NULL);
    assert(rc == -UNW_ENOMEM);
    assert(strcmp(tiny, "test") == 0);
    free(tiny);

    const size_t path_len = 512;
    char *path = malloc(path_len);
    assert(path);
    unw_word_t file_off = 0;
    rc = unw_get_elf_filename(&c, path, path_len, &file_off);
    assert(rc == 0);
    assert(strstr(path, "test-phase3-apis") != NULL);
    assert(file_off > 0);
    /* x86-64-truncated-filename-offset: the pin leaves offp untouched. */
    unw_word_t cursor_ip, short_off = 0;
    assert(unw_get_reg(&c, UNW_REG_IP, &cursor_ip) == 0);
    char prefix[1];
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, cursor_ip, prefix,
                                      sizeof(prefix), &short_off, NULL) == -UNW_ENOMEM);
    assert(short_off == file_off && prefix[0] == '\0');
    unw_word_t ip = (unw_word_t)(uintptr_t)&test_names_and_files;
    check_output_bounds(ELF_FILENAME, ip, path);
    check_output_bounds(ELF_IMAGE_PATH, ip, path);
    test_elf_image_misses(ip);
    free(path);

    /* Direct _by_ip lookups */
    unw_word_t fn_ip = (unw_word_t)(uintptr_t)&test_names_and_files;
    memset(name, 0, name_len);
    off = 0xdeadbeef;
    rc = unw_get_proc_name_by_ip(unw_local_addr_space, fn_ip, name, name_len, &off, NULL);
    assert(rc == 0);
    assert(strcmp(name, "test_names_and_files") == 0);
    assert(off == 0);
    free(name);

    /* Not in PLT */
    assert(unw_is_plt_entry(&c) == 0);
}

/* 2. Test _Ux86_64_get_elf_image + _ULx86_64_dwarf_find_unwind_table + search (incl. .debug_frame). */
__attribute__((noinline))
static void test_elf_image_and_find_table(void) {
    struct elf_dyn_info edi;
    memset(&edi, 0, sizeof(edi));

    unw_word_t ip = (unw_word_t)(uintptr_t)&test_elf_image_and_find_table + 4;
    unsigned long segbase = 0, mapoff = 0;
    const size_t path_len = 512;
    char *path = malloc(path_len);
    assert(path);
    memset(path, 0, path_len);

    /* elf-image-short-path: the pin reports -UNW_EUNSPEC when mapping. */
    assert(_Ux86_64_get_elf_image(unw_local_addr_space, &edi.ei, getpid(), ip,
                                  &segbase, &mapoff, path, 1, NULL) == -UNW_ENOMEM);
    assert(edi.ei.image == NULL && edi.ei.size == 0);

    int rc = _Ux86_64_get_elf_image(
        unw_local_addr_space, &edi.ei, getpid(), ip, &segbase, &mapoff, path, path_len, NULL);
    assert(rc == 0);
    assert(edi.ei.image != NULL);
    assert(edi.ei.size > 64);
    assert(strstr(path, "test-phase3-apis") != NULL);

    rc = _ULx86_64_dwarf_find_unwind_table(&edi, unw_local_addr_space, path, segbase, mapoff, ip);
    free(path);
    assert(rc == 1);
    assert(edi.di_cache.format == UNW_INFO_FORMAT_REMOTE_TABLE ||
           edi.di_cache.format == UNW_INFO_FORMAT_REMOTE_TABLE_64);

    unw_proc_info_t pi;
    memset(&pi, 0, sizeof(pi));
    rc = _ULx86_64_dwarf_search_unwind_table(
        unw_local_addr_space, ip, &edi.di_cache, &pi, 1, NULL);
    assert(rc == 0);
    assert(pi.start_ip <= ip && ip < pi.end_ip);
    assert(pi.unwind_info != NULL);

    /* If compiled with -g, .debug_frame is also discovered and searchable! */
    if (edi.di_debug.format == UNW_INFO_FORMAT_TABLE && edi.di_debug.u.ti.table_data != NULL) {
        unw_proc_info_t dbg_pi;
        memset(&dbg_pi, 0, sizeof(dbg_pi));
        rc = _ULx86_64_dwarf_search_unwind_table(
            unw_local_addr_space, ip, &edi.di_debug, &dbg_pi, 1, NULL);
        assert(rc == 0);
        assert(dbg_pi.start_ip <= ip && ip < dbg_pi.end_ip);
        assert((dbg_pi.flags & UNW_PI_FLAG_DEBUG_FRAME) != 0);
    }

    struct elf_dyn_info oversized;
    memset(&oversized, 0, sizeof(oversized));
    oversized.ei.image = edi.ei.image;
    oversized.ei.size = (size_t)PTRDIFF_MAX + 1;
    assert(_ULx86_64_dwarf_find_unwind_table(
               &oversized, unw_local_addr_space, "oversized", segbase, mapoff, ip) ==
           -UNW_EINVAL);

    munmap(edi.ei.image, edi.ei.size);
}

/* 3. Test _U_dyn_register / _U_dyn_cancel / _U_dyn_info_list_addr. */
static void test_dyn_registry(void) {
    assert(_U_dyn_info_list_addr() != 0);

    static const char jit_name[] = "my_jit_func";
    unw_dyn_info_t di;
    memset(&di, 0, sizeof(di));
    di.start_ip = 0x0000123400001000ULL;
    di.end_ip   = 0x0000123400001100ULL;
    di.gp       = 0xabcdef;
    di.format   = UNW_INFO_FORMAT_DYNAMIC;
    di.u.pi.name_ptr = (unw_word_t)(uintptr_t)jit_name;
    di.u.pi.handler  = 0x0000123400009999ULL;

    _U_dyn_register(&di);

    unw_proc_info_t pi;
    memset(&pi, 0, sizeof(pi));
    int rc = unw_get_proc_info_by_ip(
        unw_local_addr_space, 0x0000123400001020ULL, &pi, NULL);
    assert(rc == 0);
    assert(pi.start_ip == di.start_ip);
    assert(pi.end_ip == di.end_ip);
    assert(pi.handler == di.u.pi.handler);
    check_output_bounds(JIT_NAME, di.start_ip, jit_name);

    const size_t name_len = sizeof(jit_name);
    char *name = malloc(name_len);
    assert(name);
    unw_word_t off = 0;
    rc = unw_get_proc_name_by_ip(
        unw_local_addr_space, 0x0000123400001020ULL, name, name_len, &off, NULL);
    assert(rc == 0);
    assert(strcmp(name, "my_jit_func") == 0);
    assert(off == 0x20);
    free(name);

    _U_dyn_cancel(&di);

    rc = unw_get_proc_info_by_ip(
        unw_local_addr_space, 0x0000123400001020ULL, &pi, NULL);
    assert(rc == -UNW_ENOINFO);
}

/* 3b. Frames covered by UNW_INFO_FORMAT_DYNAMIC entries without operations have no DWARF
 * CFI, so unw_step() must fall back to the frame-pointer chain as libunwind does, rather
 * than parse the unw_dyn_info_t as an FDE. With two entries registered, one has a non-NULL
 * `next` pointer: its low 32 bits were taken as the FDE length and its high 32 bits as the
 * CIE pointer, which leads back up to 64 KiB from the entry for a PIE, mmap or stack
 * address. Fill that space with 0xff so the bogus CIE cannot read as a zero terminator. */
static struct {
    unsigned char filler[0x10000];
    unw_dyn_info_t di[2];
} dyn_fp;

__attribute__((noinline))
static void dyn_fp_inner(void) {
    unw_context_t uc;
    unw_cursor_t c;
    unw_proc_info_t pi;
    unw_word_t want_ip[2], want_sp[2], ip, sp;
    assert(unw_getcontext(&uc) == 0);
    memset(dyn_fp.filler, 0xff, sizeof(dyn_fp.filler));

    /* Walk this frame and its caller with DWARF CFI, recording their ranges and callers. */
    assert(unw_init_local(&c, &uc) == 0);
    for (int i = 0; i < 2; i++) {
        assert(unw_get_proc_info(&c, &pi) == 0);
        memset(&dyn_fp.di[i], 0, sizeof(dyn_fp.di[i]));
        dyn_fp.di[i].start_ip = pi.start_ip;
        dyn_fp.di[i].end_ip = pi.end_ip;
        dyn_fp.di[i].format = UNW_INFO_FORMAT_DYNAMIC;
        assert(unw_step(&c) > 0);
        assert(unw_get_reg(&c, UNW_REG_IP, &want_ip[i]) == 0);
        assert(unw_get_reg(&c, UNW_REG_SP, &want_sp[i]) == 0);
    }

    _U_dyn_register(&dyn_fp.di[0]);
    _U_dyn_register(&dyn_fp.di[1]);
    /* Drop the register states cached by the DWARF walk above. */
    unw_flush_cache(unw_local_addr_space, 0, 0);

    assert(unw_init_local(&c, &uc) == 0);
    for (int i = 0; i < 2; i++) {
        assert(unw_step(&c) > 0);
        assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0);
        assert(unw_get_reg(&c, UNW_REG_SP, &sp) == 0);
        assert(ip == want_ip[i]);
        assert(sp == want_sp[i]);
    }

    _U_dyn_cancel(&dyn_fp.di[1]);
    _U_dyn_cancel(&dyn_fp.di[0]);
    unw_flush_cache(unw_local_addr_space, 0, 0);
}

__attribute__((noinline))
static void dyn_fp_middle(void) {
    dyn_fp_inner();
    __asm__ __volatile__("" ::: "memory");
}

__attribute__((noinline))
static void test_dyn_frame_pointer_fallback(void) {
    dyn_fp_middle();
    __asm__ __volatile__("" ::: "memory");
}

/* 4. Test unw_reg_states_iterate + unw_apply_reg_state. */
struct saved_rs_ctx {
    unw_word_t target_ip;
    void *buf;
    size_t size;
    int count;
};

__attribute__((noinline))
static void dirty_stack(unsigned char byte) {
    volatile unsigned char buf[1024];
    for (size_t i = 0; i < sizeof(buf); ++i) {
        buf[i] = byte;
    }
}

static int rs_iter_cb(
    void *token,
    void *reg_states_data,
    size_t reg_states_data_size,
    unw_word_t start_ip,
    unw_word_t end_ip) {
    struct saved_rs_ctx *ctx = (struct saved_rs_ctx *)token;
    ctx->count++;
    assert(reg_states_data != NULL);
    assert(reg_states_data_size > 0);
    if (ctx->target_ip >= start_ip && ctx->target_ip < end_ip) {
        ctx->buf = malloc(reg_states_data_size);
        assert(ctx->buf);
        ctx->size = reg_states_data_size;
        memcpy(ctx->buf, reg_states_data, reg_states_data_size);
        return 7; /* test early-stop propagation */
    }
    return 0;
}

__attribute__((noinline))
static void reg_states_callee(void) {
    unw_context_t uc;
    unw_cursor_t c1, c2;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local(&c1, &uc) == 0);
    assert(unw_init_local(&c2, &uc) == 0);

    unw_word_t cur_ip = 0;
    assert(unw_get_reg(&c1, UNW_REG_IP, &cur_ip) == 0);

    struct saved_rs_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.target_ip = cur_ip;

    dirty_stack(0x5a);
    int rc = unw_reg_states_iterate(&c1, rs_iter_cb, &ctx);
    assert(rc == 7);
    assert(ctx.count >= 1);
    assert(ctx.buf);
    assert(ctx.size > 0);

    struct saved_rs_ctx ctx2;
    memset(&ctx2, 0, sizeof(ctx2));
    ctx2.target_ip = cur_ip;
    dirty_stack(0xa5);
    assert(unw_reg_states_iterate(&c1, rs_iter_cb, &ctx2) == 7);
    assert(ctx2.buf);
    assert(ctx.size == ctx2.size);

    /* Branch on every byte so Memcheck flags any uninitialized padding. */
    volatile unsigned acc = 0;
    const unsigned char *bytes = (const unsigned char *)ctx.buf;
    for (size_t i = 0; i < ctx.size; ++i) {
        if (bytes[i] != 0)
            acc ^= bytes[i];
    }
    (void)acc;
    assert(memcmp(ctx.buf, ctx2.buf, ctx.size) == 0);
    free(ctx2.buf);

    /* Step c1 normally via unw_step, and c2 via cached unw_apply_reg_state; IPs must match! */
    assert(unw_step(&c1) > 0);
    assert(unw_apply_reg_state(&c2, ctx.buf) > 0);
    free(ctx.buf);

    unw_word_t ip1 = 0, ip2 = 0, sp1 = 0, sp2 = 0;
    assert(unw_get_reg(&c1, UNW_REG_IP, &ip1) == 0);
    assert(unw_get_reg(&c2, UNW_REG_IP, &ip2) == 0);
    assert(unw_get_reg(&c1, UNW_REG_SP, &sp1) == 0);
    assert(unw_get_reg(&c2, UNW_REG_SP, &sp2) == 0);
    assert(ip1 == ip2);
    assert(sp1 == sp2);
}

__attribute__((noinline))
static void test_reg_states_iterate_and_apply(void) {
    reg_states_callee();
    __asm__ __volatile__("" ::: "memory");
}

/* 5. Test _Ux86_64_setcontext and unw_resume across stack frames. */
static volatile int setcontext_landed = 0;

__attribute__((noinline))
static void test_setcontext_direct(void) {
    unw_context_t uc;
    setcontext_landed = 0;
    assert(unw_getcontext(&uc) == 0);
    if (setcontext_landed == 0) {
        setcontext_landed = 1;
        _Ux86_64_setcontext(&uc);
        assert(!"_Ux86_64_setcontext must not return");
    }
    assert(setcontext_landed == 1);
    assert(_Ux86_64_setcontext(NULL) == -UNW_EINVAL);
}

static volatile int resume_count = 0;

__attribute__((noinline))
static int resume_deep_throw(int depth) {
    if (depth > 0) {
        return resume_deep_throw(depth - 1) + 1;
    }
    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local(&c, &uc) == 0);

    /* Walk up to `test_unw_resume` and resume straight into its saved context! */
    const size_t name_len = 128;
    char *name = malloc(name_len);
    assert(name);
    while (unw_step(&c) > 0) {
        if (unw_get_proc_name(&c, name, name_len, NULL) == 0 &&
            strcmp(name, "test_unw_resume") == 0) {
            free(name);
            resume_count++;
            assert(unw_set_reg(&c, UNW_REG_EH, 42) == 0);
            unw_resume(&c);
            return -1;
        }
    }
    free(name);
    return -2;
}

__attribute__((noinline))
static void test_unw_resume(void) {
    volatile int local_sentinel = 0x13572468;
    resume_count = 0;
    int rc = resume_deep_throw(3);
    assert(rc == 42);
    assert(resume_count == 1);
    assert(local_sentinel == 0x13572468);
}

/* 6. Test unw_set_iterate_phdr_function, unw_set_cache_size, and unw_init_local2 flags. */
__attribute__((noinline))
static void test_phdr_hook_cache_and_flags(void) {
    assert(unw_set_cache_size(unw_local_addr_space, 0, 0) == 0);
    assert(unw_set_cache_size(unw_local_addr_space, 1, 0) == 0);
    /* fixed-rs-cache-capacity: requests above the 128-slot pool return -UNW_ENOMEM
       without clobbering the previous size; NULL and flag checks take precedence. */
    assert(unw_set_cache_size(NULL, 129, 0) == -UNW_EINVAL);
    assert(unw_set_cache_size(unw_local_addr_space, 129, 1) == -UNW_EUNSPEC);
    assert(unw_set_cache_size(unw_local_addr_space, SIZE_MAX, 1) == -UNW_EUNSPEC);
    assert(unw_set_cache_size(unw_local_addr_space, 129, 0) == -UNW_ENOMEM);
    assert(unw_set_cache_size(unw_local_addr_space, SIZE_MAX, 0) == -UNW_ENOMEM);
    assert(unw_set_cache_size(unw_local_addr_space, 64, 0) == 0);
    assert(unw_set_cache_size(unw_local_addr_space, 128, 0) == 0);
    assert(unw_set_cache_size(NULL, 64, 0) == -UNW_EINVAL);
    assert(unw_set_cache_size(unw_local_addr_space, 64, 1) == -UNW_EUNSPEC);

    unw_flush_cache(unw_local_addr_space, 0, 0);
    phdr_hook_calls = 0;
    unw_set_iterate_phdr_function(unw_local_addr_space, custom_iterate_phdr);

    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local2(&c, &uc, 99) == -UNW_EINVAL);
    assert(unw_init_local2(&c, &uc, UNW_INIT_SIGNAL_FRAME) == 0);
    /* As in libunwind, the flag only makes the first IP be looked up as-is; the frame
       is not the trampoline and was not reached through one, so it is no signal frame. */
    assert(unw_is_signal_frame(&c) == 0);
    assert(unw_step(&c) > 0);
    assert(phdr_hook_calls > 0);

    unw_set_iterate_phdr_function(unw_local_addr_space, NULL);
}

/* 7. Test multi-threaded UNW_CACHE_PER_THREAD concurrent unwinding. */
__attribute__((noinline))
static void *per_thread_worker(void *arg) {
    int iters = *(int *)arg;
    for (int i = 0; i < iters; i++) {
        unw_context_t uc;
        unw_cursor_t c;
        assert(unw_getcontext(&uc) == 0);
        assert(unw_init_local(&c, &uc) == 0);

        const size_t name_len = sizeof("per_thread_worker");
        char *name = malloc(name_len);
        assert(name);
        assert(unw_get_proc_name(&c, name, name_len, NULL) == 0);
        assert(strcmp(name, "per_thread_worker") == 0);
        free(name);

        int steps = 0;
        while (unw_step(&c) > 0 && steps < 32) {
            steps++;
        }
#ifdef __FreeBSD__
        /* The thread starts in libthr's thread_start(), without a clone() frame. */
        assert(steps >= 1);
#else
        assert(steps >= 2);
#endif
    }
    return NULL;
}

static void test_per_thread_cache(void) {
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_PER_THREAD) == 0);
    pthread_t threads[4];
    int iters = 32;
    for (int i = 0; i < 4; i++) {
        assert(pthread_create(&threads[i], NULL, per_thread_worker, &iters) == 0);
    }
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
    }
    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
}

static void test_local_access_reg_errors(void) {
    unw_accessors_t *acc = unw_get_accessors(unw_local_addr_space);
    assert(acc != NULL && acc->access_reg != NULL);
    unw_context_t uc;
    memset(&uc, 0, sizeof(uc));
    unw_word_t val = 0;
    assert(acc->access_reg(unw_local_addr_space, -1, NULL, 0, NULL) == -UNW_EBADREG);
    assert(acc->access_reg(unw_local_addr_space, UNW_REG_IP, NULL, 0, NULL) == -UNW_EINVAL);
    assert(acc->access_reg(unw_local_addr_space, UNW_REG_IP, NULL, 0, &uc) == -UNW_EINVAL);
    assert(acc->access_reg(unw_local_addr_space, UNW_REG_IP, &val, 0, NULL) == -UNW_EINVAL);
}

static int (*saved_local_access_mem)(
    unw_addr_space_t, unw_word_t, unw_word_t *, int, void *);
static int (*saved_local_access_reg)(
    unw_addr_space_t, unw_regnum_t, unw_word_t *, int, void *);
static size_t replaced_mem_calls;
static size_t replaced_reg_calls;

static int counting_local_access_mem(
    unw_addr_space_t as, unw_word_t addr, unw_word_t *valp, int write, void *arg) {
    replaced_mem_calls++;
    return saved_local_access_mem(as, addr, valp, write, arg);
}

static int stop_local_access_mem(
    unw_addr_space_t as, unw_word_t addr, unw_word_t *valp, int write, void *arg) {
    (void)as;
    (void)addr;
    (void)valp;
    (void)write;
    (void)arg;
    return -UNW_ESTOPUNWIND;
}

static int counting_local_access_reg(
    unw_addr_space_t as, unw_regnum_t reg, unw_word_t *valp, int write, void *arg) {
    replaced_reg_calls++;
    return saved_local_access_reg(as, reg, valp, write, arg);
}

__attribute__((noinline))
static int step_local_twice(void) {
    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local(&c, &uc) == 0);
    int rc1 = unw_step(&c);
    assert(rc1 > 0);
    int rc2 = unw_step(&c);
    assert(rc2 > 0);
    return rc2;
}

__attribute__((noinline))
static int step_local_once(void) {
    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local(&c, &uc) == 0);
    return unw_step(&c);
}

#ifdef UNW_LOCAL_ONLY
static int capture_bt(void **frames, int max_frames);
#endif

__attribute__((noinline))
static void test_local_replaced_accessors(void) {
    unw_accessors_t *acc = unw_get_accessors(unw_local_addr_space);
    assert(acc != NULL && acc->access_mem != NULL && acc->access_reg != NULL);
    saved_local_access_mem = acc->access_mem;
    saved_local_access_reg = acc->access_reg;

    assert(unw_set_caching_policy(unw_local_addr_space, UNW_CACHE_GLOBAL) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    /* Prime the cache with stock accessors, then confirm warm steps honor replacements. */
    assert(step_local_twice() > 0);

    acc->access_mem = counting_local_access_mem;
    replaced_mem_calls = 0;
    assert(step_local_twice() > 0);
    assert(replaced_mem_calls > 0);

#ifdef UNW_LOCAL_ONLY
    void *frames[16];
    replaced_mem_calls = 0;
    int n = capture_bt(frames, 16);
    assert(n >= 2 && replaced_mem_calls > 0);
#endif

    acc->access_mem = stop_local_access_mem;
    assert(step_local_once() == -UNW_ESTOPUNWIND);
    acc->access_mem = saved_local_access_mem;

    acc->access_reg = counting_local_access_reg;
    replaced_reg_calls = 0;
    assert(step_local_once() > 0);
    assert(replaced_reg_calls > 0);
    acc->access_reg = saved_local_access_reg;
}

__attribute__((noinline))
static void check_copied_cursor_inner(void) {
    unw_context_t uc;
    unw_cursor_t c1, c2;
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local(&c1, &uc) == 0);
    assert(unw_step(&c1) > 0);
    c2 = c1;
    assert(unw_step(&c2) > 0);

    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c2, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY);

    unw_word_t orig = 0, got = 0;
    assert(unw_get_reg(&c2, UNW_REG_IP, &orig) == 0);
    assert(orig != 0);
    unw_word_t updated = orig + 1;
    assert(unw_set_reg(&c2, UNW_REG_IP, updated) == 0);

    /* Stepping the original cursor after modifying the copy's saved return-address
       slot must observe `updated`, never a stale prefetched word. */
    assert(unw_step(&c1) > 0);
    assert(unw_get_reg(&c1, UNW_REG_IP, &got) == 0);
    assert(got == updated);

    /* Restore the saved return address so our caller returns cleanly. */
    assert(unw_set_reg(&c2, UNW_REG_IP, orig) == 0);
}

__attribute__((noinline))
static void test_copied_cursor_stack_update(void) {
    check_copied_cursor_inner();
    /* Keep the call non-tail-called so this frame remains on the stack. */
    __asm__ volatile("" : : : "memory");
}

__attribute__((noinline))
static int capture_bt(void **frames, int max_frames) {
    return unw_backtrace(frames, max_frames);
}

static volatile sig_atomic_t bt_sig_ok;
static void *bt_sig_ref[16];
static int bt_sig_ref_n;
static int bt_sig_check_warm;

static void bt_sig_handler(int sig, siginfo_t *info, void *raw_uc) {
    (void)sig;
    (void)info;
    (void)raw_uc;
    void *frames[16];
    int n = capture_bt(frames, 16);
    if (!bt_sig_check_warm) {
        bt_sig_ref_n = n;
        for (int i = 0; i < n; i++) {
            bt_sig_ref[i] = frames[i];
        }
        bt_sig_ok = (n >= 2);
    } else {
        int ok = (n == bt_sig_ref_n);
        for (int i = 0; ok && i < n; i++) {
            ok = (frames[i] == bt_sig_ref[i]);
        }
        bt_sig_ok = ok;
    }
}

__attribute__((noinline))
static void test_backtrace_cache_parity(void) {
    /* Capture from a single call site inside the loop so frames[0..] must be
       identical across NONE, cold/warm GLOBAL, and cold/warm PER_THREAD. */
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
    unw_flush_cache(unw_local_addr_space, 0, 0);
    struct sigaction prev, sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = bt_sig_handler;
    sa.sa_flags = SA_SIGINFO;
    assert(sigemptyset(&sa.sa_mask) == 0);
    assert(sigaction(SIGUSR1, &sa, &prev) == 0);
    /* Prevent loop unrolling from giving raise(SIGUSR1) distinct return addresses. */
    for (volatile int w = 0; w < 2; w++) {
        bt_sig_ok = 0;
        bt_sig_check_warm = w;
        assert(raise(SIGUSR1) == 0);
        assert(bt_sig_ok);
    }
    assert(sigaction(SIGUSR1, &prev, NULL) == 0);
}

int main(void) {
    test_names_and_files();
    test_local_access_reg_errors();
    test_elf_image_and_find_table();
    test_dyn_registry();
    test_dyn_frame_pointer_fallback();
    test_reg_states_iterate_and_apply();
    test_setcontext_direct();
    test_unw_resume();
    test_copied_cursor_stack_update();
    test_backtrace_cache_parity();
    test_phdr_hook_cache_and_flags();
    test_local_replaced_accessors();
    test_per_thread_cache();
    printf("PASS: Phase 3 C ABI APIs (proc_name, elf_filename, get_elf_image, find_unwind_table, dyn, dyn_fp_fallback, reg_states, setcontext, resume, copied_cursor, backtrace_parity, phdr_hook, cache_size, replaced_accessors, per_thread_cache)\n");
    return 0;
}
