/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Steps through functions described only by .debug_frame (debug_frame_fixture.S), looking
 * them up the way Linux perf does: _Ux86_64_get_elf_image, dwarf_find_unwind_table, and
 * dwarf_search_unwind_table on the .debug_frame table it returns. Covers the bounded
 * re-parse of .debug_frame FDEs while stepping and signal frames marked by an "S" CIE
 * without a "z" augmentation. The split build also checks that a stripped
 * image recovers the FDE via .gnu_debuglink, including ptrace and core
 * lookups with two simultaneously live results. The script also runs copies whose
 * only CFI comes from .gnu_debugdata (`minidebuginfo-cfi`) or whose
 * .debug_frame is compressed (`compressed-debug-frame`), and --missing with
 * a damaged checksum or trailing data after the zlib or embedded XZ stream. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "test_alloc.h"

#ifdef CHECK_COMPANIONS
#include <libunwind-ptrace.h>
#include <libunwind-coredump.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

static void check_fde(unw_accessors_t *acc, void *arg, unw_word_t ip) {
    unw_addr_space_t space = unw_create_addr_space(acc, 0);
    unw_proc_info_t first = {0}, second = {0};
    assert(space && arg);
    assert(acc->find_proc_info(space, ip, &first, 1, arg) == 0);
    assert(first.start_ip == ip && (first.flags & UNW_PI_FLAG_DEBUG_FRAME));
    assert(first.unwind_info && first.unwind_info_size > 0);
    unsigned char prefix[4]; /* DWARF 5 §6.4.1, initial FDE length */
    memcpy(prefix, first.unwind_info, sizeof prefix);
    assert(acc->find_proc_info(space, ip + 1, &second, 1, arg) == 0);
    acc->put_unwind_info(space, &second, arg);
    assert(!memcmp(first.unwind_info, prefix, sizeof prefix));
    acc->put_unwind_info(space, &first, arg);
    unw_destroy_addr_space(space);
}

static void check_child(unw_word_t ip) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        raise(SIGSTOP);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
    void *child = _UPT_create(pid);
    check_fde(&_UPT_accessors, child, ip);
    _UPT_destroy(child);
    assert(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
#endif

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

extern void debug_frame_call(void (*fn)(void));
extern void debug_frame_signal_call(void (*fn)(void));

static struct elf_dyn_info edi;
static unw_accessors_t local_acc;
static unw_addr_space_t as;

static const char *want_asm;
static const char *want_caller;
static int want_signal;
static int checked;

/* Prefer this executable's .debug_frame, then the local .eh_frame_hdr lookup. */
static int debug_frame_find_proc_info(
    unw_addr_space_t a, unw_word_t ip, unw_proc_info_t *pi, int need_unwind_info, void *arg) {
    int rc = _ULx86_64_dwarf_search_unwind_table(a, ip, &edi.di_debug, pi, need_unwind_info, arg);
    if (rc != -UNW_ENOINFO)
        return rc;
    return local_acc.find_proc_info(a, ip, pi, need_unwind_info, arg);
}

__attribute__((noinline))
static void check_frames(void) {
    unw_context_t uc;
    unw_cursor_t c;
    unw_proc_info_t pi;
    const size_t name_len = 64;
    char *name = test_alloc(name_len);
    unw_word_t off;

    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_remote(&c, as, &uc) == 0);

    /* The assembly function, found in .debug_frame. */
    assert(unw_step(&c) > 0);
    memset(&pi, 0, sizeof(pi));
    assert(unw_get_proc_info(&c, &pi) == 0);
    assert((pi.flags & UNW_PI_FLAG_DEBUG_FRAME) != 0);
    assert(unw_get_proc_name(&c, name, name_len, &off) == 0);
    assert(strcmp(name, want_asm) == 0);

    /* Its C caller. Without the CFI, the frame-pointer fallback would skip that frame,
       as the assembly function leaves %rbp alone. */
    assert(unw_step(&c) > 0);
    assert(unw_get_proc_name(&c, name, name_len, &off) == 0);
    assert(strcmp(name, want_caller) == 0);
    free(name);
    /* Stepping through an "S" frame marks the frame it interrupted as a signal frame. */
    assert(unw_is_signal_frame(&c) == want_signal);
    checked++;
}

__attribute__((noinline))
static void via_debug_frame(void) {
    want_asm = "debug_frame_call";
    want_caller = "via_debug_frame";
    want_signal = 0;
    debug_frame_call(check_frames);
    __asm__ __volatile__("" ::: "memory");
}

__attribute__((noinline))
static void via_debug_frame_signal(void) {
    want_asm = "debug_frame_signal_call";
    want_caller = "via_debug_frame_signal";
#ifdef __clang__
    /* LLVM's assembler leaves the "S" out of a .debug_frame CIE. */
    want_signal = 0;
#else
    want_signal = 1;
#endif
    debug_frame_signal_call(check_frames);
    __asm__ __volatile__("" ::: "memory");
}

int main(int argc, char **argv) {
    unw_word_t ip = (unw_word_t)(uintptr_t)&debug_frame_call;
#ifdef CHECK_COMPANIONS
    if (argc == 3 && !strcmp(argv[1], "--core")) {
        struct UCD_info *core = _UCD_create(argv[2]);
        check_fde(&_UCD_accessors, core, ip);
        _UCD_destroy(core);
        return 0;
    }
    check_child(ip);
#endif
    unsigned long segbase = 0, mapoff = 0;
    const size_t path_len = 512;
    char *path = test_alloc(path_len);

    assert(_Ux86_64_get_elf_image(
               unw_local_addr_space, &edi.ei, getpid(), ip, &segbase, &mapoff, path,
               path_len, NULL) == 0);
    edi.di_debug.format = -1;
    assert(_ULx86_64_dwarf_find_unwind_table(
               &edi, unw_local_addr_space, path, segbase, mapoff, ip) == 1);
    free(path);
    if (argc == 2 && !strcmp(argv[1], "--missing")) {
        assert(edi.di_debug.format == -1);
        munmap(edi.ei.image, edi.ei.size);
        return 0;
    }
    assert(edi.di_debug.format == UNW_INFO_FORMAT_TABLE);

    local_acc = *unw_get_accessors(unw_local_addr_space);
    unw_accessors_t acc = local_acc;
    acc.find_proc_info = debug_frame_find_proc_info;
    as = unw_create_addr_space(&acc, 0);
    assert(as != NULL);

    via_debug_frame();
    via_debug_frame_signal();
    assert(checked == 2);

    unw_destroy_addr_space(as);
    munmap(edi.ei.image, edi.ei.size);
    printf("PASS: .debug_frame unwinding (bounded FDE re-parse, \"S\" CIE without \"z\")\n");
    return 0;
}
