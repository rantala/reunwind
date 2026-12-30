/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

#include <assert.h>
#include <libunwind-ptrace.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "test_alloc.h"
#include "vdso.h"

extern const char ptrace_first_stop[], ptrace_middle_return[], ptrace_leaf[];
#ifndef PTRACE_DEBUG_FRAME
extern const char ptrace_indirect_personality[];
#endif

#if !defined(PTRACE_DEBUG_FRAME) && defined(PTRACE_NATIVE_COMPANION)
static int aligned_only_reads;
static int aligned_only_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write,
                            void *arg)
{
    assert((addr & (sizeof(unw_word_t) - 1)) == 0);
    ++aligned_only_reads;
    return _UPT_access_mem(as, addr, value, write, arg);
}
#endif

static int memory_status;
static int memory_reads;
static int refuse_memory(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    (void)as; (void)addr; (void)value; (void)write; (void)arg;
    ++memory_reads;
    return memory_status;
}

/* The vDSO has no file, so its image comes from the caller's access_mem.
   A forked child keeps the parent's vDSO address. A stop
   reaches the caller, and any other refusal means the image is missing. */
static void check_image_stop(void *ui)
{
    const unw_word_t vdso = vdso_base();
    if (!vdso)
        return;
    unw_accessors_t accessors = _UPT_accessors;
    accessors.access_mem = refuse_memory;
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    const struct { int status, want; } cases[] = {
        {-UNW_EUNSPEC, -UNW_ENOINFO}, {1, -UNW_ENOINFO}, {-UNW_ESTOPUNWIND, -UNW_ESTOPUNWIND}};
    for (int i = 0; i < 3; ++i) {
        unw_proc_info_t pi;
        char name[64];
        unw_word_t off;
        memory_status = cases[i].status;
        memory_reads = 0;
        assert(_UPT_find_proc_info(as, vdso, &pi, 1, ui) == cases[i].want);
        assert(memory_reads > 0);
        assert(_UPT_get_proc_name(as, vdso, name, sizeof(name), &off, ui) == cases[i].want);
    }
    unw_destroy_addr_space(as);
}

/* Exercise the public callback table on the stopped child from test_ptrace.c. */
void check_ptrace_accessors(unw_addr_space_t as, void *ui, pid_t child)
{
    (void)child; /* Used by the split-debuginfo variant. */
    unw_word_t sp, value, off;
    const size_t filename_len = 256;
    char *filename = test_alloc(filename_len);
    void *invalid_pid = _UPT_create(-1);
    assert(invalid_pid);
    assert(_UPT_get_elf_filename(as, (uintptr_t)ptrace_first_stop, filename,
                                 filename_len, &off, invalid_pid) < 0);
    _UPT_destroy(invalid_pid);
    free(filename);
    assert(_UPT_access_reg(as, UNW_X86_64_RSP, &sp, 0, ui) == 0);
    assert(_UPT_access_mem(as, sp, &value, 0, ui) == 0 && value == 0x2222);
    unw_word_t changed = ~value;
    assert(_UPT_access_mem(as, sp, &changed, 1, ui) == 0);
    assert(_UPT_access_mem(as, sp, &off, 0, ui) == 0 && off == changed);
    assert(_UPT_access_mem(as, sp, &value, 1, ui) == 0);

    assert(_UPT_access_reg(as, UNW_X86_64_R12, &value, 0, ui) == 0 && value == 0x3333);
    assert(_UPT_access_reg(as, UNW_X86_64_R12, &changed, 1, ui) == 0);
    assert(_UPT_access_reg(as, UNW_X86_64_R12, &off, 0, ui) == 0 && off == changed);
    assert(_UPT_access_reg(as, UNW_X86_64_R12, &value, 1, ui) == 0);
    assert(_UPT_access_reg(as, -1, &value, 0, ui) == -UNW_EBADREG);
    assert(_UPT_access_mem(as, 0, &value, 0, ui) < 0);
    unw_word_t ip = (uintptr_t)ptrace_first_stop;
    const size_t name_len = 256;
    char *name = test_alloc(name_len);
    assert(_UPT_get_proc_name(as, ip, name, name_len, &off, ui) == 0);
    assert(strcmp(name, "ptrace_leaf") == 0 && off == ip - (uintptr_t)ptrace_leaf);
#ifdef PTRACE_TEST_DEBUGLINK
    {
        const char *debug = getenv("PTRACE_TEST_DEBUG_FILE");
        assert(debug && *debug);
        char hidden[4096];
        int n = snprintf(hidden, sizeof(hidden), "%s.hidden", debug);
        assert(n > 0 && (size_t)n < sizeof(hidden) && rename(debug, hidden) == 0);
        name[0] = 0;
        assert(_UPT_get_proc_name(as, ip, name, name_len, &off, ui) == 0);
        assert(strcmp(name, "ptrace_leaf") == 0);
        void *cold = _UPT_create(child);
        assert(cold);
        int missing = _UPT_get_proc_name(as, ip, name, name_len, &off, cold);
        assert(missing < 0);
        assert(rename(hidden, debug) == 0);
        assert(_UPT_get_proc_name(as, ip, name, name_len, &off, cold) == missing);
        _UPT_destroy(cold);
        cold = _UPT_create(child);
        assert(cold && _UPT_get_proc_name(as, ip, name, name_len, &off, cold) == 0);
        assert(strcmp(name, "ptrace_leaf") == 0);
        _UPT_destroy(cold);
    }
#endif
    assert(_UPT_get_elf_filename(as, ip, name, name_len, &off, ui) == 0);
    assert(name[0] == '/' && off > 0);
    free(name);
    char *one = test_alloc(1);
    assert(_UPT_get_elf_filename(as, ip, one, 1, &off, ui) == -UNW_ENOMEM && one[0] == 0);
    free(one);
    unw_proc_info_t leaf, middle;
    assert(_UPT_find_proc_info(as, ip, &leaf, 1, ui) == 0);
    assert(leaf.start_ip <= ip && ip < leaf.end_ip && leaf.unwind_info);
    assert(_UPT_find_proc_info(as, (uintptr_t)ptrace_middle_return, &middle, 1, ui) == 0);
#ifdef PTRACE_DEBUG_FRAME
    /* Both loans are live. Reopening the same ELF maps its FDE at a
       different host address. A copied proc-info cannot release the original. */
    unw_proc_info_t again;
    assert(_UPT_find_proc_info(as, ip, &again, 1, ui) == 0);
    assert(again.unwind_info && again.unwind_info != leaf.unwind_info);
    unw_proc_info_t copy = leaf;
    _UPT_put_unwind_info(as, &copy, ui);
    unw_proc_info_t third;
    assert(_UPT_find_proc_info(as, ip, &third, 1, ui) == 0);
    assert(third.unwind_info != leaf.unwind_info && third.unwind_info != again.unwind_info);
    _UPT_put_unwind_info(as, &third, ui);
    _UPT_put_unwind_info(as, &again, ui);
#endif
    _UPT_put_unwind_info(as, &leaf, ui);
    _UPT_put_unwind_info(as, &middle, ui);
    check_image_stop(ui);
#if !defined(PTRACE_DEBUG_FRAME) && defined(PTRACE_NATIVE_COMPANION)
    /* Both indexed (.eh_frame_hdr) and unindexed (.eh_frame scan under damaged
       headers) lookups must route DW_EH_PE_indirect personality reads through
       the address space's selected access_mem callback using word-aligned
       addresses (libunwind-common.h) and propagate stops. */
    {
        unw_accessors_t custom = _UPT_accessors;
        custom.access_mem = aligned_only_mem;
        unw_addr_space_t aligned_as = unw_create_addr_space(&custom, 0);
        assert(aligned_as);
        unw_proc_info_t pi = {0};
        aligned_only_reads = 0;
        assert(_UPT_find_proc_info(aligned_as, (uintptr_t)ptrace_indirect_personality, &pi, 1, ui)
               == 0);
        assert(aligned_only_reads >= 2);
        assert(pi.handler == 0x12345678u);
        _UPT_put_unwind_info(aligned_as, &pi, ui);
        const unw_word_t vdso = vdso_base();
        if (vdso) {
            char vdso_name[64];
            aligned_only_reads = 0;
            if (_UPT_find_proc_info(aligned_as, vdso, &pi, 1, ui) == 0)
                _UPT_put_unwind_info(aligned_as, &pi, ui);
            (void)_UPT_get_proc_name(aligned_as, vdso, vdso_name, sizeof(vdso_name), &off, ui);
            assert(aligned_only_reads > 0);
        }
        unw_destroy_addr_space(aligned_as);

        custom.access_mem = refuse_memory;
        unw_addr_space_t custom_as = unw_create_addr_space(&custom, 0);
        assert(custom_as);
        memory_status = -UNW_ESTOPUNWIND;
        memory_reads = 0;
        assert(_UPT_find_proc_info(custom_as, (uintptr_t)ptrace_indirect_personality, &pi, 1, ui)
               == -UNW_ESTOPUNWIND);
        assert(memory_reads > 0);
        unw_destroy_addr_space(custom_as);
    }
#endif
}
