/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native armhf ELF32 metadata for the local and generic namespaces: Thumb name offsets at
 * both ends of a function that adjoins another (`arm-thumb-name-bounds`, skipped with
 * --pinned), a Thumb boundary caller (`arm-exidx-return-ip`, skipped with --pinned),
 * EXIDX and DWARF procedure ranges and GOT for one function, the personality routine and
 * LSDA of an EXIDX entry (`arm-exidx-lsda`), and a missing IP. --range
 * and --by-ip honor the method word before any cursor (`arm-method-before-init`). */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <string.h>

#include "test_alloc.h"

/* The native Arm ABI exports a writable method word in each namespace. */
extern int UNW_OBJ(unwind_method);
extern void thumb_metadata(void);
extern void thumb_boundary_caller(void);
extern void generic_personality(void), generic_entry(void), compact_entry(void);
extern const char generic_data[];
static int g_boundary_pinned;

/* AAELF32 §5.5.3 tags Thumb function symbols. EHABI32 §6 sorts index
 * entries by the untagged function address. Make both formats describe
 * the same six-byte function so their range conventions can be compared. */
__asm__(".pushsection .text\n"
        ".thumb\n.balign 4\n"
        ".global thumb_metadata\n.type thumb_metadata, %function\n"
        ".thumb_func\nthumb_metadata:\n.fnstart\n"
        ".cfi_sections .debug_frame\n.cfi_startproc\n"
        "nop\nnop\nbx lr\n"
        ".cfi_endproc\n.fnend\n.size thumb_metadata, .-thumb_metadata\n"
        ".type thumb_adjacent, %function\n.thumb_func\nthumb_adjacent:\n"
        ".fnstart\n.cantunwind\nnop\n.fnend\n.size thumb_adjacent, .-thumb_adjacent\n"
        ".balign 4\n"
        ".global thumb_boundary_caller\n.type thumb_boundary_caller, %function\n"
        ".thumb_func\nthumb_boundary_caller:\n.fnstart\n"
        "push {r7, lr}\n"
        "bl thumb_boundary_callee\n"
        ".fnend\n.size thumb_boundary_caller, .-thumb_boundary_caller\n"
        ".global thumb_boundary_next\n.type thumb_boundary_next, %function\n"
        ".thumb_func\nthumb_boundary_next:\n.fnstart\n"
        "pop {r7, pc}\n"
        ".fnend\n.size thumb_boundary_next, .-thumb_boundary_next\n"
        ".popsection\n");

/* EHABI32 §§7.2 and 7.3. The generic entry has a word of unwinding instructions after
 * the first three, and the compact entry has handler data but no routine address. */
__asm__(".pushsection .text\n"
        ".arm\n.balign 4\n"
        ".global generic_personality\n.type generic_personality, %function\n"
        "generic_personality:\nbx lr\n"
        ".global generic_entry\n.type generic_entry, %function\n"
        "generic_entry:\n.fnstart\n"
        ".save {r4, r5, r6, r7, r8, r9, r10, lr}\n.pad #1024\n.pad #1024\nnop\nnop\n"
        ".personality generic_personality\n.handlerdata\n"
        ".global generic_data\ngeneric_data:\n.word 0x1234\n"
        ".text\n.fnend\n.size generic_entry, .-generic_entry\n"
        ".global compact_entry\n.type compact_entry, %function\n"
        "compact_entry:\n.fnstart\nnop\nnop\n"
        ".personalityindex 1\n.handlerdata\n.word 0\n"
        ".text\n.fnend\n.size compact_entry, .-compact_entry\n"
        ".popsection\n");

__attribute__((used, noinline)) static void thumb_boundary_callee(void)
{
    if (g_boundary_pinned)
        return;
    unw_context_t ctx;
    unw_cursor_t cursor;
    unw_word_t pc, off, base_off;
    char *name = test_alloc(64);
    char *path = test_alloc(256);
    assert(unw_getcontext(&ctx) == 0 && unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1 && unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
    assert(pc & 1u);
    assert(unw_get_proc_name(&cursor, name, 64, &off) == 0);
    assert(strcmp(name, "thumb_boundary_caller") == 0);
    assert(off == pc - (unw_word_t)thumb_boundary_caller);
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, (pc & ~1u) - 1,
                                      path, 256, &base_off, NULL) == 0);
    assert(unw_get_elf_filename(&cursor, path, 256, &off) == 0);
    assert(off == base_off + 2);
    free(path);
    free(name);
}

static int main_got(struct dl_phdr_info *image, size_t size, void *arg)
{
    (void)size;
    unw_word_t bias = 0;
#ifdef __FreeBSD__
    /* The executable comes first, with its path. Its dynamic section is not relocated. */
    bias = image->dlpi_addr;
#else
    if (*image->dlpi_name)
        return 0;
#endif
    for (ElfW(Half) i = 0; i < image->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = image->dlpi_phdr + i;
        if (ph->p_type != PT_DYNAMIC)
            continue;
        /* System V gABI, Dynamic Section. Linux relocates DT_PLTGOT. */
        const ElfW(Dyn) *dynamic = (void *)(image->dlpi_addr + ph->p_vaddr);
        for (; dynamic->d_tag != DT_NULL; ++dynamic)
            if (dynamic->d_tag == DT_PLTGOT) {
                *(unw_word_t *)arg = bias + dynamic->d_un.d_ptr;
                return 1;
            }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    if (argc == 2 && !pinned) {
        /* arm-method-before-init: no preceding cursor or address-space initialization. EHABI32 §6:
           the PREL31 zero points at the table, and the recipe is Finish. */
        unw_word_t index[] = {0, 0x80b0b0b0};
        unw_word_t pc = (unw_word_t)index;
        unw_proc_info_t pi;
        if (!strcmp(argv[1], "--range")) {
            assert(unw_get_proc_info_in_range(pc, pc + 8, 0, 0, pc, sizeof(index),
                                              unw_local_addr_space, pc, &pi, 0, NULL) ==
                   -UNW_ENOINFO);
            assert(UNW_OBJ(unwind_method) == 1); /* Arm DWARF only */
        } else {
            assert(!strcmp(argv[1], "--by-ip"));
            assert(unw_get_proc_info_by_ip(unw_local_addr_space, (unw_word_t)thumb_metadata,
                                           &pi, NULL) == -UNW_ENOINFO);
            assert(UNW_OBJ(unwind_method) == 0);
        }
        return 0;
    }
    unw_context_t ctx;
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0 && unw_init_local(&cursor, &ctx) == 0);
    unw_addr_space_t as = unw_local_addr_space;
    unw_word_t symbol = (unw_word_t)thumb_metadata;
    unw_word_t start = symbol & ~1u;
    assert(symbol == start + 1);
    const size_t name_len = 64;
    char *name = test_alloc(name_len);
    unw_word_t off = 123;
    assert(unw_get_proc_name_by_ip(as, symbol, name, name_len, &off, NULL) == 0);
    assert(strcmp(name, "thumb_metadata") == 0 && off == 0);
    const unw_word_t ip = start + 4;
    assert(unw_get_proc_name_by_ip(as, ip, name, name_len, &off, NULL) == 0);
    assert(strcmp(name, "thumb_metadata") == 0 && off == ip - symbol);
    /* AAELF32, Symbol Values. A Thumb symbol's value has bit zero set, but the
     * function starts at the even address and the next one ends its range. */
    const struct { unw_word_t ip; const char *name; unw_word_t off; } edges[] = {
        {start, "thumb_metadata", 0}, {start + 5, "thumb_metadata", 4},
        {start + 6, "thumb_adjacent", 0}, {start + 7, "thumb_adjacent", 0},
    };
    for (unsigned i = 0; !pinned && i < sizeof(edges) / sizeof(*edges); ++i) {
        assert(unw_get_proc_name_by_ip(as, edges[i].ip, name, name_len, &off, NULL) == 0);
        assert(strcmp(name, edges[i].name) == 0 && off == edges[i].off);
    }
    free(name);

    unw_word_t got = 0;
    assert(dl_iterate_phdr(main_got, &got) == 1 && got);
    for (int dwarf = 0; dwarf < 2; ++dwarf) {
        /* DWARF = 1, EXIDX = 4 in the pinned Arm ABI. Enabling both
         * selects the debug FDE for public procedure information. */
        UNW_OBJ(unwind_method) = dwarf ? 1 | 4 : 4;
        unw_proc_info_t pi = {0};
        assert(unw_get_proc_info_by_ip(as, ip, &pi, NULL) == 0);
        assert(pi.start_ip == start && pi.end_ip == start + (dwarf ? 6 : 5));
        assert(pi.gp == (dwarf ? got : 0));
        assert(pi.format == 0 && pi.unwind_info_size == 0 && pi.unwind_info == NULL);
    }
    UNW_OBJ(unwind_method) = 4;
    unw_proc_info_t pi = {0};
    assert(unw_get_proc_info_by_ip(as, (unw_word_t)generic_entry, &pi, NULL) == 0);
    assert(pi.handler == (unw_word_t)generic_personality);
    assert(pinned || pi.lsda == (unw_word_t)generic_data);
    memset(&pi, 0, sizeof(pi));
    assert(unw_get_proc_info_by_ip(as, (unw_word_t)compact_entry, &pi, NULL) == 0);
    assert(pi.handler == 0 && pi.lsda == 0);
    UNW_OBJ(unwind_method) = 1 | 4;
    unw_proc_info_t missing = {0};
    assert(unw_get_proc_info_by_ip(as, 1, &missing, NULL) == -UNW_ENOINFO);
    g_boundary_pinned = pinned;
    thumb_boundary_caller();
    return 0;
}
