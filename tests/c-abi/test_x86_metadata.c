/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native i386 local metadata via libunwind.so.11 and libunwind-x86.so.11:
 * names, filenames, proc info and GP, ELF image and DWARF table helpers, a
 * custom iterate_phdr and .debug_frame-only CFI (skipped with `--pinned`). */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "test_alloc.h"

/* i386 ELF helper ABI from the GNU/Linux libunwind.abi declarations. */
struct elf_image {
    void *image;
    size_t size;
};
struct elf_dyn_info {
    struct elf_image ei;
    unw_dyn_info_t di_cache;
    unw_dyn_info_t di_debug;
};
extern int _Ux86_get_elf_image(unw_addr_space_t, struct elf_image *, pid_t,
                                   unw_word_t, unsigned long *, unsigned long *,
                                   char *, size_t, void *);
extern int UNW_OBJ(dwarf_find_unwind_table)(struct elf_dyn_info *, unw_addr_space_t,
                                            const char *, unw_word_t, unw_word_t, unw_word_t);
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

extern void eh_procedure(void), debug_procedure(void);

/* DWARF 5 §6.4. Use one function described by .eh_frame and another
 * described only by .debug_frame. Their byte ranges are known exactly. */
__asm__(".pushsection .text\n"
        ".type eh_procedure,@function\neh_procedure:\n"
        ".cfi_startproc\nnop\nret\n.cfi_endproc\n"
        ".size eh_procedure,.-eh_procedure\n"
        ".cfi_sections .debug_frame\n"
        ".type debug_procedure,@function\ndebug_procedure:\n"
        ".cfi_startproc\nnop\nret\n.cfi_endproc\n"
        ".size debug_procedure,.-debug_procedure\n"
        ".popsection\n");

static int count_calls;
static int iterate(unw_iterate_phdr_callback_t visit, void *arg)
{
    ++count_calls;
    return dl_iterate_phdr(visit, arg);
}

static void check_range(unw_word_t start)
{
    unw_proc_info_t pi = {0};
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, start + 1, &pi, NULL) == 0);
    assert(pi.start_ip == start && pi.end_ip == start + 2);
    assert(pi.unwind_info == NULL && pi.unwind_info_size == 0);
}

/* System V gABI, Program Header and Dynamic Section; LSB §10.6.2. */
static int check_object(struct dl_phdr_info *obj, size_t size, void *arg)
{
    (void)size;
    unw_word_t start = *(unw_word_t *)arg;
    int match = 0;
    const ElfW(Phdr) *eh = NULL;
    unw_word_t got = 0;
    for (ElfW(Half) i = 0; i < obj->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = obj->dlpi_phdr + i;
        unw_word_t addr = obj->dlpi_addr + ph->p_vaddr;
        if (ph->p_type == PT_LOAD && start >= addr && start - addr < ph->p_memsz)
            match = 1;
        if (ph->p_type == PT_GNU_EH_FRAME)
            eh = ph;
        if (ph->p_type == PT_DYNAMIC) {
            for (const ElfW(Dyn) *dyn = (void *)addr; dyn->d_tag != DT_NULL; ++dyn)
                if (dyn->d_tag == DT_PLTGOT)
                    got = dyn->d_un.d_ptr;
        }
    }
    if (!match)
        return 0;
    assert(eh && got);
    unw_proc_info_t pi = {0};
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, start, &pi, NULL) == 0);
    assert(pi.gp == got && pi.format == 0);
    assert(unw_get_proc_info_in_range(start, start + 2, obj->dlpi_addr + eh->p_vaddr,
                                      eh->p_memsz, 0, 0, unw_local_addr_space,
                                      start, &pi, 0, NULL) == 0);
    assert(pi.start_ip == start && pi.end_ip == start + 2 && pi.unwind_info == NULL);
    return 1;
}

static void check_tables(int debug)
{
    unw_addr_space_t as = unw_local_addr_space;
    struct elf_dyn_info image = {0};
    unsigned long segbase, mapoff;
    const size_t path_len = 512;
    char *path = test_alloc(path_len);
    const unw_word_t start = (unw_word_t)eh_procedure;
    /* proc(5) has no directory for a negative process ID. */
    assert(_Ux86_get_elf_image(as, &image.ei, -1, start, &segbase, &mapoff, NULL, 0,
                                NULL) == -UNW_EUNSPEC);
    assert(_Ux86_get_elf_image(as, &image.ei, getpid(), start, &segbase,
                               &mapoff, path, path_len, NULL) == 0);
    image.di_cache.format = image.di_debug.format = -1;
    assert(UNW_OBJ(dwarf_find_unwind_table)(&image, as, path, segbase, mapoff, start) == 1);
    free(path);
    assert(image.di_cache.format == UNW_INFO_FORMAT_REMOTE_TABLE && image.di_cache.gp);
    for (int need = 0; need <= 1; ++need) {
        unw_proc_info_t pi = {.gp = image.di_cache.gp};
        assert(UNW_OBJ(dwarf_search_unwind_table)(as, start + 1, &image.di_cache,
                                                  &pi, need, NULL) == 0);
        assert(pi.start_ip == start && pi.end_ip == start + 2 && pi.gp == image.di_cache.gp);
        assert(pi.format == (need ? UNW_INFO_FORMAT_TABLE : 0));
        assert((pi.unwind_info != NULL) == need && (pi.unwind_info_size > 0) == need);
        if (need)
            unw_get_accessors(as)->put_unwind_info(as, &pi, NULL);
    }
    assert(munmap(image.ei.image, image.ei.size) == 0);
    if (debug) {
        /* The descriptor keeps file-only CFI alive after releasing the ELF map. */
        const unw_word_t debug_ip = (unw_word_t)debug_procedure;
        unw_proc_info_t pi = {0};
        assert(image.di_debug.format == UNW_INFO_FORMAT_TABLE);
        assert(UNW_OBJ(dwarf_search_unwind_table)(as, debug_ip + 1, &image.di_debug,
                                                  &pi, 1, NULL) == 0);
        assert(pi.start_ip == debug_ip && pi.end_ip == debug_ip + 2);
        assert(pi.unwind_info && pi.unwind_info_size > 0);
        unw_get_accessors(as)->put_unwind_info(as, &pi, NULL);
    }
}

int main(int argc, char **argv)
{
    (void)argv;
    unw_word_t start = (unw_word_t)eh_procedure;
    const size_t name_len = 256;
    char *name = test_alloc(name_len);
    unw_word_t off = 0;
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, start + 1, name,
                                   name_len, &off, NULL) == 0);
    assert(strcmp(name, "eh_procedure") == 0 && off == 1);
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, start, name,
                                      name_len, &off, NULL) == 0);
    assert(name[0] && off);
    free(name);
    check_range(start);
    check_tables(argc == 1);
    assert(dl_iterate_phdr(check_object, &start) == 1);
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate);
    check_range(start);
    assert(count_calls > 0);
    if (argc == 1)
        check_range((unw_word_t)debug_procedure);
    return 0;
}
