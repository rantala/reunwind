/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 DWARF table fixture for libunwind.so.11 and
 * libunwind-aarch64.so.11 under QEMU: the ELF image and DWARF table exports
 * find a function's bounds and GP, with and without unwind info. */

#include <assert.h>
#include <libunwind.h>
#include <sys/mman.h>
#include <unistd.h>

#include "test_alloc.h"

/* AArch64 ELF helper ABI, libunwind_i.h and dwarf.h. */
struct elf_image {
    void *image;
    size_t size;
};
struct elf_dyn_info {
    struct elf_image ei;
    unw_dyn_info_t di_cache;
    unw_dyn_info_t di_debug;
};
extern int _Uaarch64_get_elf_image(unw_addr_space_t, struct elf_image *, pid_t,
                                   unw_word_t, unsigned long *, unsigned long *,
                                   char *, size_t, void *);
extern int UNW_OBJ(dwarf_find_unwind_table)(struct elf_dyn_info *, unw_addr_space_t,
                                            const char *, unw_word_t, unw_word_t, unw_word_t);
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

extern char function_start[];
__asm__(".pushsection .text\n"
        ".balign 4\n"
        "function_start:\n"
        ".cfi_startproc\n"
        "nop\n"
        "ret\n"
        ".cfi_endproc\n"
        ".popsection\n");

int main(void)
{
    struct elf_dyn_info edi = {0};
    unsigned long segbase, mapoff;
    const size_t path_len = 512;
    char *path = test_alloc(path_len);
    unw_word_t ip = (unw_word_t)function_start + 4;
    unw_addr_space_t as = unw_local_addr_space;

    /* proc(5) has no directory for a negative process ID. */
    assert(_Uaarch64_get_elf_image(as, &edi.ei, -1, ip, &segbase, &mapoff, NULL, 0,
                                NULL) == -UNW_EUNSPEC);
    assert(_Uaarch64_get_elf_image(as, &edi.ei, getpid(), ip, &segbase, &mapoff,
                                   path, path_len, NULL) == 0);
    edi.di_cache.format = edi.di_debug.format = -1;
    assert(UNW_OBJ(dwarf_find_unwind_table)(&edi, as, path, segbase, mapoff, ip) == 1);
    free(path);
    assert(edi.di_cache.format == UNW_INFO_FORMAT_REMOTE_TABLE);
    assert(edi.di_cache.gp != 0);
    for (int need = 0; need <= 1; ++need) {
        unw_proc_info_t pi = {.gp = edi.di_cache.gp};
        assert(UNW_OBJ(dwarf_search_unwind_table)(as, ip, &edi.di_cache, &pi, need, NULL) == 0);
        assert(pi.start_ip == (unw_word_t)function_start && pi.end_ip == (unw_word_t)function_start + 8);
        assert((pi.unwind_info != NULL) == need);
        assert(pi.gp == edi.di_cache.gp);
        assert(pi.format == (need ? UNW_INFO_FORMAT_TABLE : 0));
        assert((pi.unwind_info_size > 0) == need);
        if (need)
            unw_get_accessors(as)->put_unwind_info(as, &pi, NULL);
    }
    unw_proc_info_t missing = {0};
    assert(UNW_OBJ(dwarf_search_unwind_table)(as, edi.di_cache.start_ip, &edi.di_cache,
                                             &missing, 0, NULL) == -UNW_ENOINFO);
    assert(munmap(edi.ei.image, edi.ei.size) == 0);
    return 0;
}
