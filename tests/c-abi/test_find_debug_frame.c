/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Indexed .debug_frame fixture for dwarf_find_debug_frame, linked with find_debug_frame.S
 * against the local libunwind.so.11 (-DUNW_LOCAL_ONLY) and the generic library on x86-64
 * (as a PIE) and native AArch64. It checks the returned table, procedure bounds and a miss
 * before the range. verify-phase0.sh also runs a stripped copy with --missing, expecting no
 * table, and a copy split through .gnu_debuglink. The generic build uses the host-local
 * TABLE descriptor with another address space. A simulated negative load bias, 256 bytes
 * below the link address, must still yield an FDE that covers the relocated instruction
 * range in both local and generic lookups.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <libunwind.h>
#include <string.h>

extern void debug_frame_target(void);
extern const char debug_frame_target_end[];
extern int UNW_OBJ(dwarf_find_debug_frame)(int, unw_dyn_info_t *, unw_word_t, unw_word_t,
                                           const char *, unw_word_t, unw_word_t);
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

int main(int argc, char **argv)
{
    Dl_info image;
    unw_word_t ip = (unw_word_t)debug_frame_target;
    unw_word_t end = (unw_word_t)debug_frame_target_end;
    assert(dladdr((void *)ip, &image));
    unw_word_t base = (unw_word_t)image.dli_fbase;
    unw_dyn_info_t di = {.format = -1};
    assert(UNW_OBJ(dwarf_find_debug_frame)(0, &di, ip, base, "/nonexistent", base, end) == 0);
    assert(UNW_OBJ(dwarf_find_debug_frame)(1, &di, ip, base, "/nonexistent", base, end) == 1);
    assert(di.format == -1);
    int found = UNW_OBJ(dwarf_find_debug_frame)(0, &di, ip, base, image.dli_fname, base, end);
    if (argc > 1 && strcmp(argv[1], "--missing") == 0) {
        assert(found == 0 && di.format == -1);
        return 0;
    }
    assert(found == 1);
    assert(di.format == UNW_INFO_FORMAT_TABLE && di.start_ip == base && di.end_ip == end);
    assert(di.u.ti.segbase == base && di.u.ti.table_len == 7);
    unw_proc_info_t pi = {0};
    assert(UNW_OBJ(dwarf_search_unwind_table)(unw_local_addr_space, end - 1, &di, &pi, 0, NULL) == 0);
    assert(pi.start_ip == ip && pi.end_ip == end);
    assert(UNW_OBJ(dwarf_search_unwind_table)(unw_local_addr_space, ip - 4, &di, &pi, 0, NULL)
           == -UNW_ENOINFO);
#ifndef UNW_LOCAL_ONLY
    /* TABLE descriptors from the generic helper remain host-local when
     * used with another address space, as specified by libunwind-dynamic(3). */
    unw_addr_space_t remote = unw_create_addr_space(unw_get_accessors(unw_local_addr_space), 0);
    assert(remote);
    unw_proc_info_t result = {0};
    assert(UNW_OBJ(dwarf_search_unwind_table)(remote, end - 1, &di, &result, 1, NULL) == 0);
    assert(result.start_ip == ip && result.end_ip == end);
    assert(result.unwind_info && result.unwind_info_size > 0);
    unw_get_accessors(remote)->put_unwind_info(remote, &result, NULL);
    unw_destroy_addr_space(remote);
#endif
    /* System V gABI Ch. 5, Base Address. Model the same PIE loaded
       256 bytes below its link address. The index keeps link-time PCs. */
    const unw_word_t bias = (unw_word_t)-0x100;
    const unw_word_t low_ip = ip - base + bias, low_end = end - base + bias;
    assert(low_ip < ip - base);
    unw_dyn_info_t low = {.format = -1};
    assert(UNW_OBJ(dwarf_find_debug_frame)(0, &low, low_ip, bias, image.dli_fname,
                                          low_ip, low_end) == 1);
    assert(UNW_OBJ(dwarf_search_unwind_table)(unw_local_addr_space, low_end - 1,
                                             &low, &pi, 0, NULL) == 0);
    assert(pi.start_ip == low_ip && pi.end_ip == low_end);
    return 0;
}
