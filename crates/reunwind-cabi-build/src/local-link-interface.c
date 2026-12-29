/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* ELF symbols imported by the native generic libraries from libunwind.so.11,
 * per the corresponding libunwind Linux ABI baselines
 * (vendor/libunwind/src/abi/<arch>/linux-gnu/). Argument types are
 * intentionally omitted: only symbol names, binding, and symbol type enter
 * the link interface. The loader supplies the real definitions.
 */
#define JOIN_INNER(a, b) a##b
#define JOIN(a, b) JOIN_INNER(a, b)
#define LOCAL(name) JOIN(LOCAL_PREFIX, name)
#define FUNCTION(name) void LOCAL(name)(void); void LOCAL(name)(void) {}

extern void *LOCAL(local_addr_space);
void *LOCAL(local_addr_space);
FUNCTION(init_local2)
FUNCTION(set_caching_policy)
FUNCTION(set_cache_size)
FUNCTION(set_iterate_phdr_function)
FUNCTION(get_proc_info_in_range)
FUNCTION(dwarf_search_unwind_table)

#if defined(__i386__) || defined(__arm__)
void _U_dyn_info_list_addr(void);
void _U_dyn_info_list_addr(void) {}
FUNCTION(dwarf_find_unwind_table)
#else
FUNCTION(step)
FUNCTION(resume)
FUNCTION(get_reg)
FUNCTION(set_reg)
FUNCTION(get_fpreg)
FUNCTION(set_fpreg)
FUNCTION(get_save_loc)
FUNCTION(is_signal_frame)
FUNCTION(is_plt_entry)
FUNCTION(get_proc_info)
FUNCTION(get_proc_name)
FUNCTION(get_elf_filename)
FUNCTION(reg_states_iterate)
FUNCTION(apply_reg_state)
#endif

#if defined(__i386__)
void _Ux86_setcontext(void);
void _Ux86_setcontext(void) {}
#endif
#if defined(__arm__)
FUNCTION(search_unwind_table)
#endif
#if defined(__aarch64__) || defined(__arm__)
FUNCTION(dwarf_find_debug_frame)
#endif
