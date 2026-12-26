// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native generic cursors use a private address space with the base library's
//! local memory, register, and procedure accessors.

use core::ffi::{c_char, c_int, c_void};
use reunwind_common_arm::{UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwProcInfo, UnwWord};

reunwind_cabi_common::native_generic_space!(reunwind_common_arm, "arm", crate::_Uarm_unwind_method);
pub(super) use space::{is_local_space, local_space_for_base, space_for_base};

// EHABI32 §5 and libunwind's Arm GNU/Linux ABI baseline. The base library
// owns the retained ELF32 debug descriptors used by both symbol namespaces.
unsafe extern "C" {
    #[link_name = "_ULarm_set_cache_size"]
    pub(super) fn set_cache_size(space: *mut c_void, size: usize, flag: c_int) -> c_int;
    #[link_name = "_ULarm_get_proc_info_in_range"]
    pub(super) fn get_proc_info_in_range(
        start: UnwWord,
        end: UnwWord,
        eh_frame: UnwWord,
        eh_len: UnwWord,
        exidx: UnwWord,
        exidx_len: UnwWord,
        space: *mut c_void,
        ip: UnwWord,
        info: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
    ) -> c_int;
    #[link_name = "_ULarm_search_unwind_table"]
    pub(super) fn search_unwind_table(
        space: *mut c_void,
        ip: UnwWord,
        di: *mut UnwDynInfo,
        info: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
    ) -> c_int;
    #[link_name = "_ULarm_dwarf_search_unwind_table"]
    pub(super) fn dwarf_search_unwind_table(
        space: *mut c_void,
        ip: UnwWord,
        di: *mut UnwDynInfo,
        info: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
    ) -> c_int;
    #[link_name = "_ULarm_dwarf_find_unwind_table"]
    pub(super) fn dwarf_find_unwind_table(
        edi: *mut UnwElfDynInfo,
        space: *mut c_void,
        path: *const c_char,
        segbase: UnwWord,
        mapoff: UnwWord,
        ip: UnwWord,
    ) -> c_int;
    fn _ULarm_dwarf_find_debug_frame(
        found: c_int,
        di: *mut UnwDynInfo,
        ip: UnwWord,
        segbase: UnwWord,
        path: *const c_char,
        start: UnwWord,
        end: UnwWord,
    ) -> c_int;
}

#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_dwarf_find_debug_frame(
    found: c_int,
    di: *mut UnwDynInfo,
    ip: UnwWord,
    segbase: UnwWord,
    path: *const c_char,
    start: UnwWord,
    end: UnwWord,
) -> c_int {
    // SAFETY: Both libraries use the Arm C ABI and the same descriptor lifetime.
    unsafe { _ULarm_dwarf_find_debug_frame(found, di, ip, segbase, path, start, end) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _Uarm_init_local(cursor: *mut UnwCursor, context: *mut c_void) -> c_int {
    // SAFETY: The caller supplies public cursor storage and a captured Arm context.
    unsafe { _Uarm_init_local2(cursor, context, 0) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _Uarm_init_local2(
    cursor: *mut UnwCursor,
    context: *mut c_void,
    flags: c_int,
) -> c_int {
    super::init_unwind_method();
    // SAFETY: The caller supplies the context for the given flags, validated by init_local.
    unsafe { super::remote::init_local(cursor, space::LOCAL.as_ptr(), context, flags, true) }
}
