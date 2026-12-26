// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native generic cursors use a private address space with the base library's
//! local memory, register, and procedure accessors.

use core::ffi::{c_char, c_int, c_void};
use reunwind_common_x86::{UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwProcInfo, UnwWord};

reunwind_cabi_common::native_generic_space!(reunwind_common_x86, "x86");
pub(super) use space::{is_local_space, local_space_for_base, space_for_base};

/// Accessors that read this library's cursor layout.
mod context {
    use core::ffi::{c_int, c_void};
    use reunwind_common_x86::{UnwAddrSpacePtr, UnwCursor, remote::context};

    pub(super) use context::{access_fpreg, access_reg};

    unsafe extern "C" {
        fn _Ux86_setcontext(context: *const c_void) -> c_int;
    }

    // SAFETY: The caller requests transfer to a live local frame in this thread.
    pub(super) unsafe extern "C" fn resume(
        _: UnwAddrSpacePtr,
        cursor: *mut UnwCursor,
        _: *mut c_void,
    ) -> c_int {
        // SAFETY: The caller owns the live continuation. The base library supplies setcontext.
        unsafe { context::resume_local(cursor, _Ux86_setcontext) }
    }
}

// The local DSO owns retained ELF32 debug descriptors for both symbol namespaces.
unsafe extern "C" {
    #[link_name = "_ULx86_set_cache_size"]
    pub(super) fn set_cache_size(space: *mut c_void, size: usize, flag: c_int) -> c_int;
    #[link_name = "_ULx86_get_proc_info_in_range"]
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
    #[link_name = "_ULx86_dwarf_search_unwind_table"]
    pub(super) fn dwarf_search_unwind_table(
        space: *mut c_void,
        ip: UnwWord,
        di: *mut UnwDynInfo,
        info: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
    ) -> c_int;
    #[link_name = "_ULx86_dwarf_find_unwind_table"]
    pub(super) fn find_unwind_table(
        edi: *mut UnwElfDynInfo,
        space: *mut c_void,
        path: *const c_char,
        segbase: UnwWord,
        mapoff: UnwWord,
        ip: UnwWord,
    ) -> c_int;
}

// SAFETY: The caller provides writable cursor storage and a captured context.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _Ux86_init_local(cursor: *mut UnwCursor, context: *mut c_void) -> c_int {
    // SAFETY: The caller supplies public cursor storage and a captured i386 context.
    unsafe { _Ux86_init_local2(cursor, context, 0) }
}

// SAFETY: The context matches the given flags and outlives the cursor.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _Ux86_init_local2(
    cursor: *mut UnwCursor,
    context: *mut c_void,
    flags: c_int,
) -> c_int {
    // SAFETY: The caller supplies the context for the given flags, validated by init_local.
    unsafe { super::remote::init_local(cursor, space::LOCAL.as_ptr(), context, flags, true) }
}
