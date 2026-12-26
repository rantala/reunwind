// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_os = "linux"))]

#[cfg(not(test))]
extern crate reunwind_panic;

#[cfg(target_arch = "x86")]
mod native;
use reunwind_common_x86::remote;

use core::ffi::{c_char, c_int, c_void};
use core::mem::MaybeUninit;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicPtr;

use reunwind_cabi_common::{addr_space, dwarf, dwarf32};
use reunwind_common_x86::UnwAddrSpace;
#[cfg(target_arch = "x86")]
pub use reunwind_common_x86::native::{_UIx86_debug_level, _Ux86_get_exe_image_path};
pub use reunwind_common_x86::{
    _Ux86_flush_cache, _Ux86_get_accessors, _Ux86_get_elf_image, _Ux86_is_fpreg, _Ux86_regname,
    _Ux86_strerror,
};
use reunwind_common_x86::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord,
};
use reunwind_core::UnwDynInfoFormat;
use reunwind_core::UnwindError;

/// Foreign-host libunwind has no local i386 address space.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub static _Ux86_local_addr_space: AtomicPtr<UnwAddrSpace> = AtomicPtr::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_create_addr_space(
    acc: *mut UnwAccessors,
    byteorder: c_int,
) -> UnwAddrSpacePtr {
    // SAFETY: Forwards the caller's accessor table and byte order.
    unsafe { addr_space::create_addr_space(acc, byteorder) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::destroy_addr_space(as_ptr) }
}

// libunwind's UNW_REMOTE_ONLY ABI includes the legacy init_local entry point.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_init_local(_cursor: *mut UnwCursor, _uc: *mut c_void) -> c_int {
    UnwindError::Invalid.to_c_return()
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
/// For either native local handle, `arg` must point to a captured i386 context.
pub unsafe extern "C" fn _Ux86_init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // Both native namespaces accept a context here (unw_init_remote(3)).
    // Their access_reg callbacks instead require an initialized cursor.
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject a
    // foreign space before the first callback. A cursor retains its space
    // for private cache and register access.
    //
    // SAFETY: A non-null handle refers to a live address space for this call.
    match unsafe { UnwAddrSpace::locality(as_ptr) } {
        None => return UnwindError::Invalid.to_c_return(),
        #[cfg(target_arch = "x86")]
        Some(true) => {
            // SAFETY: The caller supplies the capture for the selected local space.
            return unsafe { remote::init_local(cursor, as_ptr, arg, 0, true) };
        }
        Some(_) => {}
    }
    // SAFETY: Forwards C ABI pointers to validated remote cursor initializer.
    unsafe { remote::init_remote(cursor, as_ptr, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated step routine.
    unsafe { remote::step(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated resume routine.
    unsafe { remote::resume(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register read routine.
    unsafe { remote::get_reg(cursor, reg, valp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_set_reg(cursor: *mut UnwCursor, reg: c_int, val: UnwWord) -> c_int {
    // SAFETY: Forwards C ABI pointer to validated register write routine.
    unsafe { remote::set_reg(cursor, reg, val) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwFpreg,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated fpreg read routine.
    unsafe { remote::get_fpreg(cursor, reg, valp) }
}

// libunwind-x86.h defines a 16-byte union of byte arrays. The i386 psABI §2.2.3
// passes it on the stack, while the AMD64 psABI §3.2.3 passes it in two integer registers.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_set_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: MaybeUninit<UnwFpreg>,
) -> c_int {
    // SAFETY: Forwards C ABI cursor to the floating-point register write routine.
    unsafe { remote::set_fpreg(cursor, reg, value) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_save_loc(
    cursor: *mut UnwCursor,
    reg: c_int,
    locp: *mut UnwSaveLoc,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated save-loc query routine.
    unsafe { remote::get_save_loc(cursor, reg, locp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated signal-frame probe.
    unsafe { remote::is_signal_frame(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated PLT check.
    unsafe { remote::is_plt_entry(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_proc_info(
    cursor: *mut UnwCursor,
    pip: *mut UnwProcInfo,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info routine.
    unsafe { remote::get_proc_info(cursor, pip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { addr_space::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_proc_info_in_range(
    start_ip: UnwWord,
    end_ip: UnwWord,
    eh_frame_table: UnwWord,
    eh_frame_table_len: UnwWord,
    exidx_frame_table: UnwWord,
    exidx_frame_table_len: UnwWord,
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "x86")]
    if let Some(space) = native::space_for_base(as_ptr) {
        // SAFETY: The base can interpret this handle and the caller's ABI arguments.
        return unsafe {
            native::get_proc_info_in_range(
                start_ip,
                end_ip,
                eh_frame_table,
                eh_frame_table_len,
                exidx_frame_table,
                exidx_frame_table_len,
                space,
                ip,
                pi,
                need_unwind_info,
                arg,
            )
        };
    }
    // SAFETY: Forwards C ABI arguments to validated range lookup routine.
    unsafe {
        dwarf::get_proc_info_in_range(
            start_ip,
            end_ip,
            eh_frame_table,
            eh_frame_table_len,
            exidx_frame_table,
            exidx_frame_table_len,
            as_ptr,
            ip,
            pi,
            need_unwind_info,
            arg,
        )
    }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name lookup.
    unsafe { remote::get_proc_name(cursor, buf, len, offp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_proc_name_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name-by-ip lookup.
    unsafe { addr_space::get_proc_name_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename lookup.
    unsafe { remote::get_elf_filename(cursor, buf, len, offp) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_get_elf_filename_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename-by-ip lookup.
    unsafe { addr_space::get_elf_filename_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_reg_states_iterate(
    cursor: *mut UnwCursor,
    cb: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI arguments to validated register-state iterator.
    unsafe { remote::reg_states_iterate(cursor, cb, token) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_apply_reg_state(
    cursor: *mut UnwCursor,
    reg_states_data: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register-state applier.
    unsafe { remote::apply_reg_state(cursor, reg_states_data) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_set_caching_policy(as_ptr: UnwAddrSpacePtr, policy: c_int) -> c_int {
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { addr_space::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    #[cfg(target_arch = "x86")]
    if native::is_local_space(as_ptr) {
        // A foreign base sizes its own local cache, never this generic
        // space through its private layout.
        let space = native::local_space_for_base();
        // SAFETY: The native library implements the fixed local cache capacity for both spaces.
        return unsafe { native::set_cache_size(space, size, flag) };
    }
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { addr_space::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { addr_space::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    #[cfg(target_arch = "x86")]
    if let Some(space) = native::space_for_base(as_ptr) {
        // SAFETY: The base can interpret this handle and the caller's ABI arguments.
        return unsafe { native::find_unwind_table(edi, space, path, segbase, mapoff, ip) };
    }
    // SAFETY: Forwards C ABI pointers to validated ELF unwind table discovery.
    unsafe { dwarf32::find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "x86")]
    if let Some(space) = native::space_for_base(as_ptr) {
        // SAFETY: The base can interpret this handle and the caller's ABI arguments.
        return unsafe {
            native::dwarf_search_unwind_table(space, ip, di, pi, need_unwind_info, arg)
        };
    }
    // SAFETY: Forwards C ABI pointers to the shared table search routine.
    let rc = unsafe { dwarf::dwarf_search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) };
    if rc == 0 && need_unwind_info == 0 && !pi.is_null() {
        // SAFETY: The successful table lookup wrote a valid descriptor at pi. With no FDE
        // requested, expose libunwind's DWARF procedure format independently of table encoding.
        unsafe { (*pi).format = UnwDynInfoFormat::Table as c_int };
    }
    rc
}
