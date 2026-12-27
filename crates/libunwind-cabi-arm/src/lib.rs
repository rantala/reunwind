// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg(all(
    any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "arm", any(target_os = "linux", target_os = "freebsd"))
    ),
    target_endian = "little"
))]

#[cfg(not(test))]
extern crate reunwind_panic;

#[cfg(target_arch = "arm")]
mod native;
use reunwind_common_arm::{remote, tables};

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::AtomicI32;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicPtr;
#[cfg(target_arch = "x86_64")]
use reunwind_common_arm::UnwAddrSpace;
#[cfg(target_arch = "arm")]
pub use reunwind_common_arm::native::{_UIarm_debug_level, _Uarm_get_exe_image_path};

use reunwind_cabi_common::addr_space;
pub use reunwind_common_arm::{
    _Uarm_flush_cache, _Uarm_get_accessors, _Uarm_get_elf_image, _Uarm_is_fpreg, _Uarm_regname,
    _Uarm_strerror,
};
use reunwind_common_arm::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord,
};
#[cfg(target_arch = "x86_64")]
use reunwind_core::UnwindError;

/// Foreign-host libunwind has no local Arm address space.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub static _Uarm_local_addr_space: AtomicPtr<UnwAddrSpace> = AtomicPtr::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_create_addr_space(
    acc: *mut UnwAccessors,
    byteorder: c_int,
) -> UnwAddrSpacePtr {
    init_unwind_method();
    // SAFETY: Forwards the caller's accessor table and byte order.
    let space = unsafe { addr_space::create_addr_space(acc, byteorder) };
    #[cfg(target_arch = "arm")]
    if !space.is_null() {
        // SAFETY: The newly allocated address space is exclusively owned until returned.
        unsafe { (*space).arm_unwind_method = Some(&_Uarm_unwind_method) };
    }
    space
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::destroy_addr_space(as_ptr) }
}

// libunwind's UNW_REMOTE_ONLY ABI includes the legacy init_local entry point.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn _Uarm_init_local(_cursor: *mut UnwCursor, _uc: *mut c_void) -> c_int {
    UnwindError::Invalid.to_c_return()
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
pub unsafe extern "C" fn _Uarm_init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "arm")]
    {
        if native::is_local_space(as_ptr) {
            // SAFETY: The argument is a native context when using the local address space.
            return unsafe { native::_Uarm_init_local(cursor, arg) };
        }
    }
    init_unwind_method();
    // SAFETY: Forwards C ABI pointers to validated remote cursor initializer.
    unsafe { remote::init_remote(cursor, as_ptr, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated step routine.
    unsafe { remote::step(cursor, &_Uarm_unwind_method) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated resume routine.
    unsafe { remote::resume(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_get_reg(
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
pub unsafe extern "C" fn _Uarm_set_reg(cursor: *mut UnwCursor, reg: c_int, val: UnwWord) -> c_int {
    // SAFETY: Forwards C ABI pointer to validated register write routine.
    unsafe { remote::set_reg(cursor, reg, val) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_get_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwFpreg,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated fpreg read routine.
    unsafe { remote::get_fpreg(cursor, reg, valp) }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    // SAFETY: C callers use the SysV long double argument layout.
    // AMD64 System V psABI v1.0 §3.2.3: C passes the 3rd argument `long double`
    // (X87/X87UP -> MEMORY class) on the stack at `[rsp + 8]`, not in `%rdx:%rcx`.
    // Load its address into `%rdx` and tail-call `set_fpreg_by_ptr(cursor, reg, valp)`.
    core::arch::naked_asm!(
        "lea rdx, [rsp + 8]",
        "jmp {target}",
        target = sym remote::set_fpreg_by_ptr,
    );
}

// AAPCS32 §7.1.2.3 passes C long double in a VFP register on armhf.
#[cfg(target_arch = "arm")]
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_set_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    mut value: UnwFpreg,
) -> c_int {
    // SAFETY: The caller supplies an initialized cursor and value is live for this call.
    unsafe { remote::set_fpreg_by_ptr(cursor, reg, &mut value) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_get_save_loc(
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
pub unsafe extern "C" fn _Uarm_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated signal-frame probe.
    unsafe { remote::is_signal_frame(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated PLT check.
    unsafe { remote::is_plt_entry(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_get_proc_info(
    cursor: *mut UnwCursor,
    pip: *mut UnwProcInfo,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info routine.
    unsafe { remote::get_proc_info(cursor, pip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    init_unwind_method();
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe {
        addr_space::get_proc_info_by_ip_with(
            as_ptr,
            ip,
            pip,
            arg,
            reunwind_common_arm::tables::search_unwind_table,
        )
    }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_get_proc_info_in_range(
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
    init_unwind_method();
    #[cfg(target_arch = "arm")]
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
        tables::get_proc_info_in_range(
            &_Uarm_unwind_method,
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
pub unsafe extern "C" fn _Uarm_get_proc_name(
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
pub unsafe extern "C" fn _Uarm_get_proc_name_by_ip(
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
pub unsafe extern "C" fn _Uarm_get_elf_filename(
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
pub unsafe extern "C" fn _Uarm_get_elf_filename_by_ip(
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
pub unsafe extern "C" fn _Uarm_reg_states_iterate(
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
pub unsafe extern "C" fn _Uarm_apply_reg_state(
    cursor: *mut UnwCursor,
    reg_states_data: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register-state applier.
    unsafe { remote::apply_reg_state(cursor, reg_states_data) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_set_caching_policy(as_ptr: UnwAddrSpacePtr, policy: c_int) -> c_int {
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { addr_space::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    #[cfg(target_arch = "arm")]
    if native::is_local_space(as_ptr) {
        // A foreign base sizes its own local cache, never this generic
        // space through its private layout.
        let space = native::local_space_for_base();
        // SAFETY: The native local space uses the base library's bounded cache sizing contract.
        return unsafe { native::set_cache_size(space, size, flag) };
    }
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { addr_space::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { addr_space::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    #[cfg(target_arch = "arm")]
    if let Some(space) = native::space_for_base(as_ptr) {
        // SAFETY: The base can interpret this handle and the caller's ABI arguments.
        return unsafe { native::dwarf_find_unwind_table(edi, space, path, segbase, mapoff, ip) };
    }
    // SAFETY: Forwards C ABI pointers to validated ELF unwind table discovery.
    unsafe { tables::dwarf_find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "arm")]
    if let Some(space) = native::space_for_base(as_ptr) {
        // SAFETY: The base can interpret this handle and the caller's ABI arguments.
        return unsafe {
            native::dwarf_search_unwind_table(space, ip, di, pi, need_unwind_info, arg)
        };
    }
    // SAFETY: Forwards the C caller's pointers and callback argument.
    unsafe { tables::dwarf_search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uarm_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "arm")]
    if let Some(space) = native::space_for_base(as_ptr) {
        // SAFETY: The base can interpret this handle and the caller's ABI arguments.
        return unsafe { native::search_unwind_table(space, ip, di, pi, need_unwind_info, arg) };
    }
    // SAFETY: Forwards the C caller's pointers and callback argument.
    unsafe { tables::search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) }
}

fn init_unwind_method() {
    use core::sync::atomic::AtomicBool;
    static INIT: AtomicBool = AtomicBool::new(false);
    reunwind_common_arm::init_unwind_method(&_Uarm_unwind_method, &INIT);
}

// libunwind ARM ABI (tdep-arm/libunwind_i.h) defines the enabled method bits.
const METHOD_ALL: c_int = 0xff;

#[unsafe(no_mangle)]
pub static _Uarm_unwind_method: AtomicI32 = AtomicI32::new(METHOD_ALL);
