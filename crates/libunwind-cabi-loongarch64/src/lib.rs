// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg(all(
    any(target_arch = "x86_64", target_arch = "loongarch64"),
    target_os = "linux",
    target_endian = "little"
))]

#[cfg(not(test))]
extern crate reunwind_panic;

#[cfg(target_arch = "loongarch64")]
reunwind_cabi_common::native_generic!(reunwind_common_loongarch64, "loongarch64");
mod remote;

use core::ffi::{c_char, c_int, c_void};
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicPtr;

use reunwind_cabi_common::{addr_space, cursor_entry, dwarf};
#[cfg(target_arch = "loongarch64")]
pub use reunwind_common_loongarch64::native::{
    _UIloongarch64_debug_level, _Uloongarch64_get_exe_image_path,
};
pub use reunwind_common_loongarch64::{
    _Uloongarch64_flush_cache, _Uloongarch64_get_accessors, _Uloongarch64_get_elf_image,
    _Uloongarch64_is_fpreg, _Uloongarch64_regname, _Uloongarch64_strerror,
};
use reunwind_common_loongarch64::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord,
};
use reunwind_core::UnwDynInfoFormat;
use reunwind_core::UnwindError;

/// The x86-64-hosted library has no local LoongArch64 address space.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub static _Uloongarch64_local_addr_space: AtomicPtr<reunwind_common_loongarch64::UnwAddrSpace> =
    AtomicPtr::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
/// # Safety
/// A non-null accessor table must be readable for the call.
pub unsafe extern "C" fn _Uloongarch64_create_addr_space(
    acc: *mut UnwAccessors,
    byteorder: c_int,
) -> UnwAddrSpacePtr {
    // SAFETY: Forwards the caller's accessor table and byte order.
    unsafe { addr_space::create_addr_space(acc, byteorder) }
}

#[unsafe(no_mangle)]
/// # Safety
/// A non-null handle must be live and have no remaining users.
pub unsafe extern "C" fn _Uloongarch64_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { addr_space::destroy_addr_space(as_ptr) }
}

// libunwind's UNW_REMOTE_ONLY ABI includes the legacy init_local entry point.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn _Uloongarch64_init_local(_cursor: *mut UnwCursor, _uc: *mut c_void) -> c_int {
    UnwindError::Invalid.to_c_return()
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
pub unsafe extern "C" fn _Uloongarch64_init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // unw_init_remote(3) accepts a saved context for the native local space.
    #[cfg(target_arch = "loongarch64")]
    if generic::is_local_space(as_ptr) {
        // SAFETY: The caller provides a context for this address space.
        return unsafe { generic::init_local(cursor, arg) };
    }
    // SAFETY: Forwards C ABI pointers to validated remote cursor initializer.
    unsafe { remote::init_remote(cursor, as_ptr, arg) }
}

cursor_entry!(_Uloongarch64_step, _ULloongarch64_step, step);

cursor_entry!(_Uloongarch64_resume, _ULloongarch64_resume, resume);

cursor_entry!(_Uloongarch64_get_reg, _ULloongarch64_get_reg, get_reg, reg: c_int, valp: *mut UnwWord);

cursor_entry!(_Uloongarch64_set_reg, _ULloongarch64_set_reg, set_reg, reg: c_int, val: UnwWord);

// libunwind-loongarch64.h defines no public floating-point registers.
#[unsafe(no_mangle)]
pub extern "C" fn _Uloongarch64_get_fpreg(
    _cursor: *mut UnwCursor,
    _reg: c_int,
    _value: *mut UnwFpreg,
) -> c_int {
    UnwindError::BadReg.to_c_return()
}

// The C prototype takes a third, by-value long double. AMD64 psABI §3.2.3
// passes it on the stack, while the LoongArch ELF psABI, "Parameter Passing",
// passes it in an integer register pair. Neither path consumes that argument.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _Uloongarch64_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("mov eax, {error}", "ret", error = const UnwindError::BadReg.to_c_return());
    #[cfg(target_arch = "loongarch64")]
    core::arch::naked_asm!("li.w $a0, {error}", "jr $ra", error = const UnwindError::BadReg.to_c_return());
}

cursor_entry!(_Uloongarch64_get_save_loc, _ULloongarch64_get_save_loc, get_save_loc, reg: c_int, locp: *mut UnwSaveLoc);

cursor_entry!(
    _Uloongarch64_is_signal_frame,
    _ULloongarch64_is_signal_frame,
    is_signal_frame
);

cursor_entry!(
    _Uloongarch64_is_plt_entry,
    _ULloongarch64_is_plt_entry,
    is_plt_entry
);

cursor_entry!(_Uloongarch64_get_proc_info, _ULloongarch64_get_proc_info, get_proc_info, pip: *mut UnwProcInfo);

#[unsafe(no_mangle)]
/// # Safety
/// The address space and callback argument must be live and `pip` writable.
pub unsafe extern "C" fn _Uloongarch64_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { addr_space::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
/// # Safety
/// The address space and its callback argument must be live. `pi` must be writable.
pub unsafe extern "C" fn _Uloongarch64_get_proc_info_in_range(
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

cursor_entry!(_Uloongarch64_get_proc_name, _ULloongarch64_get_proc_name, get_proc_name, buf: *mut c_char, len: usize, offp: *mut UnwWord);

#[unsafe(no_mangle)]
/// # Safety
/// The address space and argument must be live. The name buffer must hold `len` bytes and the offset must be writable.
pub unsafe extern "C" fn _Uloongarch64_get_proc_name_by_ip(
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

cursor_entry!(_Uloongarch64_get_elf_filename, _ULloongarch64_get_elf_filename, get_elf_filename, buf: *mut c_char, len: usize, offp: *mut UnwWord);

#[unsafe(no_mangle)]
/// # Safety
/// The address space and argument must be live. The path buffer must hold `len` bytes and the offset must be writable.
pub unsafe extern "C" fn _Uloongarch64_get_elf_filename_by_ip(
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

cursor_entry!(_Uloongarch64_reg_states_iterate, _ULloongarch64_reg_states_iterate, reg_states_iterate, cb: UnwRegStatesCallback, token: *mut c_void);

cursor_entry!(_Uloongarch64_apply_reg_state, _ULloongarch64_apply_reg_state, apply_reg_state, reg_states_data: *mut c_void);

#[unsafe(no_mangle)]
/// # Safety
/// A non-null handle must refer to a live address space.
pub unsafe extern "C" fn _Uloongarch64_set_caching_policy(
    as_ptr: UnwAddrSpacePtr,
    policy: c_int,
) -> c_int {
    #[cfg(target_arch = "loongarch64")]
    if generic::is_local_space(as_ptr) {
        let space = generic::local_space_for_base();
        // SAFETY: The base library receives a live local space it can interpret.
        return unsafe { generic::base_set_caching_policy(space, policy) };
    }
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { addr_space::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// A non-null handle must refer to a live address space.
pub unsafe extern "C" fn _Uloongarch64_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    #[cfg(target_arch = "loongarch64")]
    if generic::is_local_space(as_ptr) {
        // A foreign base sizes its own local cache, never this generic
        // space through its private layout.
        let space = generic::local_space_for_base();
        // SAFETY: The base library receives a live local space it can interpret.
        return unsafe { generic::base_set_cache_size(space, size, flag) };
    }
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { addr_space::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address space and any installed iterator must remain live during use.
pub unsafe extern "C" fn _Uloongarch64_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    #[cfg(target_arch = "loongarch64")]
    if generic::is_local_space(as_ptr) {
        let space = generic::local_space_for_base();
        // SAFETY: The base library receives a live local space it can interpret.
        unsafe { generic::base_set_iterate_phdr_function(space, func) };
        return;
    }
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { addr_space::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The caller supplies a writable ELF descriptor, a live space and a NUL-terminated path.
pub unsafe extern "C" fn _Uloongarch64_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF unwind table discovery.
    unsafe { dwarf::dwarf_find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address space, table descriptor and callback argument must be live, and `pi` writable.
pub unsafe extern "C" fn _Uloongarch64_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    #[cfg(target_arch = "loongarch64")]
    if generic::is_local_space(as_ptr) {
        let space = generic::local_space_for_base();
        // SAFETY: The local helper uses the native procedure-info representation.
        return unsafe {
            generic::base_dwarf_search_unwind_table(space, ip, di, pi, need_unwind_info, arg)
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
