// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native Linux Arm C ABI. Local and callback-driven cursors use the same frame interpreter.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::AtomicI32;
use reunwind_common_arm::{
    UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord,
};
use reunwind_core::UnwindError;

mod address_space;
mod backtrace;
use remote::context;
#[path = "../debug_frame.rs"]
mod debug_frame;
mod dynamic;
mod metadata;
use reunwind_common_arm::remote;
use reunwind_common_arm::{METHOD_DWARF, METHOD_EXIDX, tables};

pub use backtrace::{backtrace, unw_backtrace, unw_backtrace2};
pub use reunwind_common_arm::native::{_UIarm_debug_level, _Uarm_get_exe_image_path};
pub use reunwind_common_arm::{
    _Uarm_flush_cache, _Uarm_get_accessors, _Uarm_get_elf_image, _Uarm_is_fpreg, _Uarm_regname,
    _Uarm_strerror,
};

fn init_unwind_method() {
    use core::sync::atomic::AtomicBool;
    static INIT: AtomicBool = AtomicBool::new(false);
    reunwind_common_arm::init_unwind_method(&_Uarm_unwind_method, &INIT);
}

#[allow(non_upper_case_globals)]
#[unsafe(export_name = "_ULarm_unwind_method")]
static _Uarm_unwind_method: AtomicI32 = AtomicI32::new(0xff);

// SAFETY: The caller supplies writable cursor storage and a live unw_context_t.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _ULarm_init_local(cursor: *mut UnwCursor, context: *mut c_void) -> c_int {
    // SAFETY: Forward the public context contract.
    unsafe { _ULarm_init_local2(cursor, context, 0) }
}

// SAFETY: The context matches the caller's flags and outlives the cursor.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `context` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _ULarm_init_local2(
    cursor: *mut UnwCursor,
    context: *mut c_void,
    flags: c_int,
) -> c_int {
    init_unwind_method();
    // SAFETY: The local address space has process lifetime.
    unsafe { remote::init_local(cursor, address_space::local_space(), context, flags, false) }
}

#[unsafe(no_mangle)]
pub extern "C" fn _ULarm_init_remote(
    _: *mut UnwCursor,
    _: UnwAddrSpacePtr,
    _: *mut c_void,
) -> c_int {
    UnwindError::Invalid.to_c_return()
}

// SAFETY: The caller supplies an initialized, writable Arm cursor. AAPCS32 §7.1.2
// classifies long double as a double for the VFP procedure-call variant.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_set_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    mut value: f64,
) -> c_int {
    // SAFETY: The argument supplies eight readable bytes.
    unsafe { remote::set_fpreg_by_ptr(cursor, reg, &mut value) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated step routine.
    unsafe { remote::step(cursor, &_Uarm_unwind_method) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register read routine.
    unsafe { remote::get_reg(cursor, reg, valp) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_set_reg(cursor: *mut UnwCursor, reg: c_int, val: UnwWord) -> c_int {
    // SAFETY: Forwards C ABI pointer to validated register write routine.
    unsafe { remote::set_reg(cursor, reg, val) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_fpreg(
    cursor: *mut UnwCursor,
    reg: c_int,
    valp: *mut UnwFpreg,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated fpreg read routine.
    unsafe { remote::get_fpreg(cursor, reg, valp) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_save_loc(
    cursor: *mut UnwCursor,
    reg: c_int,
    locp: *mut UnwSaveLoc,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated save-loc query routine.
    unsafe { remote::get_save_loc(cursor, reg, locp) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated signal-frame probe.
    unsafe { remote::is_signal_frame(cursor) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated PLT check.
    unsafe { remote::is_plt_entry(cursor) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_proc_info(
    cursor: *mut UnwCursor,
    pip: *mut UnwProcInfo,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info routine.
    unsafe { remote::get_proc_info(cursor, pip) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name lookup.
    unsafe { remote::get_proc_name(cursor, buf, len, offp) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename lookup.
    unsafe { remote::get_elf_filename(cursor, buf, len, offp) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_reg_states_iterate(
    cursor: *mut UnwCursor,
    cb: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI arguments to validated register-state iterator.
    unsafe { remote::reg_states_iterate(cursor, cb, token) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_apply_reg_state(
    cursor: *mut UnwCursor,
    reg_states_data: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register-state applier.
    unsafe { remote::apply_reg_state(cursor, reg_states_data) }
}

// SAFETY: The caller supplies a live cursor and any outputs required by the public API.
#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULarm_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated resume routine.
    unsafe { remote::resume(cursor) }
}
