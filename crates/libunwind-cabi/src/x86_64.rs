// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! C ABI entry points for `libunwind.so.11` (local x86-64 unwinding).
//!
//! # Safety
//!
//! All `unsafe extern "C"` functions in this crate are FFI entry points matching
//! the `libunwind(3)` C API contract. Callers must pass valid, properly aligned
//! pointers for all non-null pointer parameters and respect buffer lengths.

pub use reunwind_common_x86_64::{
    _Ux86_64_flush_cache, _Ux86_64_get_accessors, _Ux86_64_get_elf_image,
    _Ux86_64_get_exe_image_path, _Ux86_64_is_fpreg, _Ux86_64_regname, _Ux86_64_strerror,
};

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void};

use reunwind_arch_x86_64::{
    UnwAccessors, UnwAddrSpace, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwElfDynInfo, UnwFpreg,
    UnwIteratePhdrFunc, UnwProcInfo, UnwRegStatesCallback, UnwSaveLoc, UnwWord, local, remote,
};

#[repr(transparent)]
struct SyncAddrSpace(UnsafeCell<UnwAddrSpace>);

// SAFETY: Access to the static local address space is synchronized before mutation.
unsafe impl Sync for SyncAddrSpace {}

/// Pointer wrapper allowing `static _ULx86_64_local_addr_space` to be `Sync`.
#[repr(transparent)]
#[derive(Copy, Clone, Debug)]
pub struct SyncAddrSpacePtr(pub UnwAddrSpacePtr);

// SAFETY: Points to static local address space storage for the lifetime of the library.
unsafe impl Sync for SyncAddrSpacePtr {}

static LOCAL_RS_CACHE: reunwind_arch_x86_64::RsCache = reunwind_arch_x86_64::RsCache::new();

#[cfg(not(unwind_step_trace))]
static LOCAL_FAST_TRACE: reunwind_arch_x86_64::FastTraceCache =
    reunwind_arch_x86_64::FastTraceCache::new();

static LOCAL_ADDR_SPACE_STORAGE: SyncAddrSpace = SyncAddrSpace(UnsafeCell::new(
    UnwAddrSpace::new_local(local::local_accessors(), &LOCAL_RS_CACHE),
));

/// Public pointer to the local address space (`unw_local_addr_space` under `UNW_LOCAL_ONLY`).
#[unsafe(no_mangle)]
pub static _ULx86_64_local_addr_space: SyncAddrSpacePtr =
    SyncAddrSpacePtr(LOCAL_ADDR_SPACE_STORAGE.0.get());

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_getcontext(_uc: *mut c_void) -> c_int {
    // Tail-jump directly so `[rsp]` remains the caller's return address and `rsp + 8`
    // remains the caller's stack pointer (AMD64 psABI v1.0 §3.2.1).
    core::arch::naked_asm!("jmp {target}", target = sym local::getcontext_x86_64);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_64_setcontext(_uc: *const c_void) -> c_int {
    // Tail-jump directly to clean-room context restoration assembly.
    core::arch::naked_asm!("jmp {target}", target = sym local::setcontext_x86_64);
}

#[unsafe(no_mangle)]
pub extern "C" fn _U_dyn_info_list_addr() -> UnwWord {
    local::dyn_info_list_addr()
}

#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _U_dyn_register(di: *mut UnwDynInfo) {
    // SAFETY: Caller provides a valid `UnwDynInfo` live until `_U_dyn_cancel`.
    unsafe { local::dyn_register(di) };
}

#[unsafe(no_mangle)]
/// # Safety
/// Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _U_dyn_cancel(di: *mut UnwDynInfo) {
    // SAFETY: Caller provides a previously registered `UnwDynInfo`.
    unsafe { local::dyn_cancel(di) };
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.x86_64_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // unw_backtrace(3) makes backtrace a weak alias of this function. Both
    // names point to the start of this section. Subsection 1 holds their
    // shared code and subsection 2 their function end labels, regardless of
    // the order rustc emits the two names. The jump leaves no frame behind.
    core::arch::naked_asm!(
        ".subsection 1",
        ".cfi_startproc",
        // Capture caller RIP, RSP, and RBP (AMD64 psABI v1.0 §3.2.1, §3.2.3) so the fast path
        // skips `memset(1024)` and `getcontext_x86_64` without leaving a frame behind.
        "mov rdx, [rsp]",
        "lea rcx, [rsp + 8]",
        "mov r8, rbp",
        "jmp {walk}",
        ".cfi_endproc",
        ".subsection 2",
        walk = sym walk_backtrace,
    );
}

// SAFETY: A positive size requires a writable buffer with that many entries.
//
// FreeBSD's <execinfo.h> declares backtrace(3) with a size_t result, so fill the whole return
// register. Callers that expect an int read its low half (AMD64 psABI §3.2.3).
#[cfg_attr(unwind_step_trace, allow(unused_variables))]
unsafe extern "C" fn walk_backtrace(
    buffer: *mut *mut c_void,
    size: c_int,
    caller_rip: u64,
    caller_rsp: u64,
    caller_rbp: u64,
) -> isize {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    #[cfg(not(unwind_step_trace))]
    // SAFETY: Caller provides `buffer` with `size` writable slots; `LOCAL_ADDR_SPACE_STORAGE`
    // and `LOCAL_FAST_TRACE` are static.
    if let Some(count) = unsafe {
        local::fast_backtrace_from_caller(
            LOCAL_ADDR_SPACE_STORAGE.0.get(),
            &LOCAL_FAST_TRACE,
            buffer,
            size,
            caller_rip,
            caller_rsp,
            caller_rbp,
        )
    } {
        return count as isize;
    }
    let mut uc = local::LocalUcontextBuf::zeroed();
    // SAFETY: `uc` is 1024-byte aligned storage for `ucontext_t`; capturing
    // inside this function ensures slot 0 is always the caller in both debug and release builds.
    if unsafe { local::getcontext_x86_64(uc.as_mut_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: Caller provides `buffer` with `size` writable slots; `LOCAL_ADDR_SPACE_STORAGE` is static.
    let count = unsafe {
        local::backtrace_skip_first_slow(
            LOCAL_ADDR_SPACE_STORAGE.0.get(),
            buffer,
            size,
            uc.as_mut_ptr(),
        )
    };
    count as isize
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.x86_64_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // Emit `.weak backtrace` after LLVM's `.globl backtrace` so rustc includes
    // `backtrace` in its cdylib export list while preserving ELF `STB_WEAK` binding.
    core::arch::naked_asm!(".weak backtrace", ".subsection 2");
}

#[unsafe(no_mangle)]
/// # Safety
/// The captured-context pointer must reference live `ucontext_t` storage for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace2(
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
    flag: c_int,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    if uc.is_null() {
        let mut local_uc = local::LocalUcontextBuf::zeroed();
        // SAFETY: Capturing directly in `unw_backtrace2` avoids debug/release tail-call skew.
        if unsafe { local::getcontext_x86_64(local_uc.as_mut_ptr()) } != 0 {
            return 0;
        }
        // Include the capture itself for unw_backtrace2(NULL). Flags
        // describe explicit contexts only (unw_backtrace(3)).
        // SAFETY: The captured context is live and buffer has size slots.
        return unsafe {
            local::backtrace2_local(
                LOCAL_ADDR_SPACE_STORAGE.0.get(),
                buffer,
                size,
                local_uc.as_mut_ptr(),
                0,
            )
        };
    }
    // SAFETY: Caller provides valid `buffer` (`size` slots) and explicit `ucontext_t`.
    unsafe { local::backtrace2_local(LOCAL_ADDR_SPACE_STORAGE.0.get(), buffer, size, uc, flag) }
}

#[unsafe(no_mangle)]
/// The local-only namespace does not create remote address spaces.
///
/// # Safety
/// Both arguments are ignored.
pub unsafe extern "C" fn _ULx86_64_create_addr_space(
    _: *mut UnwAccessors,
    _: c_int,
) -> UnwAddrSpacePtr {
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_destroy_addr_space(as_ptr: UnwAddrSpacePtr) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { remote::destroy_addr_space(as_ptr) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `uc` must
/// reference a captured context that remains live while the cursor is used.
pub unsafe extern "C" fn _ULx86_64_init_local(cursor: *mut UnwCursor, uc: *mut c_void) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated local cursor initializer.
    unsafe { local::init_local(cursor, LOCAL_ADDR_SPACE_STORAGE.0.get(), uc, 0) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. `uc` must
/// reference the capture or signal context selected by the flags and remain
/// valid while the cursor is used.
pub unsafe extern "C" fn _ULx86_64_init_local2(
    cursor: *mut UnwCursor,
    uc: *mut c_void,
    flag: c_int,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated local cursor initializer.
    unsafe { local::init_local(cursor, LOCAL_ADDR_SPACE_STORAGE.0.get(), uc, flag) }
}

#[unsafe(no_mangle)]
/// Reject remote initialization in the local-only namespace (unw_init_remote(3)).
///
/// # Safety
/// All arguments are ignored.
pub unsafe extern "C" fn _ULx86_64_init_remote(
    _: *mut UnwCursor,
    _: UnwAddrSpacePtr,
    _: *mut c_void,
) -> c_int {
    reunwind_arch_x86_64::UnwindError::Invalid.to_c_return()
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated step routine.
    unsafe { remote::step(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated resume routine.
    unsafe { remote::resume(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_reg(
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
pub unsafe extern "C" fn _ULx86_64_set_reg(
    cursor: *mut UnwCursor,
    reg: c_int,
    val: UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointer to validated register write routine.
    unsafe { remote::set_reg(cursor, reg, val) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_fpreg(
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
pub unsafe extern "C" fn _ULx86_64_set_fpreg(_cursor: *mut UnwCursor, _reg: c_int) -> c_int {
    // SAFETY: The C caller supplies the stack argument at the SysV ABI offset.
    remote::x86_64_fpreg_trampoline!(remote::set_fpreg_by_ptr)
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_save_loc(
    cursor: *mut UnwCursor,
    reg: c_int,
    locp: *mut UnwSaveLoc,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated save-loc query routine.
    unsafe { remote::get_save_loc_for_namespace(cursor, reg, locp, true) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated signal-frame probe.
    unsafe { remote::is_signal_frame(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: Forwards C ABI cursor pointer to validated PLT check.
    unsafe { remote::is_plt_entry(cursor) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_proc_info(
    cursor: *mut UnwCursor,
    pip: *mut UnwProcInfo,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info routine.
    unsafe { remote::get_proc_info(cursor, pip) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_proc_info_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pip: *mut UnwProcInfo,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc_info_by_ip routine.
    unsafe { remote::get_proc_info_by_ip(as_ptr, ip, pip, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_proc_info_in_range(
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
        remote::get_proc_info_in_range(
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
pub unsafe extern "C" fn _ULx86_64_get_proc_name(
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
pub unsafe extern "C" fn _ULx86_64_get_proc_name_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated proc-name-by-ip lookup.
    unsafe { remote::get_proc_name_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_get_elf_filename(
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
pub unsafe extern "C" fn _ULx86_64_get_elf_filename_by_ip(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    len: usize,
    offp: *mut UnwWord,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF filename-by-ip lookup.
    unsafe { remote::get_elf_filename_by_ip(as_ptr, ip, buf, len, offp, arg) }
}

#[unsafe(no_mangle)]
/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_reg_states_iterate(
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
pub unsafe extern "C" fn _ULx86_64_apply_reg_state(
    cursor: *mut UnwCursor,
    reg_states_data: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated register-state applier.
    unsafe { remote::apply_reg_state(cursor, reg_states_data) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_set_caching_policy(
    as_ptr: UnwAddrSpacePtr,
    policy: c_int,
) -> c_int {
    // SAFETY: The caller keeps the address space live for the call.
    // The policy is a raw C integer, including for unnamed enum values.
    unsafe { remote::set_caching_policy(as_ptr, policy) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_set_cache_size(
    as_ptr: UnwAddrSpacePtr,
    size: usize,
    flag: c_int,
) -> c_int {
    // SAFETY: Forwards C ABI arguments to validated cache sizing routine.
    unsafe { remote::set_cache_size(as_ptr, size, flag) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_set_iterate_phdr_function(
    as_ptr: UnwAddrSpacePtr,
    func: UnwIteratePhdrFunc,
) {
    // SAFETY: Forwards C ABI arguments to validated hook registration.
    unsafe { remote::set_iterate_phdr_function(as_ptr, func) };
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated ELF unwind table discovery.
    unsafe { remote::dwarf_find_unwind_table(edi, as_ptr, path, segbase, mapoff, ip) }
}

/// Discover a host-local debug-frame table for a sampled x86-64 mapping.
///
/// # Safety
/// SAFETY: The caller supplies a readable C path and writable table storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _ULx86_64_dwarf_find_debug_frame(
    found: c_int,
    di: *mut UnwDynInfo,
    ip: UnwWord,
    segbase: UnwWord,
    path: *const c_char,
    start: UnwWord,
    end: UnwWord,
) -> c_int {
    // SAFETY: Forward the caller's path and output buffer.
    unsafe { remote::dwarf_find_debug_frame(found, di, ip, segbase, path, start, end) }
}

#[unsafe(no_mangle)]
/// # Safety
/// The address-space pointer must be a live handle (from `unw_create_addr_space` or the local space) that outlives the call. Output pointers must be valid and writable for their element types for the call. Callback arguments passed through the accessors must stay valid for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _ULx86_64_dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forwards C ABI pointers to validated table search routine.
    unsafe { remote::dwarf_search_unwind_table(as_ptr, ip, di, pi, need_unwind_info, arg) }
}
