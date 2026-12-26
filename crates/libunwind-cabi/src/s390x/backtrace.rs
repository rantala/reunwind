// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_s390x::linux::{GPRS, MCONTEXT, PSW_ADDR};
use reunwind_arch_s390x::local::LocalCursor;

use super::address_space;
use super::context::_Us390x_getcontext;

// s390x ELF ABI §1.2.2 requires the 160-byte outgoing save area. Above it
// reserve a Linux ucontext_t and three words for the walk's arguments.
const CONTEXT: u64 = 160;
const ARGS: u64 = CONTEXT + 512;
const FRAME: u64 = ARGS + 24;

// SAFETY: The caller supplies size writable stack trace slots.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.s390x_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    naked_asm!(".subsection 1",".cfi_startproc","lghi %r4,0","jg {capture}",".cfi_endproc",".subsection 2",capture=sym capture_and_walk);
}

// SAFETY: Same ABI as unw_backtrace.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.s390x_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    naked_asm!(".weak backtrace", ".subsection 2");
}

// SAFETY: The caller supplies size writable slots and an optional live context.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace2(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _context: *mut c_void,
    _flags: c_int,
) -> c_int {
    naked_asm!(".cfi_startproc","ltgr %r4,%r4","jz 2f","jg {walk}","2: larl %r4,2b","jg {capture}",".cfi_endproc",walk=sym walk,capture=sym capture_and_walk);
}

// SAFETY: The tail-calling entrypoint supplies its caller's SP and link.
#[unsafe(naked)]
unsafe extern "C" fn capture_and_walk(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _entry: usize,
) -> c_int {
    // s390x ELF ABI §1.2.2.2, Figure 1.17: the r14 save slot is at SP + 112.
    // The CFA is the incoming SP + 160 (§1.6.3), placing the saved r14 at CFA - 48.
    naked_asm!(
        ".cfi_startproc",
        "stg %r14,112(%r15)",
        ".cfi_offset 14,-48",
        "aghi %r15,-{frame}",
        ".cfi_def_cfa_offset {frame}+160",
        "stmg %r2,%r4,{args}(%r15)",
        "la %r2,{ctx}(%r15)",
        "brasl %r14,{getcontext}@PLT",
        "lg %r1,{frame}+112(%r15)",
        "stg %r1,{ctx}+{mc}+{ip}(%r15)",
        "stg %r1,{ctx}+{mc}+{gprs}+112(%r15)",
        "la %r1,{frame}(%r15)",
        "stg %r1,{ctx}+{mc}+{gprs}+120(%r15)",
        "lmg %r2,%r3,{args}(%r15)",
        "la %r4,{ctx}(%r15)",
        "lg %r5,{args}+16(%r15)",
        "brasl %r14,{walk}",
        "lg %r14,{frame}+112(%r15)",
        "aghi %r15,{frame}",
        ".cfi_def_cfa_offset 160",
        ".cfi_restore 14",
        "br %r14",
        ".cfi_endproc",
        getcontext=sym _Us390x_getcontext,walk=sym walk_caller,
        frame=const FRAME,args=const ARGS,ctx=const CONTEXT,mc=const MCONTEXT,ip=const PSW_ADDR,gprs=const GPRS,
    )
}
// SAFETY: The caller provides a writable buffer and a live context.
unsafe extern "C" fn walk(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *const c_void,
    flags: c_int,
) -> c_int {
    let signal = match flags {
        0 => false,
        super::UNW_INIT_SIGNAL_FRAME => true,
        _ => return 0,
    };
    // SAFETY: The arguments retain the public API's bounds and lifetime.
    unsafe { collect(buffer, size, context, signal, 0) }
}

// SAFETY: The assembly caller captured its entry registers in the s390x context.
unsafe extern "C" fn walk_caller(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *const c_void,
    entry: usize,
) -> c_int {
    // SAFETY: The stack context and output buffer stay live until the call returns.
    unsafe { collect(buffer, size, context, false, entry) }
}

// SAFETY: The buffer has size writable slots, and context backs a live local frame.
unsafe fn collect(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *const c_void,
    signal: bool,
    entry: usize,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    let mut count = 0;
    if entry != 0 {
        // SAFETY: size is positive.
        unsafe { buffer.write(entry as *mut c_void) };
        count += 1;
    }
    let Ok(mut frame) = LocalCursor::from_context(context as u64, signal) else {
        return count;
    };
    while count < size {
        // SAFETY: The index lies within the output buffer.
        unsafe { buffer.add(count as usize).write(frame.pc() as *mut c_void) };
        count += 1;
        if count == size
            || !matches!(
                // SAFETY: The initialized cursor uses the process-lifetime local space.
                unsafe { address_space::step(&mut frame, address_space::LOCAL.as_ptr()) },
                Ok(true)
            )
        {
            break;
        }
    }
    count
}
