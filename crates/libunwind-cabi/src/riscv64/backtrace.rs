// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_riscv::linux::SIGCONTEXT_OFFSET;
use reunwind_arch_riscv::local::LocalCursor;

use super::address_space;
use super::context::{Registers, capture};

// Linux RV64 UAPI asm/ucontext.h: space for the prefix and all LP64D
// register slots used by _Uriscv_getcontext. psABI §2.1 requires 16-byte SP alignment.
const CAPTURE_BYTES: usize =
    (SIGCONTEXT_OFFSET as usize + size_of::<Registers>()).next_multiple_of(16);
// Four words hold the caller's RA, buffer, size, and optional entry PC.
const FRAME_BYTES: usize = CAPTURE_BYTES + 4 * size_of::<u64>();

// SAFETY: A positive size requires a writable buffer with that many entries.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.riscv_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // Emit both symbol labels before the body, even if rustc places the weak one last.
    naked_asm!(
        ".subsection 1",
        ".cfi_startproc",
        "li a2, 0",
        "tail {capture}",
        ".cfi_endproc",
        ".subsection 2",
        capture = sym capture_and_walk,
    );
}

// SAFETY: The backtrace(3) alias has the same buffer contract as unw_backtrace.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.riscv_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    naked_asm!(".weak backtrace", ".subsection 2");
}

// SAFETY: The caller supplies size writable slots and an optional live ucontext.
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
    naked_asm!(
        ".cfi_startproc",
        "beqz a2, 2f",
        "tail {walk}",
        // The native ABI includes a frame in unw_backtrace2 when it captures its own context.
        "2: lla a2, 2b",
        "tail {capture}",
        ".cfi_endproc",
        walk = sym walk,
        capture = sym capture_and_walk,
    );
}

// SAFETY: The public entry points tail-call with their caller's SP and RA
// intact. a2 is zero or an extra entry to prepend to the trace.
#[unsafe(naked)]
unsafe extern "C" fn capture_and_walk(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _entry: usize,
) -> c_int {
    naked_asm!(
        ".cfi_startproc",
        "addi sp, sp, -{frame}",
        ".cfi_def_cfa_offset {frame}",
        "sd ra, {args}(sp)",
        ".cfi_offset ra, {args} - {frame}",
        "sd a0, {args} + 8(sp)",
        "sd a1, {args} + 16(sp)",
        "sd a2, {args} + 24(sp)",
        "mv a0, sp",
        "call {getcontext}",
        // Use the entry caller's return address and stack pointer instead
        // of the machine state at our own call to unw_getcontext.
        "ld t0, {args}(sp)",
        "sd t0, {regs}(sp)",
        "sd t0, {regs} + 8(sp)",
        "addi t0, sp, {frame}",
        "sd t0, {regs} + 16(sp)",
        "ld a0, {args} + 8(sp)",
        "ld a1, {args} + 16(sp)",
        "ld a3, {args} + 24(sp)",
        "mv a2, sp",
        "call {walk}",
        "ld ra, {args}(sp)",
        ".cfi_restore ra",
        "addi sp, sp, {frame}",
        ".cfi_def_cfa_offset 0",
        "ret",
        ".cfi_endproc",
        frame = const FRAME_BYTES,
        args = const CAPTURE_BYTES,
        regs = const SIGCONTEXT_OFFSET,
        getcontext = sym capture,
        walk = sym walk_caller,
    );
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

// SAFETY: The assembly caller captured its entry registers in the LP64D context.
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
