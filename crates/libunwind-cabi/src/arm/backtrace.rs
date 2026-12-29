// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Capture caller SP and LR at the assembly entry before any Rust frame is created.

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use core::mem::MaybeUninit;
use reunwind_arch_arm::PC;

use super::{address_space, context::Registers, remote};

// SAFETY: The caller provides a buffer with size writable addresses.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.arm_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_: *mut *mut c_void, _: c_int) -> c_int {
    naked_asm!(
        ".subsection 1",
        ".fnstart",
        ".cfi_startproc",
        "mov r2, #0",
        "b {capture}",
        ".cfi_endproc",
        ".fnend",
        ".subsection 2",
        capture = sym capture,
    );
}

// SAFETY: This weak alias accepts the same buffer as unw_backtrace.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.arm_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn backtrace(_: *mut *mut c_void, _: c_int) -> c_int {
    naked_asm!(".weak backtrace", ".subsection 2");
}

// SAFETY: The caller provides size slots and an optional context matching flags.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace2(
    _: *mut *mut c_void,
    _: c_int,
    _: *mut c_void,
    _: c_int,
) -> c_int {
    naked_asm!(
        ".fnstart",
        ".cfi_startproc",
        "cmp r2, #0",
        "bne {walk}",
        "adr r2, 2f",
        "2: b {capture}",
        ".cfi_endproc",
        ".fnend",
        walk = sym walk,
        capture = sym capture,
    );
}

// SAFETY: A public entry point tail-calls with the original caller's SP and LR.
// r2 is the optional entry to prepend in unw_backtrace2's self-capture case.
#[unsafe(naked)]
unsafe extern "C" fn capture(_: *mut *mut c_void, _: c_int, _: usize) -> c_int {
    const _: () = assert!(size_of::<Registers>() == 192);
    naked_asm!(
        ".arm",
        ".fnstart",
        ".cfi_startproc",
        // EHABI unwinds in reverse order: vsp += 56, pop lr from [sp + 56], vsp += 132.
        ".pad #132",
        ".save {{lr}}",
        ".pad #56",
        "sub sp, sp, #{size}",
        ".cfi_def_cfa_offset {size}",
        "stmia sp, {{r0-r12}}",
        "add r3, sp, #{size}",
        "str r3, [sp, #52]",
        "str lr, [sp, #56]",
        ".cfi_offset lr, -136",
        "str lr, [sp, #60]",
        "add r3, sp, #64",
        "vstmia r3, {{d0-d15}}",
        "mov r3, r2",
        "mov r2, sp",
        "bl {walk}",
        "ldr lr, [sp, #56]",
        ".cfi_restore lr",
        "add sp, sp, #{size}",
        ".cfi_def_cfa_offset 0",
        "bx lr",
        ".cfi_endproc",
        ".fnend",
        size = const size_of::<Registers>(),
        walk = sym walk_capture,
    );
}

// SAFETY: context is an assembly capture, and buffer has size slots.
unsafe extern "C" fn walk_capture(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *mut c_void,
    entry: usize,
) -> c_int {
    // SAFETY: The assembly capture has the public compact context layout.
    unsafe { collect(buffer, size, context, 0, entry) }
}

// SAFETY: context is the supplied context for flags, and buffer has size slots.
unsafe extern "C" fn walk(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *mut c_void,
    flags: c_int,
) -> c_int {
    // SAFETY: Forward the public API's bounds.
    unsafe { collect(buffer, size, context, flags, 0) }
}

// SAFETY: The output buffer and context satisfy unw_backtrace2(3).
unsafe fn collect(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *mut c_void,
    flags: c_int,
    entry: usize,
) -> c_int {
    if size <= 0 || buffer.is_null() {
        return 0;
    }
    let mut storage = MaybeUninit::<remote::RemoteCursor>::uninit();
    let cursor = storage.as_mut_ptr().cast();
    super::init_unwind_method();
    // Preserve the prepended entry PC even if cursor construction fails, as the
    // other architectures' collect functions do.
    let mut count = 0;
    if entry != 0 {
        // SAFETY: size is positive.
        unsafe { buffer.write(entry as *mut c_void) };
        count += 1;
    }
    // SAFETY: This private buffer is exactly the type written by init_local and
    // remains live through the last step. Its alignment exceeds unw_cursor_t's.
    if unsafe { remote::init_local(cursor, address_space::local_space(), context, flags, false) }
        < 0
    {
        return count;
    }
    while count < size {
        let mut pc = 0;
        // SAFETY: Initialization succeeded, pc is writable, and count is in bounds.
        unsafe {
            // Report a zero PC like any other. A call through a null pointer has callers,
            // and step returns zero at the end of the stack.
            if remote::get_reg(cursor, PC as c_int, &mut pc) < 0 {
                break;
            }
            buffer.add(count as usize).write(pc as *mut c_void);
            count += 1;
            if count == size || remote::step(cursor, &super::_Uarm_unwind_method) <= 0 {
                break;
            }
        }
    }
    count
}
