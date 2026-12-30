// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};

use reunwind_arch_aarch64::local::LocalCursor;
use reunwind_arch_aarch64::{CONTEXT_GPRS, LR, PC};

use super::UNW_INIT_SIGNAL_FRAME;

const LR_OFFSET: usize = CONTEXT_GPRS + LR as usize * size_of::<u64>();
const PC_OFFSET: usize = CONTEXT_GPRS + PC as usize * size_of::<u64>();
// AAPCS64 §6.4.5: SP must be aligned to 16 bytes at a public interface.
const CAPTURE_BYTES: usize = (PC_OFFSET + size_of::<u64>()).next_multiple_of(16);

// SAFETY: A positive size requires a writable buffer with that many entries.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.aarch64_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // Both names point to the start of this section. Subsection 1 holds
    // their shared code and subsection 2 holds their function end labels,
    // regardless of the order rustc emits the two names.
    naked_asm!(
        ".subsection 1",
        ".cfi_startproc",
        "mov x2, xzr",
        "b {capture}",
        ".cfi_endproc",
        ".subsection 2",
        capture = sym capture_and_walk,
    );
}

// SAFETY: A positive size requires a writable buffer with that many entries.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.aarch64_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    // Keep the weak name in rustc's export list alongside unw_backtrace.
    naked_asm!(".weak backtrace", ".subsection 2");
}

// SAFETY: A positive size requires a writable buffer with that many entries.
// A non-null context must describe a live frame in the current thread.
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
        "cbnz x2, {walk_context}",
        // The native ABI includes a frame in unw_backtrace2 for a null
        // context. The branch preserves the true caller's LR and SP.
        "adr x2, 2f",
        "2: b {capture}",
        ".cfi_endproc",
        walk_context = sym walk_context,
        capture = sym capture_and_walk,
    );
}

// SAFETY: Called by the backtrace entry points with unchanged SP and LR.
// X2 supplies the internal PC to emit before the caller, or zero to omit it.
//
// FreeBSD's <execinfo.h> declares backtrace(3) with a size_t result, so fill the whole return
// register. Callers that expect an int read its low half (AAPCS64 §6.4.2).
#[unsafe(naked)]
unsafe extern "C" fn capture_and_walk(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _entry_pc: u64,
) -> isize {
    // AAPCS64 §6.1.1 and §6.5: the untouched link register holds the
    // return continuation and SP still belongs to the caller. Save both
    // before using a normal Rust function so neither its prologue nor
    // optimization changes where the trace starts.
    naked_asm!(
        ".cfi_startproc",
        "sub sp, sp, #{bytes}",
        ".cfi_def_cfa_offset {bytes}",
        "stp x0, x1, [sp, #{gprs}]",
        "stp x2, x3, [sp, #{gprs} + 16]",
        "stp x4, x5, [sp, #{gprs} + 32]",
        "stp x6, x7, [sp, #{gprs} + 48]",
        "stp x8, x9, [sp, #{gprs} + 64]",
        "stp x10, x11, [sp, #{gprs} + 80]",
        "stp x12, x13, [sp, #{gprs} + 96]",
        "stp x14, x15, [sp, #{gprs} + 112]",
        "stp x16, x17, [sp, #{gprs} + 128]",
        "stp x18, x19, [sp, #{gprs} + 144]",
        "stp x20, x21, [sp, #{gprs} + 160]",
        "stp x22, x23, [sp, #{gprs} + 176]",
        "stp x24, x25, [sp, #{gprs} + 192]",
        "stp x26, x27, [sp, #{gprs} + 208]",
        "stp x28, x29, [sp, #{gprs} + 224]",
        "add x9, sp, #{bytes}",
        "stp x30, x9, [sp, #{lr}]",
        ".cfi_offset x30, {lr} - {bytes}",
        "str x30, [sp, #{pc}]",
        "mov x3, x2",
        "mov x2, sp",
        "bl {walk_caller}",
        "ldr x30, [sp, #{lr}]",
        ".cfi_restore x30",
        "add sp, sp, #{bytes}",
        ".cfi_def_cfa_offset 0",
        "ret",
        ".cfi_endproc",
        bytes = const CAPTURE_BYTES,
        gprs = const CONTEXT_GPRS,
        lr = const LR_OFFSET,
        pc = const PC_OFFSET,
        walk_caller = sym walk_caller,
    );
}

// SAFETY: The assembly caller holds a live compact context at `context`.
// A positive size requires a writable buffer with that many entries.
unsafe extern "C" fn walk_caller(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *const c_void,
    entry_pc: u64,
) -> isize {
    if buffer.is_null() || size <= 0 {
        return 0;
    }

    let mut count = 0;
    if entry_pc != 0 {
        // SAFETY: The caller guarantees at least one writable slot.
        unsafe { buffer.write(entry_pc as usize as *mut c_void) };
        count = 1;
    }
    if count == size {
        return count as isize;
    }

    let Ok(mut cursor) = LocalCursor::from_backtrace_capture(context as usize as u64) else {
        return count as isize;
    };
    cursor.set_return_address_lookup();
    // SAFETY: Count is below size, and the caller provides size writable slots.
    unsafe { collect(buffer, size, count, &mut cursor) }
}

// SAFETY: The context and buffer meet the requirements of unw_backtrace2.
unsafe extern "C" fn walk_context(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *mut c_void,
    flags: c_int,
) -> isize {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    let signal = match flags {
        0 => false,
        UNW_INIT_SIGNAL_FRAME => true,
        _ => return 0,
    };
    let Ok(mut cursor) = LocalCursor::from_libunwind_context(context as usize as u64, signal)
    else {
        return 0;
    };
    // SAFETY: The caller provides size writable slots.
    unsafe { collect(buffer, size, 0, &mut cursor) }
}

// SAFETY: The buffer has size writable slots, and count is in 0..size.
unsafe fn collect(
    buffer: *mut *mut c_void,
    size: c_int,
    mut count: c_int,
    cursor: &mut LocalCursor,
) -> isize {
    loop {
        // SAFETY: The current count is strictly below size.
        unsafe {
            buffer
                .add(count as usize)
                .write(cursor.pc() as usize as *mut c_void)
        };
        count += 1;
        if count == size
            || !matches!(
                // SAFETY: The initialized cursor uses the process-lifetime local space.
                unsafe { super::address_space::step(cursor, super::address_space::LOCAL.as_ptr()) },
                Ok(true)
            )
        {
            return count as isize;
        }
    }
}
