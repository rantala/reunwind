// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{address_space, context::_Uloongarch64_getcontext};
use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_loongarch64::local::{LocalCursor, MCONTEXT};

// LoongArch Linux UAPI asm/sigcontext.h: PC followed by 32 GPRs.
// LoongArch PCS "Stack": 16-byte alignment, maintained across the call.
const CAPTURE_BYTES: usize = (MCONTEXT as usize + 33 * size_of::<u64>()).next_multiple_of(16);
const FRAME_BYTES: usize = CAPTURE_BYTES + 4 * size_of::<u64>();

/// # Safety
/// SAFETY: The caller provides size writable instruction-pointer slots.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.loongarch64_unw_backtrace")]
pub unsafe extern "C" fn unw_backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    naked_asm!(
        ".subsection 1",
        ".cfi_startproc",
        "move $a2, $zero",
        "b {capture}",
        ".cfi_endproc",
        ".subsection 2",
        capture = sym capture_and_walk,
    );
}

/// # Safety
/// SAFETY: The weak alias has the backtrace(3) buffer and size contract.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.loongarch64_unw_backtrace")]
pub unsafe extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int {
    naked_asm!(".weak backtrace", ".subsection 2");
}

/// # Safety
/// SAFETY: The caller provides size writable slots and an optional live capture.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unw_backtrace2(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _context: *mut c_void,
    _flags: c_int,
) -> c_int {
    naked_asm!(
        ".cfi_startproc",
        "beqz $a2, 2f",
        "b {walk}",
        // unw_backtrace2 includes its own frame when it captures the context.
        "2: pcaddi $a2, 0",
        "b {capture}",
        ".cfi_endproc",
        walk = sym walk,
        capture = sym capture_and_walk,
    );
}

// SAFETY: Both entry points tail-call with their caller's registers intact.
#[unsafe(naked)]
unsafe extern "C" fn capture_and_walk(
    _buffer: *mut *mut c_void,
    _size: c_int,
    _entry: usize,
) -> c_int {
    naked_asm!(
        ".cfi_startproc",
        "addi.d $sp, $sp, -{frame}",
        ".cfi_def_cfa_offset {frame}",
        "st.d $ra, $sp, {args}",
        ".cfi_offset 1, {args} - {frame}",
        "st.d $a0, $sp, {args} + 8",
        "st.d $a1, $sp, {args} + 16",
        "st.d $a2, $sp, {args} + 24",
        "move $a0, $sp",
        "bl {getcontext}",
        // Replace our own PC, RA and SP with those of the caller.
        "ld.d $t0, $sp, {args}",
        "st.d $t0, $sp, {mc}",
        "st.d $t0, $sp, {mc} + 8 * (1 + 1)",
        "addi.d $t0, $sp, {frame}",
        "st.d $t0, $sp, {mc} + 8 * (1 + 3)",
        "ld.d $a0, $sp, {args} + 8",
        "ld.d $a1, $sp, {args} + 16",
        "move $a2, $sp",
        "move $a3, $zero",
        "ld.d $a4, $sp, {args} + 24",
        "bl {collect}",
        "ld.d $ra, $sp, {args}",
        ".cfi_restore 1",
        "addi.d $sp, $sp, {frame}",
        ".cfi_def_cfa_offset 0",
        "ret",
        ".cfi_endproc",
        frame = const FRAME_BYTES, args = const CAPTURE_BYTES, mc = const MCONTEXT,
        getcontext = sym _Uloongarch64_getcontext, collect = sym collect,
    );
}

// SAFETY: The caller supplies a writable buffer and a live context.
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
    // SAFETY: Arguments retain their public bounds and lifetime.
    unsafe { collect(buffer, size, context, signal, 0) }
}

// SAFETY: The buffer has size writable slots. The context remains live during the walk.
unsafe extern "C" fn collect(
    buffer: *mut *mut c_void,
    size: c_int,
    context: *const c_void,
    signal: bool,
    entry: usize,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    let Ok(mut frame) = LocalCursor::from_context(context as u64, signal) else {
        return 0;
    };
    let mut count = 0;
    if entry != 0 {
        // SAFETY: size is positive.
        unsafe { buffer.write(entry as *mut c_void) };
        count += 1;
    }
    while count < size {
        // SAFETY: count is within the output buffer.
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
