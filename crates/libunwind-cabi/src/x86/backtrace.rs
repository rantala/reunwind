// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Start a walk at the public entry point's caller, independent of compiler inlining.

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use core::mem::MaybeUninit;
use reunwind_arch_x86::UNW_X86_EIP;
use reunwind_common_x86::UnwCursor;

use super::{address_space, machine, remote};

// SAFETY: The caller provides size writable instruction-pointer slots.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.x86_unw_backtrace")]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn unw_backtrace(_: *mut *mut c_void, _: c_int) -> c_int {
    naked_asm!(
        ".subsection 1",
        ".cfi_startproc",
        "xor eax, eax",
        "jmp {capture}",
        ".cfi_endproc",
        ".subsection 2",
        capture = sym capture,
    );
}

// SAFETY: This weak alias accepts the same buffer as unw_backtrace.
#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.x86_unw_backtrace")]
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
    // libunwind's null-context unw_backtrace2 includes its own frame.
    naked_asm!(
        ".cfi_startproc",
        "cmp dword ptr [esp + 12], 0",
        "jne {walk}",
        "call 2f",
        ".cfi_adjust_cfa_offset 4",
        "2:",
        "pop eax",
        ".cfi_adjust_cfa_offset -4",
        "jmp {capture}",
        ".cfi_endproc",
        walk = sym walk,
        capture = sym capture,
    );
}

// SAFETY: Entered with the public arguments on the stack, and EAX holds the
// optional extra PC. Restore the callee-saved frame pointer before returning.
#[unsafe(naked)]
unsafe extern "C" fn capture() -> c_int {
    // i386 psABI §2.2.2, GNU/Linux sys/ucontext.h. Reserve 368 bytes of
    // context and 32 bytes for outgoing aligned calls and the optional PC.
    naked_asm!(
        ".cfi_startproc",
        "push ebp",
        ".cfi_def_cfa_offset 8",
        ".cfi_offset ebp, -8",
        "mov ebp, esp",
        ".cfi_def_cfa_register ebp",
        "and esp, -16",
        "sub esp, 400",
        "mov [esp + 16], eax",
        "lea edx, [esp + 32]",
        "mov [esp], edx",
        "call {getcontext}",
        "lea edx, [esp + 32]",
        "mov eax, [ebp]",
        "mov [edx + 44], eax",
        "lea eax, [ebp + 8]",
        "mov [edx + 48], eax",
        "mov eax, [ebp + 4]",
        "mov [edx + 76], eax",
        "mov eax, [ebp + 8]",
        "mov [esp], eax",
        "mov eax, [ebp + 12]",
        "mov [esp + 4], eax",
        "mov [esp + 8], edx",
        "mov dword ptr [esp + 12], 0",
        "call {collect}",
        "leave",
        ".cfi_restore ebp",
        ".cfi_def_cfa esp, 4",
        "ret",
        ".cfi_endproc",
        getcontext = sym machine::capture,
        collect = sym collect,
    );
}

// SAFETY: Tail-called from unw_backtrace2 with its original C call frame.
unsafe extern "C" fn walk(
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
    flags: c_int,
) -> c_int {
    // SAFETY: Forward the public buffer bounds and explicit context.
    unsafe { collect(buffer, size, uc, flags, 0) }
}

// SAFETY: The context and output buffer satisfy unw_backtrace2(3).
unsafe extern "C" fn collect(
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
    flags: c_int,
    entry: usize,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    let mut storage = MaybeUninit::<UnwCursor>::uninit();
    let cursor = storage.as_mut_ptr();
    // Preserve the prepended entry PC even if cursor construction fails, as the
    // other architectures' collect functions do.
    let mut count = 0;
    if entry != 0 {
        // SAFETY: size is positive.
        unsafe { buffer.write(entry as *mut c_void) };
        count += 1;
    }
    // SAFETY: The caller owns the live context and our cursor storage is writable.
    if unsafe { remote::init_local(cursor, address_space::local_space(), uc, flags, false) } < 0 {
        return count;
    }
    while count < size {
        let mut pc = 0;
        // SAFETY: Cursor is initialized and count is within the output buffer.
        unsafe {
            // Report a zero PC like any other. A call through a null pointer has callers,
            // and step returns zero at the end of the stack.
            if remote::get_reg(cursor, UNW_X86_EIP, &mut pc) < 0 {
                break;
            }
            buffer.add(count as usize).write(pc as *mut c_void);
            count += 1;
            if count == size || remote::step(cursor) <= 0 {
                break;
            }
        }
    }
    count
}
