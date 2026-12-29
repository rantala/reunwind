// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! GNU/Linux sys/ucontext.h, i386 gregset_t offsets, checked by test_x86_native.c.

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};

// SAFETY: The argument points to writable GNU i386 ucontext_t storage.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_getcontext(_: *mut c_void) -> c_int {
    naked_asm!("jmp {capture}", capture = sym capture);
}

// SAFETY: Called under the same ABI as the public getcontext entry.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn capture(_: *mut c_void) -> c_int {
    // i386 psABI §2.2.2: at entry ESP addresses the return PC, then the
    // context argument. Record the caller's post-return stack pointer.
    naked_asm!(
        "mov eax, [esp + 4]",
        "test eax, eax",
        "jnz 3f",
        "mov eax, -1",
        "ret",
        "3:",
        "mov [eax + 36], edi",
        "mov [eax + 40], esi",
        "mov [eax + 44], ebp",
        "mov [eax + 52], ebx",
        "mov [eax + 56], edx",
        "mov [eax + 60], ecx",
        "mov dword ptr [eax + 64], 0",
        "lea ecx, [esp + 4]",
        "mov [eax + 48], ecx",
        "mov [eax + 88], ecx",
        "mov ecx, [esp]",
        "mov [eax + 76], ecx",
        "pushfd",
        "pop dword ptr [eax + 84]",
        "xor ecx, ecx",
        "mov cx, gs",
        "mov [eax + 20], ecx",
        "mov cx, fs",
        "mov [eax + 24], ecx",
        "mov cx, es",
        "mov [eax + 28], ecx",
        "mov cx, ds",
        "mov [eax + 32], ecx",
        "mov cx, cs",
        "mov [eax + 80], ecx",
        "mov cx, ss",
        "mov [eax + 92], ecx",
        "mov dword ptr [eax + 68], 0",
        // Intel SDM Vol. 2, FNSAVE/FRSTOR: the 32-bit FSAVE image is 108 bytes.
        // Capture without consuming any live x87 stack elements.
        "lea ecx, [eax + 236]",
        "mov [eax + 96], ecx",
        "fnsave [ecx]",
        "frstor [ecx]",
        "xor eax, eax",
        "ret"
    )
}

// SAFETY: The context holds a valid continuation on the calling thread.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Ux86_setcontext(_: *const c_void) -> c_int {
    naked_asm!(
        "mov eax, [esp + 4]",
        "test eax, eax",
        "jnz 3f",
        "mov eax, -1",
        "ret",
        "3:",
        "mov ecx, [eax + 96]",
        "test ecx, ecx",
        "jz 2f",
        "frstor [ecx]",
        "2:",
        "mov edi, [eax + 36]",
        "mov esi, [eax + 40]",
        "mov ebp, [eax + 44]",
        "mov ebx, [eax + 52]",
        // The context can lie on the stack we're about to abandon, and i386
        // has no red zone (Intel386 psABI §2.2.2): once ESP moves, a signal
        // handler can overwrite anything below ESP. Copy the last values to
        // [edx - 16 .. edx] while ESP is at or below both the context and
        // those four words: lower ESP first whenever `edx - 16 < esp` (such as
        // restoring a context captured in the same frame). EDX holds target ESP.
        "mov edx, [eax + 48]",
        "lea ecx, [edx - 16]",
        "cmp ecx, esp",
        "jae 4f",
        "mov esp, ecx",
        "4:",
        "mov ecx, [eax + 76]",
        "mov [edx - 4], ecx",
        "mov ecx, [eax + 64]",
        "mov [edx - 8], ecx",
        "mov ecx, [eax + 60]",
        "mov [edx - 12], ecx",
        "mov ecx, [eax + 56]",
        "mov [edx - 16], ecx",
        "lea esp, [edx - 16]",
        "pop edx",
        "pop ecx",
        "pop eax",
        "ret"
    )
}
