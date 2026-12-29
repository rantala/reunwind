// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The jump buffer of FreeBSD arm64.

use core::ffi::c_int;

use super::save_mask;

/// `_JB_MAGIC__SETJMP` in `<machine/setjmp.h>`.
pub const MAGIC_UNDERSCORE: usize = 0xfb5d_2583_7d7f_f700;
/// `_JB_MAGIC_SETJMP`.
pub const MAGIC: usize = MAGIC_UNDERSCORE + 1;

/// `struct _jmp_buf` in `<machine/setjmp.h>`, as FreeBSD's `lib/libc/aarch64/gen` fills it in.
#[repr(C, align(16))]
pub struct JumpBuffer {
    pub magic: usize,
    pub sp: usize,
    /// x19 to x30.
    general: [u64; 12],
    /// The lower halves of v8 to v15.
    float: [u64; 8],
    /// `sigset_t`. Only `setjmp` writes it.
    pub mask: [u32; 4],
    unused: [u64; 40],
}

// `_JB_SIGMASK` is 22, and `_JBLEN` is 31.
const _: () = assert!(core::mem::offset_of!(JumpBuffer, mask) == 22 * 8);
const _: () = assert!(size_of::<JumpBuffer>() == (31 + 1) * 16);

impl JumpBuffer {
    /// # Safety
    /// `env` must point to a filled jump buffer.
    pub unsafe fn saved_return_ip(env: *const Self) -> usize {
        // SAFETY: `general[11]` is `x30` (LR).
        unsafe { (&raw const (*env).general[11]).read() as usize }
    }
}

/// Define a function that saves its caller's registers and ends with the given instructions. A
/// call preserves x19 to x29, the stack pointer and the lower halves of v8 to v15 (AAPCS64
/// §6.1). It never changes the stack pointer, so it needs no unwind information.
macro_rules! setjmp_function {
    ($(#[$doc:meta])* $name:ident, $magic:expr, $($last:literal),+ $(, $operand:ident = sym $value:path)?) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *mut JumpBuffer) -> c_int {
            core::arch::naked_asm!(
                "mov x9, sp",
                "movz x8, #({magic_value} & 0xffff)",
                "movk x8, #(({magic_value} >> 16) & 0xffff), lsl #16",
                "movk x8, #(({magic_value} >> 32) & 0xffff), lsl #32",
                "movk x8, #(({magic_value} >> 48) & 0xffff), lsl #48",
                "str x8, [x0, #{magic}]",
                "str x9, [x0, #{sp}]",
                "stp x19, x20, [x0, #{general} + 0]",
                "stp x21, x22, [x0, #{general} + 16]",
                "stp x23, x24, [x0, #{general} + 32]",
                "stp x25, x26, [x0, #{general} + 48]",
                "stp x27, x28, [x0, #{general} + 64]",
                "stp x29, x30, [x0, #{general} + 80]",
                "stp d8, d9, [x0, #{float} + 0]",
                "stp d10, d11, [x0, #{float} + 16]",
                "stp d12, d13, [x0, #{float} + 32]",
                "stp d14, d15, [x0, #{float} + 48]",
                $($last,)+
                magic_value = const $magic,
                magic = const core::mem::offset_of!(JumpBuffer, magic),
                sp = const core::mem::offset_of!(JumpBuffer, sp),
                general = const core::mem::offset_of!(JumpBuffer, general),
                float = const core::mem::offset_of!(JumpBuffer, float),
                $($operand = sym $value,)?
            )
        }
    };
}

setjmp_function! {
    /// Save the registers in `env` and return 0. Return again when `_longjmp` jumps back.
    ///
    /// # Safety
    /// `env` must be a writable jump buffer.
    _setjmp, MAGIC_UNDERSCORE, "mov w0, #0", "ret"
}

setjmp_function! {
    /// Save the registers and the signal mask in `env` and return 0. Return again when `longjmp`
    /// jumps back.
    ///
    /// # Safety
    /// `env` must be a writable jump buffer.
    setjmp, MAGIC, "b {save_mask}", save_mask = sym save_mask
}

/// Continue in [`setjmp`] if `save` is not zero, and otherwise in [`_setjmp`].
///
/// # Safety
/// `env` must be a writable jump buffer.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn sigsetjmp(env: *mut JumpBuffer, save: c_int) -> c_int {
    core::arch::naked_asm!(
        "cbz w1, 0f",
        "b {with_mask}",
        "0:",
        "b {without_mask}",
        with_mask = sym setjmp,
        without_mask = sym _setjmp,
    )
}

/// Load the registers and return `value` from `setjmp`, or 1 instead of 0 (longjmp(3)).
///
/// # Safety
/// `env` must be a buffer that `setjmp` or `_setjmp` filled in, and its frame must be active.
#[unsafe(naked)]
pub unsafe extern "C" fn restore(env: *const JumpBuffer, value: c_int) -> ! {
    // The arguments are in x0 and w1, and w0 holds the result (AAPCS64 §6.8.2 and §6.9).
    core::arch::naked_asm!(
        "ldr x9, [x0, #{sp}]",
        "ldp x19, x20, [x0, #{general} + 0]",
        "ldp x21, x22, [x0, #{general} + 16]",
        "ldp x23, x24, [x0, #{general} + 32]",
        "ldp x25, x26, [x0, #{general} + 48]",
        "ldp x27, x28, [x0, #{general} + 64]",
        "ldp x29, x30, [x0, #{general} + 80]",
        "ldp d8, d9, [x0, #{float} + 0]",
        "ldp d10, d11, [x0, #{float} + 16]",
        "ldp d12, d13, [x0, #{float} + 32]",
        "ldp d14, d15, [x0, #{float} + 48]",
        "mov sp, x9",
        "cmp w1, #0",
        "csinc w0, w1, wzr, ne",
        "ret",
        sp = const core::mem::offset_of!(JumpBuffer, sp),
        general = const core::mem::offset_of!(JumpBuffer, general),
        float = const core::mem::offset_of!(JumpBuffer, float),
    )
}
