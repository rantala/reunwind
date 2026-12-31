// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The jump buffer of FreeBSD riscv64.

use core::ffi::c_int;

use super::save_mask;

/// `_JB_MAGIC__SETJMP` in `<machine/setjmp.h>`.
pub const MAGIC_UNDERSCORE: usize = 0xbe87_fd8a_2910_af00;
/// `_JB_MAGIC_SETJMP`.
pub const MAGIC: usize = MAGIC_UNDERSCORE + 1;

/// `struct _jmp_buf` in `<machine/setjmp.h>`, as FreeBSD's `lib/libc/riscv/gen` fills it in.
/// FreeBSD defines `jmp_buf` as an array of `long` (8-byte alignment on RV64).
#[repr(C)]
pub struct JumpBuffer {
    pub magic: usize,
    pub sp: usize,
    /// s0 to s11 and ra.
    general: [u64; 13],
    /// fs0 to fs11.
    float: [u64; 12],
    /// `sigset_t`. Only `setjmp` writes it.
    pub mask: [u32; 4],
    unused: [u64; 35],
}

// `_JB_SIGMASK` is 27, and `_JBLEN` is 63.
const _: () = assert!(core::mem::offset_of!(JumpBuffer, mask) == 27 * 8);
const _: () = assert!(size_of::<JumpBuffer>() == (63 + 1) * 8);

impl JumpBuffer {
    /// # Safety
    /// `env` must point to a filled jump buffer.
    pub unsafe fn saved_return_ip(env: *const Self) -> usize {
        // SAFETY: `general[12]` is `ra`.
        unsafe { (&raw const (*env).general[12]).read() as usize }
    }
}

/// Define a function that saves its caller's registers and ends with the given instructions. A
/// call preserves s0 to s11, sp and fs0 to fs11 (RISC-V psABI, Register Convention).
/// This function leaves sp unchanged, so it needs no unwind information.
macro_rules! setjmp_function {
    ($(#[$doc:meta])* $name:ident, $magic:expr, $($last:literal),+ $(, $operand:ident = sym $value:path)?) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *mut JumpBuffer) -> c_int {
            core::arch::naked_asm!(
                "li t0, {magic_value}",
                "sd t0, {magic}(a0)",
                "sd sp, {sp}(a0)",
                "sd s0, {general} + 0(a0)",
                "sd s1, {general} + 8(a0)",
                "sd s2, {general} + 16(a0)",
                "sd s3, {general} + 24(a0)",
                "sd s4, {general} + 32(a0)",
                "sd s5, {general} + 40(a0)",
                "sd s6, {general} + 48(a0)",
                "sd s7, {general} + 56(a0)",
                "sd s8, {general} + 64(a0)",
                "sd s9, {general} + 72(a0)",
                "sd s10, {general} + 80(a0)",
                "sd s11, {general} + 88(a0)",
                "sd ra, {general} + 96(a0)",
                "fsd fs0, {float} + 0(a0)",
                "fsd fs1, {float} + 8(a0)",
                "fsd fs2, {float} + 16(a0)",
                "fsd fs3, {float} + 24(a0)",
                "fsd fs4, {float} + 32(a0)",
                "fsd fs5, {float} + 40(a0)",
                "fsd fs6, {float} + 48(a0)",
                "fsd fs7, {float} + 56(a0)",
                "fsd fs8, {float} + 64(a0)",
                "fsd fs9, {float} + 72(a0)",
                "fsd fs10, {float} + 80(a0)",
                "fsd fs11, {float} + 88(a0)",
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
    _setjmp, MAGIC_UNDERSCORE, "li a0, 0", "ret"
}

setjmp_function! {
    /// Save the registers and the signal mask in `env` and return 0. Return again when `longjmp`
    /// jumps back.
    ///
    /// # Safety
    /// `env` must be a writable jump buffer.
    setjmp, MAGIC, "tail {save_mask}", save_mask = sym save_mask
}

/// Continue in [`setjmp`] if `save` is not zero, and otherwise in [`_setjmp`].
///
/// # Safety
/// `env` must be a writable jump buffer.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn sigsetjmp(env: *mut JumpBuffer, save: c_int) -> c_int {
    core::arch::naked_asm!(
        "beqz a1, 0f",
        "tail {with_mask}",
        "0:",
        "tail {without_mask}",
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
    // a0 and a1 hold arguments. a0 returns the result (RISC-V psABI, Integer Calling Convention).
    core::arch::naked_asm!(
        "ld s0, {general} + 0(a0)",
        "ld s1, {general} + 8(a0)",
        "ld s2, {general} + 16(a0)",
        "ld s3, {general} + 24(a0)",
        "ld s4, {general} + 32(a0)",
        "ld s5, {general} + 40(a0)",
        "ld s6, {general} + 48(a0)",
        "ld s7, {general} + 56(a0)",
        "ld s8, {general} + 64(a0)",
        "ld s9, {general} + 72(a0)",
        "ld s10, {general} + 80(a0)",
        "ld s11, {general} + 88(a0)",
        "ld ra, {general} + 96(a0)",
        "fld fs0, {float} + 0(a0)",
        "fld fs1, {float} + 8(a0)",
        "fld fs2, {float} + 16(a0)",
        "fld fs3, {float} + 24(a0)",
        "fld fs4, {float} + 32(a0)",
        "fld fs5, {float} + 40(a0)",
        "fld fs6, {float} + 48(a0)",
        "fld fs7, {float} + 56(a0)",
        "fld fs8, {float} + 64(a0)",
        "fld fs9, {float} + 72(a0)",
        "fld fs10, {float} + 80(a0)",
        "fld fs11, {float} + 88(a0)",
        "ld sp, {sp}(a0)",
        "seqz a0, a1",
        "add a0, a0, a1",
        "ret",
        sp = const core::mem::offset_of!(JumpBuffer, sp),
        general = const core::mem::offset_of!(JumpBuffer, general),
        float = const core::mem::offset_of!(JumpBuffer, float),
    )
}
