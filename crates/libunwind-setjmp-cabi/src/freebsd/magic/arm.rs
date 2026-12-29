// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! The jump buffer of FreeBSD armv7.

use core::ffi::c_int;

use super::save_mask;

/// `_JB_MAGIC__SETJMP_VFP` in `<machine/setjmp.h>` (VFP hard-float ABI saves d8–d15 and fpscr).
pub const MAGIC_UNDERSCORE: usize = 0x4278_f502;
/// `_JB_MAGIC_SETJMP_VFP`.
pub const MAGIC: usize = MAGIC_UNDERSCORE + 1;

/// `struct _jmp_buf` in `<machine/setjmp.h>`, as FreeBSD's `lib/libc/arm/gen` fills it in.
#[repr(C)]
pub struct JumpBuffer {
    pub magic: usize,
    unused: [u32; 12],
    fpscr: u32,
    /// r4 to r12.
    general: [u32; 9],
    pub sp: usize,
    lr: u32,
    /// `sigset_t`. Only `setjmp` writes it.
    pub mask: [u32; 4],
    unused_too: [u32; 3],
    /// d8 to d15. The buffer has only word alignment.
    float: [u32; 16],
    unused_end: [u32; 17],
}

// `_JB_REG_R4` is 14, `_JB_SIGMASK` 25, `_JB_REG_D8` 32, and `_JBLEN` 64.
const _: () = assert!(core::mem::offset_of!(JumpBuffer, general) == 14 * 4);
const _: () = assert!(core::mem::offset_of!(JumpBuffer, mask) == 25 * 4);
const _: () = assert!(core::mem::offset_of!(JumpBuffer, float) == 32 * 4);
const _: () = assert!(size_of::<JumpBuffer>() == (64 + 1) * 4);

impl JumpBuffer {
    /// # Safety
    /// `env` must point to a filled jump buffer.
    pub unsafe fn saved_return_ip(env: *const Self) -> usize {
        // Clear the Thumb interworking bit to match unwound code addresses.
        // SAFETY: Caller provides a valid readable buffer.
        (unsafe { (&raw const (*env).lr).read() } & !1) as usize
    }
}

/// Define a function that saves its caller's registers and ends with the given instructions. A
/// call preserves r4 to r11, the stack pointer and d8 to d15 (AAPCS32 §6.1). libc saves r12, too.
/// The function never changes the stack pointer, so it needs no unwind information.
macro_rules! setjmp_function {
    ($(#[$doc:meta])* $name:ident, $magic:expr, $($last:literal),+ $(, $operand:ident = sym $value:path)?) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *mut JumpBuffer) -> c_int {
            core::arch::naked_asm!(
                "movw r2, #({magic_value} & 0xffff)",
                "movt r2, #({magic_value} >> 16)",
                "str r2, [r0, #{magic}]",
                "str sp, [r0, #{sp}]",
                "str lr, [r0, #{lr}]",
                "add r2, r0, #{general}",
                "stm r2, {{r4-r12}}",
                "add r2, r0, #{float}",
                "vstmia r2, {{d8-d15}}",
                "vmrs r2, fpscr",
                "str r2, [r0, #{fpscr}]",
                $($last,)+
                magic_value = const $magic,
                magic = const core::mem::offset_of!(JumpBuffer, magic),
                fpscr = const core::mem::offset_of!(JumpBuffer, fpscr),
                general = const core::mem::offset_of!(JumpBuffer, general),
                sp = const core::mem::offset_of!(JumpBuffer, sp),
                lr = const core::mem::offset_of!(JumpBuffer, lr),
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
    _setjmp, MAGIC_UNDERSCORE, "mov r0, #0", "bx lr"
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
        "cmp r1, #0",
        "bne 0f",
        "b {without_mask}",
        "0:",
        "b {with_mask}",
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
    // The arguments are in r0 and r1, and r0 holds the result (AAPCS32 §6.4 and §6.5). BX
    // returns to Arm or Thumb code. Bit 1 of `magic` marks VFP state (`_JB_MAGIC_*_VFP`).
    core::arch::naked_asm!(
        "ldr r2, [r0, #{magic}]",
        "tst r2, #2",
        "beq 1f",
        "add r2, r0, #{float}",
        "vldmia r2, {{d8-d15}}",
        "ldr r2, [r0, #{fpscr}]",
        "vmsr fpscr, r2",
        "1:",
        "add r2, r0, #{general}",
        "ldm r2, {{r4-r12}}",
        "ldr sp, [r0, #{sp}]",
        "ldr lr, [r0, #{lr}]",
        "movs r0, r1",
        "moveq r0, #1",
        "bx lr",
        magic = const core::mem::offset_of!(JumpBuffer, magic),
        fpscr = const core::mem::offset_of!(JumpBuffer, fpscr),
        general = const core::mem::offset_of!(JumpBuffer, general),
        sp = const core::mem::offset_of!(JumpBuffer, sp),
        lr = const core::mem::offset_of!(JumpBuffer, lr),
        float = const core::mem::offset_of!(JumpBuffer, float),
    )
}
