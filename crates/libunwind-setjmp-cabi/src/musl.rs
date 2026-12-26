// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `longjmp` for jump buffers that x86-64 musl's `setjmp` filled in.

use core::ffi::{c_int, c_void};
use core::mem::MaybeUninit;

/// The part of musl's `jmp_buf` that `setjmp` writes: `__jmp_buf` in `<bits/setjmp.h>`.
///
/// musl stores RBX, RBP, R12 to R15, the caller's RSP after the return, and the return
/// address. These are the registers that a call preserves (x86-64 psABI §3.2.1).
#[repr(C)]
pub struct JumpBuffer {
    preserved: [u64; 6],
    sp: u64,
    pc: u64,
}

/// `unw_context_t`, which is the C library's `ucontext_t`: 936 bytes on x86-64 musl.
#[repr(C, align(16))]
struct Context([u64; 128]);

/// `unw_cursor_t`: `UNW_TDEP_CURSOR_LEN` words in `<libunwind-x86_64.h>`.
#[repr(C, align(16))]
struct Cursor([u64; 127]);

/// `UNW_X86_64_RSP` in `<libunwind-x86_64.h>`.
const UNW_X86_64_RSP: c_int = 7;

unsafe extern "C" {
    fn _Ux86_64_getcontext(context: *mut c_void) -> c_int;
    fn _ULx86_64_init_local(cursor: *mut c_void, context: *mut c_void) -> c_int;
    fn _ULx86_64_step(cursor: *mut c_void) -> c_int;
    fn _ULx86_64_get_reg(cursor: *mut c_void, reg: c_int, value: *mut u64) -> c_int;
}

#[link(name = "c")]
unsafe extern "C" {
    safe fn abort() -> !;
}

/// The stack pointer of the cursor's frame.
///
/// # Safety
/// `cursor` must be an initialized libunwind cursor.
unsafe fn stack_pointer(cursor: *mut c_void) -> Option<u64> {
    let mut sp = 0;
    // SAFETY: The caller supplies a valid cursor, and `sp` is a writable word.
    (unsafe { _ULx86_64_get_reg(cursor, UNW_X86_64_RSP, &raw mut sp) } == 0).then_some(sp)
}

/// Unwind this thread until the frame whose stack area contains `target`.
///
/// `jumper` is the stack pointer of the frame that called `longjmp`. The frames below it belong
/// to this library and can cover the remains of a function that has returned.
///
/// `setjmp` recorded the stack pointer of its caller. That frame owns the addresses from its
/// stack pointer up to the one of its own caller. Compare with the whole range, because the
/// function can have moved its stack pointer down since, for example with `alloca`. A handler
/// on an alternate stack does not match: its range starts above the target or ends at the
/// interrupted stack pointer, which is not above the target of a live frame.
fn frame_is_active(target: u64, jumper: u64) -> bool {
    let mut context = MaybeUninit::<Context>::uninit();
    let context = context.as_mut_ptr().cast::<c_void>();
    let mut cursor = MaybeUninit::<Cursor>::uninit();
    let cursor = cursor.as_mut_ptr().cast::<c_void>();
    // SAFETY: Both buffers have the size and alignment of the C types. This function's frame
    // stays live while the cursor refers to the captured context.
    if unsafe { _Ux86_64_getcontext(context) != 0 || _ULx86_64_init_local(cursor, context) != 0 } {
        return false;
    }
    // SAFETY: `init_local` succeeded.
    let Some(mut sp) = (unsafe { stack_pointer(cursor) }) else {
        return false;
    };
    let mut found_jumper = false;
    // SAFETY: The cursor stays valid between steps.
    while unsafe { _ULx86_64_step(cursor) } > 0 {
        // SAFETY: The step succeeded, so the cursor describes the caller.
        let Some(caller) = (unsafe { stack_pointer(cursor) }) else {
            return false;
        };
        found_jumper |= sp == jumper;
        // DEVIATION(setjmp-extended-frame, libunwind-setjmp man page): libunwind accepts only a
        // frame whose stack pointer still equals the saved one, and aborts otherwise. Accept a
        // frame that has grown since setjmp, so a jump past alloca works as with musl's longjmp.
        // Why: the C standard allows the jump while the function is active (commit 95ce9146).
        if found_jumper && (sp..caller).contains(&target) {
            return true;
        }
        sp = caller;
    }
    // The size of the last frame is unknown.
    (found_jumper || sp == jumper) && sp == target
}

/// Load the registers saved by `setjmp` and return `value` from it.
///
/// # Safety
/// `env` must be a buffer that musl's `setjmp` filled in, and its frame must be active.
#[unsafe(naked)]
unsafe extern "C" fn restore(env: *const JumpBuffer, value: c_int) -> ! {
    // The arguments are in RDI and ESI, and EAX holds the result (x86-64 psABI §3.2.3).
    core::arch::naked_asm!(
        "mov eax, esi",
        "mov rbx, [rdi]",
        "mov rbp, [rdi + 8]",
        "mov r12, [rdi + 16]",
        "mov r13, [rdi + 24]",
        "mov r14, [rdi + 32]",
        "mov r15, [rdi + 40]",
        "mov rsp, [rdi + {sp}]",
        "jmp [rdi + {pc}]",
        sp = const core::mem::offset_of!(JumpBuffer, sp),
        pc = const core::mem::offset_of!(JumpBuffer, pc),
    )
}

/// Return `value`, or 1 instead of 0, from the `setjmp` call that filled in `env`.
///
/// Abort if unwinding does not find the frame of that call.
///
/// # Safety
/// `env` must be a buffer that musl's `setjmp` filled in on this thread, and `jumper` must be
/// the stack pointer of the function that asked for the jump.
unsafe extern "C" fn jump(env: *const JumpBuffer, value: c_int, jumper: u64) -> ! {
    // SAFETY: The caller supplies a filled buffer. `restore` runs only for an active frame.
    unsafe {
        if !frame_is_active((*env).sp, jumper) {
            abort();
        }
        // longjmp(3): a zero value makes setjmp return 1.
        restore(env, if value == 0 { 1 } else { value })
    }
}

/// Define a function that adds its caller's stack pointer as a third argument (RDX) and
/// continues in [`jump`]. The tail jump leaves no frame, so it needs no unwind information.
macro_rules! jump_function {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn $name(env: *const JumpBuffer, value: c_int) -> ! {
            core::arch::naked_asm!("lea rdx, [rsp + 8]", "jmp {jump}", jump = sym jump)
        }
    };
}

jump_function! {
    /// Return `value`, or 1 instead of 0, from the `setjmp` call that filled in `env`.
    ///
    /// The signal mask stays as it is. Abort if unwinding does not find the frame of that call.
    ///
    /// # Safety
    /// `env` must be a buffer that musl's `setjmp` filled in on this thread.
    longjmp
}

jump_function! {
    /// The same as [`longjmp`], which does not change the signal mask on musl either.
    ///
    /// # Safety
    /// As for [`longjmp`].
    _longjmp
}

jump_function! {
    /// The same as [`longjmp`].
    ///
    /// musl's `sigsetjmp` saves the mask in the buffer and calls `setjmp` itself. The jump
    /// returns into `sigsetjmp`, which restores the mask if it saved one.
    ///
    /// # Safety
    /// `env` must be a buffer that musl's `sigsetjmp` filled in on this thread.
    siglongjmp
}
