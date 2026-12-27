// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `longjmp` for the jump buffers of C libraries whose layout is known: the unwinder checks
//! that the frame of `setjmp` is still active.

use core::ffi::{c_int, c_void};
use core::mem::MaybeUninit;

#[cfg(target_os = "freebsd")]
use crate::freebsd::{JumpBuffer, stale_frame};
use crate::machine::{CURSOR_WORDS, STACK_POINTER, get_reg, getcontext, init_local, step};
#[cfg(target_env = "musl")]
use crate::musl::{JumpBuffer, stale_frame};

/// `unw_context_t`: 192 bytes on Arm, and elsewhere the C library's `ucontext_t`, which is
/// smaller than 1024 bytes on x86-64 musl and FreeBSD.
#[repr(C, align(16))]
struct Context([usize; 128]);

/// `unw_cursor_t`.
#[repr(C, align(16))]
struct Cursor([usize; CURSOR_WORDS]);

#[link(name = "c")]
unsafe extern "C" {
    pub safe fn abort() -> !;
}

/// The stack pointer of the cursor's frame.
///
/// # Safety
/// `cursor` must be an initialized libunwind cursor.
unsafe fn stack_pointer(cursor: *mut c_void) -> Option<usize> {
    let mut sp = 0;
    // SAFETY: The caller supplies a valid cursor, and `sp` is a writable word.
    (unsafe { get_reg(cursor, STACK_POINTER, &raw mut sp) } == 0).then_some(sp)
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
fn frame_is_active(target: usize, jumper: usize) -> bool {
    // Not every `getcontext` writes the floating-point state and the pointers to it.
    let mut context = MaybeUninit::<Context>::zeroed();
    let context = context.as_mut_ptr().cast::<c_void>();
    let mut cursor = MaybeUninit::<Cursor>::uninit();
    let cursor = cursor.as_mut_ptr().cast::<c_void>();
    // SAFETY: Both buffers have the size and alignment of the C types. This function's frame
    // stays live while the cursor refers to the captured context.
    if unsafe { getcontext(context) != 0 || init_local(cursor, context) != 0 } {
        return false;
    }
    // SAFETY: `init_local` succeeded.
    let Some(mut sp) = (unsafe { stack_pointer(cursor) }) else {
        return false;
    };
    let mut found_jumper = false;
    // SAFETY: The cursor stays valid between steps.
    while unsafe { step(cursor) } > 0 {
        // SAFETY: The step succeeded, so the cursor describes the caller.
        let Some(caller) = (unsafe { stack_pointer(cursor) }) else {
            return false;
        };
        found_jumper |= sp == jumper;
        // DEVIATION(setjmp-extended-frame, libunwind-setjmp man page): libunwind accepts only a
        // frame whose stack pointer still equals the saved one, and aborts otherwise. Accept a
        // frame that has grown since setjmp, so a jump past alloca works as with the C library's longjmp.
        // Why: the C standard allows the jump while the function is active (commit 95ce9146).
        if found_jumper && (sp..caller).contains(&target) {
            return true;
        }
        sp = caller;
    }
    // The size of the last frame is unknown.
    (found_jumper || sp == jumper) && sp == target
}

/// Return `value`, or 1 instead of 0, from the `setjmp` call that filled in `env`.
///
/// Stop the program if unwinding does not find the frame of that call.
///
/// # Safety
/// `env` must be a buffer that the C library filled in on this thread, `jumper` the stack
/// pointer of the function that asked for the jump, and `finish` a function that jumps back
/// to the matching variant of `setjmp`.
pub unsafe extern "C" fn jump(
    env: *const JumpBuffer,
    value: c_int,
    jumper: usize,
    finish: unsafe extern "C" fn(*const JumpBuffer, c_int) -> !,
) -> ! {
    // SAFETY: The caller supplies a filled buffer. `finish` runs only for an active frame.
    unsafe {
        if !frame_is_active((*env).caller_sp(), jumper) {
            stale_frame();
        }
        finish(env, value)
    }
}
