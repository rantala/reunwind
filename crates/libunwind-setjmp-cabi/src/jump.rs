// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `longjmp` for the jump buffers of C libraries whose layout is known: the unwinder checks
//! that the frame of `setjmp` is still active.

use core::ffi::{c_int, c_void};
use core::mem::MaybeUninit;

#[cfg(target_os = "freebsd")]
use crate::freebsd::{JumpBuffer, stale_frame};
use crate::machine::{
    CURSOR_WORDS, LOCAL_ADDR_SPACE, STACK_POINTER, get_proc_info, get_proc_info_by_ip,
    get_proc_name_by_ip, get_reg, getcontext, init_local, is_signal_frame, step,
};
#[cfg(target_env = "musl")]
use crate::musl::{JumpBuffer, stale_frame};

/// `unw_context_t`: 192 bytes on Arm, and elsewhere the C library's `ucontext_t`, which is
/// smaller than 1024 bytes on x86-64 musl and FreeBSD.
#[repr(C, align(16))]
struct Context([usize; 128]);

/// `unw_cursor_t`.
#[repr(C, align(16))]
struct Cursor([usize; CURSOR_WORDS]);

/// Prefix of `unw_proc_info_t` with trailing space for all target fields.
/// The trailing words stay [`MaybeUninit`] because `unw_proc_info_t` contains
/// trailing C struct padding that `unw_get_proc_info` may leave uninitialized.
#[repr(C, align(8))]
struct ProcInfo {
    start_ip: usize,
    end_ip: usize,
    _rest: [MaybeUninit<usize>; 16],
}

#[link(name = "c")]
unsafe extern "C" {
    pub safe fn abort() -> !;
}

/// Off-stack storage for large cursors (`riscv64` 32 KiB, `arm` 16 KiB) so a jump from a
/// standard `SIGSTKSZ` alternate signal stack does not overflow the signal stack.
#[cfg(all(
    target_os = "freebsd",
    any(target_arch = "riscv64", target_arch = "arm")
))]
struct CursorBuf(*mut c_void);

#[cfg(all(
    target_os = "freebsd",
    any(target_arch = "riscv64", target_arch = "arm")
))]
impl CursorBuf {
    fn new() -> Option<Self> {
        // FreeBSD `<sys/mman.h>`: PROT_READ|PROT_WRITE = 3, MAP_PRIVATE|MAP_ANON = 0x1002.
        const PROT_RW: c_int = 3;
        const MAP_PRIVATE_ANON: c_int = 0x1002;
        #[link(name = "c")]
        unsafe extern "C" {
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: c_int,
                flags: c_int,
                fd: c_int,
                offset: i64,
            ) -> *mut c_void;
            fn __error() -> *mut c_int;
        }
        // SAFETY: Save/restore thread-local errno across an async-signal-safe mmap syscall.
        unsafe {
            let saved = *__error();
            let ptr = mmap(
                core::ptr::null_mut(),
                size_of::<Cursor>(),
                PROT_RW,
                MAP_PRIVATE_ANON,
                -1,
                0,
            );
            *__error() = saved;
            if ptr == core::ptr::without_provenance_mut(!0usize) {
                None
            } else {
                Some(Self(ptr))
            }
        }
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0
    }
}

#[cfg(all(
    target_os = "freebsd",
    any(target_arch = "riscv64", target_arch = "arm")
))]
impl Drop for CursorBuf {
    fn drop(&mut self) {
        // FreeBSD `<sys/syscall.h>`: SYS_munmap = 73 on every architecture.
        const SYS_MUNMAP: c_int = 73;
        #[link(name = "c")]
        unsafe extern "C" {
            fn syscall(number: c_int, ...) -> c_int;
            fn __error() -> *mut c_int;
        }
        // SAFETY: `self.0` was mapped for `size_of::<Cursor>()` bytes in `CursorBuf::new`.
        // Use the raw `munmap` syscall (matching `reunwind-os::sys::munmap`) and preserve errno.
        unsafe {
            let saved = *__error();
            syscall(SYS_MUNMAP, self.0, size_of::<Cursor>());
            *__error() = saved;
        }
    }
}

#[cfg(not(all(
    target_os = "freebsd",
    any(target_arch = "riscv64", target_arch = "arm")
)))]
struct CursorBuf(MaybeUninit<Cursor>);

#[cfg(not(all(
    target_os = "freebsd",
    any(target_arch = "riscv64", target_arch = "arm")
)))]
impl CursorBuf {
    fn new() -> Option<Self> {
        Some(Self(MaybeUninit::uninit()))
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast::<c_void>()
    }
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

/// The instruction pointer of the cursor's frame.
///
/// # Safety
/// `cursor` must be an initialized libunwind cursor.
#[cfg(target_arch = "x86_64")]
unsafe fn instruction_pointer(cursor: *mut c_void) -> Option<usize> {
    let mut ip = 0;
    // SAFETY: The caller supplies a valid cursor, and `ip` is a writable word.
    (unsafe { get_reg(cursor, crate::machine::INSTRUCTION_POINTER, &raw mut ip) } == 0)
        .then_some(ip)
}

/// On x86-64, check whether `ip` itself lies in a signal trampoline without the
/// `after_sigframe` flag carried by the walking cursor.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn ip_is_trampoline(ip: usize) -> bool {
    if ip == 0 {
        return false;
    }
    let mut context = MaybeUninit::<Context>::zeroed();
    let context = context.as_mut_ptr().cast::<c_void>();
    let Some(mut cursor_buf) = CursorBuf::new() else {
        return false;
    };
    let cursor = cursor_buf.as_mut_ptr();
    // SAFETY: Both buffers have the size and alignment of the C types, and `cursor` is
    // freshly initialized (so `after_sigframe` is 0). Setting RIP probes only the code at `ip`.
    unsafe {
        if getcontext(context) != 0 || init_local(cursor, context) != 0 {
            return false;
        }
        if crate::machine::set_reg(cursor, crate::machine::INSTRUCTION_POINTER, ip) != 0 {
            return false;
        }
        is_signal_frame(cursor) > 0
    }
}

/// Procedure bounds `[start_ip, end_ip)` that `lookup` stores in an `unw_proc_info_t`.
fn proc_bounds(lookup: impl FnOnce(*mut c_void) -> c_int) -> Option<(usize, usize)> {
    let mut pi = MaybeUninit::<ProcInfo>::zeroed();
    if lookup(pi.as_mut_ptr().cast()) != 0 {
        return None;
    }
    let ptr = pi.as_ptr();
    // SAFETY: The lookup populated the leading `start_ip` and `end_ip` fields.
    // Read only those two fields via raw pointers so trailing C struct padding stays unread.
    let (start_ip, end_ip) = unsafe {
        (
            (&raw const (*ptr).start_ip).read(),
            (&raw const (*ptr).end_ip).read(),
        )
    };
    (start_ip < end_ip).then_some((start_ip, end_ip))
}

/// Whether the procedure at `start` is a whole function and not one part of a split function.
///
/// Compilers move unlikely code out of a function into a part with its own unwind information.
/// GCC and LLVM name that part `<function>.cold`, and LLVM's basic block sections use
/// `<function>.__part.<n>`. Without a symbol exactly at `start`, as in a stripped program, the
/// answer is unknown, so return false.
fn is_whole_function(start: usize) -> bool {
    let mut name = [0u8; 256];
    let mut offset = usize::MAX;
    // SAFETY: The buffers are writable for the given sizes. The local address space needs no
    // argument.
    let rc = unsafe {
        get_proc_name_by_ip(
            LOCAL_ADDR_SPACE,
            start,
            name.as_mut_ptr().cast(),
            name.len(),
            &raw mut offset,
            core::ptr::null_mut(),
        )
    };
    // A truncated name is an error, so the markers cannot be cut off unnoticed.
    rc == 0
        && offset == 0
        && ![&b".cold"[..], b".__part."]
            .iter()
            .any(|marker| name.windows(marker.len()).any(|part| part == *marker))
}

/// Whether `return_ip` is certainly in another function than the procedure `[start, end)`.
fn is_other_function(return_ip: usize, (start, end): (usize, usize)) -> bool {
    if (start..end).contains(&return_ip) {
        return false;
    }
    // The call to `setjmp` precedes its return address.
    let call = return_ip.wrapping_sub(1);
    let bounds = proc_bounds(|pi| {
        // SAFETY: `pi` has room for `unw_proc_info_t`. The local address space needs no argument.
        unsafe { get_proc_info_by_ip(LOCAL_ADDR_SPACE, call, pi, core::ptr::null_mut()) }
    });
    bounds.is_some_and(|(other, _)| {
        other != start && is_whole_function(start) && is_whole_function(other)
    })
}

/// Unwind this thread until the frame whose stack area contains `target`.
///
/// `jumper` is the stack pointer of the frame that called `longjmp`. The frames below it belong
/// to this library and can cover the remains of a function that has returned.
///
/// `setjmp` recorded the stack pointer of its caller. That frame owns the addresses from its
/// stack pointer up to the one of its own caller. Compare with the whole range, because the
/// function can have moved its stack pointer down since, for example with `alloca`. Skip the
/// strict containment check on the signal trampoline itself (whose `(sp..caller)` can span an
/// alternate signal stack and the main stack, which would otherwise contain a stale buffer's
/// saved SP), while keeping both exact `sp == target` and grown-frame matches on the
/// interrupted frame (which x86-64 also reports as a signal frame immediately after the
/// trampoline). For the jumper's own frame (`sp == jumper`), also reject a saved return IP that is
/// in another function, so a sibling frame of the same size or larger cannot falsely accept a dead
/// sibling's saved stack pointer. Accept the frame when the two IPs can be in parts of one split
/// function.
fn frame_is_active(target: usize, return_ip: Option<usize>, jumper: usize) -> bool {
    // Not every `getcontext` writes the floating-point state and the pointers to it.
    let mut context = MaybeUninit::<Context>::zeroed();
    let context = context.as_mut_ptr().cast::<c_void>();
    let Some(mut cursor_buf) = CursorBuf::new() else {
        return false;
    };
    let cursor = cursor_buf.as_mut_ptr();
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
    #[cfg(target_arch = "x86_64")]
    let mut prev_was_trampoline = false;
    loop {
        found_jumper |= sp == jumper;
        // SAFETY: `cursor` describes the current frame before stepping.
        let signal = unsafe { is_signal_frame(cursor) } > 0;
        // On x86-64 `is_signal_frame` returns 1 on both the signal trampoline and the
        // immediately following interrupted frame. When the previous frame was already a
        // trampoline, probe `ip` on a fresh cursor so a nested signal interrupting a
        // trampoline is still recognized as a trampoline rather than toggling to false.
        #[cfg(target_arch = "x86_64")]
        let is_trampoline = {
            let is_tramp = signal
                && (!prev_was_trampoline
                    // SAFETY: `cursor` is initialized for the current frame.
                    || unsafe { instruction_pointer(cursor) }.is_some_and(ip_is_trampoline));
            prev_was_trampoline = is_tramp;
            is_tramp
        };
        // On AArch64, Arm and RV64 `is_signal_frame` returns 1 only on the trampoline itself.
        #[cfg(not(target_arch = "x86_64"))]
        let is_trampoline = signal;
        let bounds = if !is_trampoline && sp == jumper && sp <= target && return_ip.is_some() {
            // SAFETY: `cursor` is initialized for the current frame, and `pi` has room for
            // `unw_proc_info_t`.
            proc_bounds(|pi| unsafe { get_proc_info(cursor, pi) })
        } else {
            None
        };
        // SAFETY: The cursor stays valid between steps.
        if unsafe { step(cursor) } <= 0 {
            break;
        }
        // SAFETY: The step succeeded, so the cursor describes the caller.
        let Some(caller) = (unsafe { stack_pointer(cursor) }) else {
            return false;
        };
        if found_jumper {
            // DEVIATION(setjmp-extended-frame, libunwind-setjmp man page): libunwind accepts only a
            // frame whose stack pointer still equals the saved one, and aborts otherwise. Accept a
            // frame that has grown since setjmp, so a jump past alloca works as with the C library's longjmp.
            // Why: the C standard allows the jump while the function is active (commit 95ce9146).
            if sp == target || (!is_trampoline && (sp..caller).contains(&target)) {
                let accept = if sp == jumper {
                    match (return_ip, bounds) {
                        (Some(pc), Some((start, end))) if end.saturating_sub(start) > 4 => {
                            !is_other_function(pc, (start, end))
                        }
                        _ => true,
                    }
                } else {
                    true
                };
                if accept {
                    return true;
                }
            }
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
    // SAFETY: The caller supplies a filled buffer. Read fields via raw pointers without
    // creating a reference over trailing unwritten slots. `finish` runs only for an active frame.
    unsafe {
        let target = JumpBuffer::caller_sp(env);
        let return_ip = JumpBuffer::return_ip(env, finish);
        if !frame_is_active(target, return_ip, jumper) {
            stale_frame();
        }
        finish(env, value)
    }
}
