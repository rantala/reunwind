// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD ptrace requests (ptrace(2), `<sys/ptrace.h>`).

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use reunwind_cabi_common::companion::Word;
use reunwind_cabi_common::x86_64_extended::ExtendedRegister;
use reunwind_core::UnwindError;
use reunwind_ptrace_backend::{Register, native, xsave};

use crate::accessors::{Handle, INVALID};

const PT_CONTINUE: c_int = 7;
const PT_IO: c_int = 12;

const PIOD_READ_D: c_int = 1;
const PIOD_WRITE_D: c_int = 2;

/// `struct ptrace_io_desc`.
#[repr(C)]
struct IoDesc {
    op: c_int,
    offs: *mut c_void,
    addr: *mut c_void,
    len: usize,
}

/// `PT_IO`. Returns whether the kernel copied everything.
///
/// # Safety
/// `local` holds `len` bytes, initialized for a write and writable for a read.
unsafe fn copy(pid: c_int, op: c_int, remote: u64, local: *mut c_void, len: usize) -> bool {
    let mut io = IoDesc {
        op,
        offs: remote as *mut c_void,
        addr: local,
        len,
    };
    // SAFETY: The caller vouches for local. The kernel checks the remote range and stores
    // the copied length in io.
    unsafe { libc::ptrace(PT_IO, pid, (&raw mut io).cast(), 0) == 0 && io.len == len }
}

/// Copy memory of the tracee. A partial copy counts as a failure.
pub(crate) fn read_bytes(pid: c_int, addr: u64, dst: &mut [u8]) -> bool {
    // SAFETY: dst is writable.
    unsafe { copy(pid, PIOD_READ_D, addr, dst.as_mut_ptr().cast(), dst.len()) }
}

pub(crate) fn read_word(pid: c_int, addr: Word) -> Option<Word> {
    let mut word = [0; size_of::<Word>()];
    read_bytes(pid, addr, &mut word).then(|| Word::from_ne_bytes(word))
}

pub(crate) fn write_word(pid: c_int, addr: Word, mut word: Word) -> bool {
    // SAFETY: word is initialized.
    unsafe {
        copy(
            pid,
            PIOD_WRITE_D,
            addr,
            (&raw mut word).cast(),
            size_of::<Word>(),
        )
    }
}

pub(crate) fn resume(pid: c_int) -> c_int {
    // SAFETY: Address 1 continues where the tracee stopped. No signal is delivered.
    unsafe {
        libc::ptrace(
            PT_CONTINUE,
            pid,
            ptr::without_provenance_mut::<c_char>(1),
            0,
        )
    }
}

/// Transfer a register set. Unlike Linux, the kernel accepts only its full size.
///
/// # Safety
/// For `PT_GETREGSET`, `base` is null or holds `len` writable bytes, and for
/// `PT_SETREGSET` it holds `len` initialized bytes.
unsafe fn regset(
    request: c_int,
    pid: c_int,
    note: usize,
    base: *mut u8,
    len: usize,
) -> Option<usize> {
    let mut io = libc::iovec {
        iov_base: base.cast(),
        iov_len: len,
    };
    // SAFETY: The caller vouches for the buffer.
    let rc = unsafe { libc::ptrace(request, pid, (&raw mut io).cast(), note as c_int) };
    (rc == 0).then_some(io.iov_len)
}

// SAFETY: arg is a live handle. Value has capacity bytes, initialized on write.
pub(crate) unsafe fn transfer(
    arg: *mut c_void,
    reg: i32,
    fp: bool,
    value: *mut u8,
    capacity: usize,
    write: c_int,
) -> c_int {
    if value.is_null() || arg.is_null() {
        return INVALID;
    }
    let bad = UnwindError::BadReg.to_c_return();
    let Some(Register::Slot(slot)) = native::register(reg, fp) else {
        return bad;
    };
    if slot.size > capacity {
        return bad;
    }
    // SAFETY: arg is a live handle.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    // An i386 tracee has a smaller status, so the kernel refuses this length.
    let mut status = [0u8; native::STATUS_SIZE];
    let (base, len) = (status.as_mut_ptr(), status.len());
    // SAFETY: base holds len writable bytes.
    if unsafe { regset(libc::PT_GETREGSET, pid, slot.note, base, len) } != Some(len) {
        return bad;
    }
    let start = native::STATUS_REGS + slot.offset;
    let Some(field) = status.get_mut(start..start + slot.size) else {
        return bad;
    };
    if write == 0 {
        // SAFETY: the caller provided capacity bytes. Zero-extend short registers.
        unsafe {
            ptr::write_bytes(value, 0, capacity);
            ptr::copy_nonoverlapping(field.as_ptr(), value, field.len());
        }
        return 0;
    }
    // SAFETY: the C accessor supplies capacity initialized bytes.
    field.copy_from_slice(unsafe { core::slice::from_raw_parts(value, field.len()) });
    let base = status.as_mut_ptr();
    // SAFETY: base holds the len bytes that the kernel supplied.
    if unsafe { regset(libc::PT_SETREGSET, pid, slot.note, base, len) }.is_some() {
        0
    } else {
        bad
    }
}

/// Read an opmask or APX register from the tracee's XSAVE regset.
pub(crate) fn read_extended(pid: c_int, register: ExtendedRegister) -> Option<u64> {
    let note = xsave::NT_X86_XSTATE as usize;
    // SAFETY: Without a buffer, the kernel only reports the size.
    let size = unsafe { regset(libc::PT_GETREGSET, pid, note, ptr::null_mut(), 0) }?;
    // The size depends on the CPU. Give up on a state with the 8 KiB of AMX tiles.
    let mut state = [0u8; 4096];
    let state = state.get_mut(..size)?;
    // SAFETY: state holds size writable bytes.
    unsafe { regset(libc::PT_GETREGSET, pid, note, state.as_mut_ptr(), size) }?;
    let (number, index) = register.xsave_slot();
    xsave::Component::from_cpu(number)?.read(reunwind_core::ByteOrder::NATIVE, state, index)
}
