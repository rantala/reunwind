// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD ptrace requests (ptrace(2), `<sys/ptrace.h>`).

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use reunwind_cabi_common::companion::Word;
#[cfg(target_arch = "x86_64")]
use reunwind_cabi_common::x86_64_extended::ExtendedRegister;
use reunwind_core::UnwindError;
#[cfg(target_arch = "aarch64")]
use reunwind_ptrace_backend::sve;
#[cfg(target_arch = "x86_64")]
use reunwind_ptrace_backend::xsave;
use reunwind_ptrace_backend::{NT_PRSTATUS, Register, STATUS_REGS, STATUS_SIZE, native};

use crate::accessors::{Handle, INVALID};

const PT_CONTINUE: c_int = 7;
const PT_IO: c_int = 12;

const PIOD_READ_D: c_int = 1;
const PIOD_WRITE_D: c_int = 2;

/// Size of `struct fpreg` (`<machine/reg.h>`). amd64 has no slots in it.
const FPREG_SIZE: usize = if cfg!(target_arch = "riscv64") {
    520
} else if cfg!(target_arch = "arm") {
    264
} else {
    528
};
const MAX_REGSET: usize = if STATUS_SIZE > FPREG_SIZE {
    STATUS_SIZE
} else {
    FPREG_SIZE
};
/// `<sys/elf_common.h>`.
#[cfg(target_arch = "aarch64")]
const NT_ARM_SVE: usize = 0x405;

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
unsafe fn copy(pid: c_int, op: c_int, remote: usize, local: *mut c_void, len: usize) -> bool {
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
    let Ok(addr) = usize::try_from(addr) else {
        return false;
    };
    // SAFETY: dst is writable.
    unsafe { copy(pid, PIOD_READ_D, addr, dst.as_mut_ptr().cast(), dst.len()) }
}

pub(crate) fn read_word(pid: c_int, addr: Word) -> Option<Word> {
    let mut word = [0; size_of::<Word>()];
    let (ptr, len) = (word.as_mut_ptr().cast(), word.len());
    // SAFETY: word is writable.
    let copied = unsafe { copy(pid, PIOD_READ_D, addr as usize, ptr, len) };
    copied.then(|| Word::from_ne_bytes(word))
}

pub(crate) fn write_word(pid: c_int, addr: Word, mut word: Word) -> bool {
    // SAFETY: word is initialized.
    unsafe {
        copy(
            pid,
            PIOD_WRITE_D,
            addr as usize,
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
    // DWARF register VG (AADWARF64 §4.1): the vector length in 64-bit granules.
    #[cfg(target_arch = "aarch64")]
    if !fp && reg == 46 {
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if capacity < size_of::<u64>() {
            return bad;
        }
        // SAFETY: arg is a live handle.
        let pid = unsafe { (*arg.cast::<Handle>()).pid };
        let mut state = [0; sve::CAPACITY];
        let granules = read_sve(pid, &mut state)
            .ok()
            .flatten()
            .and_then(|state| sve::vector_granules(reunwind_core::ByteOrder::NATIVE, state, &[]));
        let Some(granules) = granules else {
            return bad;
        };
        // SAFETY: value has capacity bytes and the granule count fits in one word.
        unsafe {
            ptr::write_bytes(value, 0, capacity);
            ptr::copy_nonoverlapping(granules.to_ne_bytes().as_ptr(), value, size_of::<u64>());
        }
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    let slot = if !fp && reg == reunwind_cabi_common::x86_64_extended::COMPANION_RFLAGS {
        Some(Register::Slot(native::rflags()))
    } else {
        native::register(reg, fp)
    };
    #[cfg(not(target_arch = "x86_64"))]
    let slot = native::register(reg, fp);
    let slot = match slot {
        Some(Register::Slot(slot)) => slot,
        #[cfg(target_arch = "riscv64")]
        Some(Register::Zero) => {
            if write != 0 {
                return UnwindError::ReadOnlyReg.to_c_return();
            }
            // SAFETY: value has capacity writable bytes for the architectural zero.
            unsafe { ptr::write_bytes(value, 0, capacity) };
            return 0;
        }
        None => return bad,
    };
    if slot.size > capacity {
        return bad;
    }
    // SAFETY: arg is a live handle.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    // The status of a 32-bit tracee is smaller, so the kernel refuses this length.
    let mut state = [0u8; MAX_REGSET];
    let (len, start) = if slot.note == NT_PRSTATUS {
        (STATUS_SIZE, STATUS_REGS + slot.offset)
    } else {
        (FPREG_SIZE, slot.offset)
    };
    let base = state.as_mut_ptr();
    // SAFETY: base holds len writable bytes.
    if unsafe { regset(libc::PT_GETREGSET, pid, slot.note, base, len) } != Some(len) {
        return bad;
    }
    let Some(field) = state.get_mut(start..start + slot.size) else {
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
    #[cfg(target_arch = "arm")]
    let old_pc = (!fp && reg == native::PC).then(|| [field[0], field[1], field[2], field[3]]);
    // SAFETY: the C accessor supplies capacity initialized bytes.
    let input = unsafe { core::slice::from_raw_parts(value, field.len()) };
    field.copy_from_slice(input);
    let base = state.as_mut_ptr();
    // SAFETY: base holds the len bytes that the kernel supplied. Commit the fixed regset
    // before updating NT_ARM_SVE so a failed PT_SETREGSET never leaves SVE partially mutated.
    if unsafe { regset(libc::PT_SETREGSET, pid, slot.note, base, len) }.is_none() {
        return bad;
    }
    #[cfg(target_arch = "aarch64")]
    if slot.note == reunwind_ptrace_backend::NT_PRFPREG && write_sve(pid, &slot, input).is_err() {
        return bad;
    }
    #[cfg(target_arch = "arm")]
    if let Some(old) = old_pc {
        // SAFETY: value holds the word that was just written, and arg is live.
        unsafe {
            let write = &mut (*arg.cast::<Handle>()).pc_write;
            *write = Some(native::PcWrite {
                original: write.map_or(u32::from_ne_bytes(old), |write| write.original),
                written: value.cast::<u32>().read_unaligned(),
            });
        }
    }
    0
}

// DEVIATION(arm-ptrace-instruction-set, AAPCS32 §6.3): Continue in the instruction set that bit 0
// of the written PC selects, as an interworking return does. FreeBSD does not let a debugger
// change it, so there the resume fails if the tracee is in the other one.
// Why: libunwind (commit 80cf9885) leaves CPSR.T alone, so Thumb code runs as Arm code or the
// reverse. FreeBSD's `set_regs` in sys/arm/arm/machdep_kdb.c takes only the condition flags of
// the new CPSR.
#[cfg(target_arch = "arm")]
pub(crate) fn prepare_resume(handle: &mut Handle) -> bool {
    let Some(write) = handle.pc_write else {
        return true;
    };
    let mut status = [0; STATUS_SIZE];
    let base = status.as_mut_ptr();
    // SAFETY: base holds STATUS_SIZE writable bytes.
    let len = unsafe {
        regset(
            libc::PT_GETREGSET,
            handle.pid,
            NT_PRSTATUS,
            base,
            STATUS_SIZE,
        )
    };
    if len != Some(STATUS_SIZE) {
        return false;
    }
    let mut registers = [0u32; native::GREG_SIZE / 4];
    let (bytes, _) = status[STATUS_REGS..].as_chunks_mut::<4>();
    for (register, bytes) in registers.iter_mut().zip(&*bytes) {
        *register = u32::from_ne_bytes(*bytes);
    }
    let [.., old_state] = registers;
    if write.select_instruction_set(&mut registers) {
        let [.., state] = registers;
        if state != old_state {
            // The caller can still write another PC.
            return false;
        }
        for (bytes, register) in bytes.iter_mut().zip(registers) {
            *bytes = register.to_ne_bytes();
        }
        let (base, note) = (status.as_mut_ptr(), NT_PRSTATUS);
        // SAFETY: base holds STATUS_SIZE initialized bytes.
        if unsafe { regset(libc::PT_SETREGSET, handle.pid, note, base, STATUS_SIZE) }.is_none() {
            return false;
        }
    }
    handle.pc_write = None;
    true
}

/// Instruction address mask of pointer authentication.
#[cfg(target_arch = "aarch64")]
pub(crate) fn read_instruction_mask(pid: c_int) -> Option<u64> {
    let mut masks = [0u8; native::ADDR_MASK_SIZE];
    let (note, base, len) = (native::NT_ARM_ADDR_MASK, masks.as_mut_ptr(), masks.len());
    // SAFETY: base holds len writable bytes.
    if unsafe { regset(libc::PT_GETREGSET, pid, note as usize, base, len) } != Some(len) {
        return None;
    }
    native::code_mask(reunwind_core::ByteOrder::NATIVE, &masks)
}

/// Read the SVE regset, or `Ok(None)` when the kernel reports the note absent (`ENOENT`/`EINVAL`).
/// Oversized, failed or short replies return `Err(UnwindError::BadReg)`.
#[cfg(target_arch = "aarch64")]
fn read_sve(pid: c_int, state: &mut [u8]) -> Result<Option<&mut [u8]>, UnwindError> {
    // SAFETY: Without a buffer, the kernel only reports the size.
    let Some(size) = (unsafe { regset(libc::PT_GETREGSET, pid, NT_ARM_SVE, ptr::null_mut(), 0) })
    else {
        // SAFETY: Inspect thread-local errno immediately after the failed ptrace call.
        let err = unsafe { *libc::__error() };
        return if matches!(err, libc::ENOENT | libc::EINVAL) {
            Ok(None)
        } else {
            Err(UnwindError::BadReg)
        };
    };
    let state = state.get_mut(..size).ok_or(UnwindError::BadReg)?;
    // SAFETY: state holds size writable bytes.
    if unsafe {
        regset(
            libc::PT_GETREGSET,
            pid,
            NT_ARM_SVE,
            state.as_mut_ptr(),
            size,
        )
    } != Some(size)
    {
        return Err(UnwindError::BadReg);
    }
    Ok(Some(state))
}

/// Update the scalable registers behind an FPSIMD slot.
#[cfg(target_arch = "aarch64")]
fn write_sve(
    pid: c_int,
    slot: &reunwind_ptrace_backend::Slot,
    value: &[u8],
) -> Result<(), UnwindError> {
    let mut state = [0; sve::CAPACITY];
    let Some(state) = read_sve(pid, &mut state)? else {
        return Ok(());
    };
    // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Update the active
    // SVE state too. There is none if the regset holds only the FPSIMD registers.
    // Why: `set_fpregs` in sys/arm64/arm64/exec_machdep.c changes only the FPSIMD copy, and
    // the kernel restores a thread with SVE state from the other one.
    let Some(len) = sve::update(state, false, slot, value)? else {
        return Ok(());
    };
    let base = state.as_mut_ptr();
    // SAFETY: base holds the len validated bytes that the kernel supplied.
    unsafe { regset(libc::PT_SETREGSET, pid, NT_ARM_SVE, base, len) }.ok_or(UnwindError::BadReg)?;
    Ok(())
}

/// The kernel does not support the vector extension.
#[cfg(target_arch = "riscv64")]
pub(crate) fn read_vlenb(_pid: c_int) -> Option<u64> {
    None
}

/// Read an opmask or APX register from the tracee's XSAVE regset.
#[cfg(target_arch = "x86_64")]
pub(crate) fn read_extended(pid: c_int, register: ExtendedRegister) -> Option<u64> {
    let note = xsave::NT_X86_XSTATE as usize;
    // SAFETY: Without a buffer, the kernel only reports the size.
    let size = unsafe { regset(libc::PT_GETREGSET, pid, note, ptr::null_mut(), 0) }?;
    // The size depends on the CPU. Give up on a state with the 8 KiB of AMX tiles.
    let mut state = [0u8; 4096];
    let state = state.get_mut(..size)?;
    // SAFETY: state holds size writable bytes.
    if unsafe { regset(libc::PT_GETREGSET, pid, note, state.as_mut_ptr(), size) } != Some(size) {
        return None;
    }
    let (number, index) = register.xsave_slot();
    xsave::Component::from_cpu(number)?.read(reunwind_core::ByteOrder::NATIVE, state, index)
}
