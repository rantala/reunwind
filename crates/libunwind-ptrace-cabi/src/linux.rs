// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux ptrace requests (Linux UAPI linux/ptrace.h).

#![allow(clippy::useless_conversion)] // Native unw_word_t is 32 or 64 bits.

use core::ffi::{c_int, c_void};
use core::ptr;
use reunwind_cabi_common::companion::Word;
#[cfg(target_arch = "x86_64")]
use reunwind_cabi_common::x86_64_extended::ExtendedRegister;
use reunwind_core::UnwindError;
use reunwind_ptrace_backend::{Register, native};

use crate::accessors::{Handle, INVALID};

/// Copy memory of the tracee. A partial copy counts as a failure.
pub(crate) fn read_bytes(pid: c_int, addr: u64, dst: &mut [u8]) -> bool {
    let local = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: dst.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: dst.len(),
    };
    // SAFETY: The kernel fills at most dst.len() bytes and checks the remote range.
    unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) == dst.len() as isize }
}

pub(crate) fn read_word(pid: c_int, addr: Word) -> Option<Word> {
    let mut word = [0; size_of::<Word>()];
    if read_bytes(pid, u64::from(addr), &mut word) {
        return Some(Word::from_ne_bytes(word));
    }
    // SAFETY: errno is thread-local. PEEKDATA can return -1 for a successful all-ones word.
    unsafe {
        *libc::__errno_location() = 0;
        let data = libc::ptrace(libc::PTRACE_PEEKDATA as _, pid, addr, 0usize);
        (data != -1 || *libc::__errno_location() == 0).then_some(data as Word)
    }
}

pub(crate) fn write_word(pid: c_int, addr: Word, word: Word) -> bool {
    // SAFETY: ptrace(2) POKEDATA takes the word by value.
    unsafe { libc::ptrace(libc::PTRACE_POKEDATA as _, pid, addr, word) == 0 }
}

pub(crate) fn resume(pid: c_int) -> c_int {
    // SAFETY: ptrace(2) PTRACE_CONT uses no buffer and delivers no signal here.
    unsafe { libc::ptrace(libc::PTRACE_CONT as _, pid, 0usize, 0usize) as c_int }
}

/// Instruction address mask of pointer authentication.
#[cfg(target_arch = "aarch64")]
pub(crate) fn read_instruction_mask(pid: c_int) -> Option<u64> {
    // Linux arm64 pointer-authentication.rst.
    let mut masks = [0u8; native::ADDR_MASK_SIZE];
    let mut io = libc::iovec {
        iov_base: masks.as_mut_ptr().cast(),
        iov_len: masks.len(),
    };
    // SAFETY: io describes both masks.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET as _,
            pid,
            native::NT_ARM_ADDR_MASK as usize,
            &raw mut io,
        )
    };
    if rc != 0 || io.iov_len != masks.len() {
        return None;
    }
    native::code_mask(reunwind_core::ByteOrder::NATIVE, &masks)
}

#[cfg(target_arch = "riscv64")]
pub(crate) fn read_vlenb(pid: c_int) -> Option<u64> {
    use reunwind_ptrace_backend::riscv_vector::{HEADER_SIZE, NT_RISCV_VECTOR, vlenb};

    let mut header = [0u8; HEADER_SIZE];
    let mut io = libc::iovec {
        iov_base: header.as_mut_ptr().cast(),
        iov_len: header.len(),
    };
    // SAFETY: PTRACE_GETREGSET writes at most the requested prefix and returns the actual
    // size in iov_len.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET as _,
            pid,
            NT_RISCV_VECTOR as usize,
            &raw mut io,
        )
    };
    if rc != 0 || io.iov_len != header.len() {
        return None;
    }
    vlenb(reunwind_core::ByteOrder::NATIVE, &header)
}

/// Read VG from the active SVE or streaming SVE header.
#[cfg(target_arch = "aarch64")]
fn read_vector_granules(pid: c_int) -> Option<u64> {
    use reunwind_core::ByteOrder;
    use reunwind_ptrace_backend::sve;

    // Linux UAPI linux/elf.h.
    const NT_ARM_SVE: usize = 0x405;
    const NT_ARM_SSVE: usize = 0x40b;
    let mut sve = [0u8; 16];
    let mut ssve = [0u8; 16];
    let read = |note: usize, buf: &mut [u8]| {
        let mut io = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: io describes the header buffer. EINVAL means the feature is absent.
        let ok = unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, pid, note, &raw mut io) };
        ok == 0 && io.iov_len == buf.len()
    };
    sve::vector_granules(
        ByteOrder::NATIVE,
        if read(NT_ARM_SVE, &mut sve) {
            &sve
        } else {
            &[]
        },
        if read(NT_ARM_SSVE, &mut ssve) {
            &ssve
        } else {
            &[]
        },
    )
}

/// Linux arm64 sve.rst §7. A fixed NT_PRFPREG write can discard extended
/// state. Probe streaming mode first and write only the active regset.
#[cfg(target_arch = "aarch64")]
fn write_sve(
    pid: c_int,
    slot: &reunwind_ptrace_backend::Slot,
    value: &[u8],
) -> Result<bool, UnwindError> {
    use reunwind_ptrace_backend::sve;

    // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Update
    // V registers, FPSR and FPCR in the active SVE or streaming SVE state. The pinned
    // ptrace library rejects V writes with `-UNW_EBADREG` and reports success for
    // FPSR and FPCR without changing those fields.
    // Why: Upstream introduced AArch64 regset access in commit 0314ff85. A fixed
    // FPSIMD write can discard extended state (Linux arm64 sve.rst §7). Updating
    // the full active regset preserves upper lanes, predicates and FFR.

    // Linux UAPI linux/elf.h note types.
    const NT_ARM_SSVE: usize = 0x40b;
    const NT_ARM_SVE: usize = 0x405;
    let mut bytes = [0; sve::CAPACITY];
    for note in [NT_ARM_SSVE, NT_ARM_SVE] {
        let mut io = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: io covers writable storage. errno is local to this thread.
        if unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, pid, note, &raw mut io) } != 0 {
            // SAFETY: inspect errno immediately after the failed syscall.
            if unsafe { *libc::__errno_location() } == libc::EINVAL {
                // Linux ptrace_regset and arm64 sve_get/ssve_get report an
                // unsupported note or unavailable CPU feature with EINVAL.
                continue;
            }
            return Err(UnwindError::BadReg);
        }
        let data = bytes.get_mut(..io.iov_len).ok_or(UnwindError::BadReg)?;
        if let Some(size) = sve::update(data, note == NT_ARM_SSVE, slot, value)? {
            io.iov_len = size;
            // SAFETY: the complete validated regset remains in bytes.
            if unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, pid, note, &raw mut io) } != 0 {
                return Err(UnwindError::BadReg);
            }
            return Ok(true);
        }
    }
    Ok(false)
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
    // libunwind-aarch64.h: UNW_AARCH64_VG is DWARF register 46. AAPCS64 defines
    // it as the number of 64-bit granules, which is the SVE vector length in
    // bytes divided by eight. It is not a slot in NT_PRSTATUS.
    #[cfg(target_arch = "aarch64")]
    if !fp && reg == 46 {
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if capacity < size_of::<u64>() {
            return bad;
        }
        // SAFETY: arg is a live handle, checked above.
        let pid = unsafe { (*arg.cast::<Handle>()).pid };
        let Some(granules) = read_vector_granules(pid) else {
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
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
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
    let Some(offset) = slot.value_offset(reunwind_core::ByteOrder::NATIVE, capacity) else {
        return bad;
    };
    // FP unions always begin at byte zero. Narrow integer controls
    // occupy the least significant bytes of unw_word_t on either endian.
    // SAFETY: value_offset checked that the complete field fits.
    let payload = unsafe { value.add(if fp { 0 } else { offset }) };
    // Largest supported fixed regset is AArch64 user_fpsimd_state (528 bytes).
    let mut bytes = [0u8; 528];
    let mut io = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: arg is live and io describes writable storage.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    #[cfg(target_arch = "aarch64")]
    if write != 0 && slot.note == reunwind_ptrace_backend::NT_PRFPREG {
        // SAFETY: the initialized input covers slot.size bytes as checked above.
        let input = unsafe { core::slice::from_raw_parts(payload, slot.size) };
        // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Prefer the active
        // scalable regset over a fixed FPSIMD write.
        match write_sve(pid, &slot, input) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(_) => return bad,
        }
    }
    let mut fetch = |note: usize| {
        io.iov_len = bytes.len();
        // SAFETY: io describes writable storage. Linux reports the copied length.
        unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, pid, note, &raw mut io) == 0 }
    };
    #[cfg(target_arch = "x86")]
    // Linux arch/x86/kernel/fpu/regset.c: the compat NT_PRFPREG view
    // drops the opcode on read and rebuilds it from fcs on write.
    // Fall back to the packed layout only when FXSAVE is unavailable.
    let extended = if slot.note == reunwind_ptrace_backend::NT_PRFPREG && write != 0 {
        native::fxsave(reg)
    } else {
        None
    };
    #[cfg(not(target_arch = "x86"))]
    let extended: Option<reunwind_ptrace_backend::Slot> = None;
    let slot = match extended {
        Some(extended) if fetch(extended.note) => extended,
        // Linux ptrace_regset and xfpregs_get report an unknown note with EINVAL and
        // a CPU without FXSR with ENODEV. The legacy write would clear FOP after any
        // other failure.
        Some(_)
            if !matches!(
                // SAFETY: inspect errno immediately after the failed syscall.
                unsafe { *libc::__errno_location() },
                libc::EINVAL | libc::ENODEV
            ) =>
        {
            return bad;
        }
        _ if fetch(slot.note) => slot,
        _ => return bad,
    };
    // Linux ptrace(2), PTRACE_GETREGSET: check the returned length on
    // every access. An exec can change the ABI without changing the PID.
    if slot.note == reunwind_ptrace_backend::NT_PRSTATUS && io.iov_len != native::GREG_SIZE {
        return bad;
    }
    // A fixed FPSIMD write must retain all the other registers, too.
    #[cfg(target_arch = "aarch64")]
    if write != 0 && slot.note == reunwind_ptrace_backend::NT_PRFPREG && io.iov_len != bytes.len() {
        return bad;
    }
    // An x86-64 tracee returns its FXSAVE image for NT_PRFPREG.
    #[cfg(target_arch = "x86")]
    if slot.note == reunwind_ptrace_backend::NT_PRFPREG && io.iov_len != native::FPREG_SIZE {
        return bad;
    }
    // DEVIATION(x86-companion-xmm, unw_create_addr_space man page): Preserve
    // adjacent XMM state. Linux arch/x86/kernel/fpu/regset.c xfpregs_set
    // requires the complete fxregs_state for PTRACE_SETREGSET.
    #[cfg(target_arch = "x86")]
    if write != 0 && slot.note == native::NT_PRXFPREG as usize && io.iov_len != native::FXSAVE_SIZE
    {
        return bad;
    }
    let Some(field) = bytes
        .get_mut(..io.iov_len)
        .and_then(|b| b.get_mut(slot.offset..slot.offset + slot.size))
    else {
        return bad;
    };
    if write == 0 {
        // SAFETY: the caller provided capacity bytes. Zero-extend short registers.
        unsafe {
            ptr::write_bytes(value, 0, capacity);
            ptr::copy_nonoverlapping(field.as_ptr(), payload, field.len());
        }
        return 0;
    }
    // Linux UAPI asm/sigcontext.h, _fpstate_32. An i386 signal
    // restore can pass a whole word for a 16-bit x87 control field.
    // Only the low half is register state. FTW is converted below.
    // SAFETY: the C accessor supplies at least slot.size initialized bytes.
    let input = unsafe { core::slice::from_raw_parts(payload, field.len()) };
    #[cfg(target_arch = "x86")]
    // DEVIATION(x86-fp-controls, unw_create_addr_space man page): Write
    // through FXSAVE, letting Linux xfpregs_set validate mxcsr_feature_mask.
    // Why: libunwind (commit 80cf9885) lacks mappings for the x87 control fields and MXCSR.
    let tag;
    #[cfg(target_arch = "x86")]
    let input = match reg {
        // Linux regset.c: compat FCS and FDS are synthesized selectors,
        // not independent writable fields. Permit an unchanged restore.
        23 | 26 => {
            return if field == input {
                0
            } else {
                UnwindError::ReadOnlyReg.to_c_return()
            };
        }
        21 if slot.note == native::NT_PRXFPREG as usize => {
            // SAFETY: FTW is an integer accessor with a full input word.
            tag = [native::abridged_tag(unsafe {
                value.cast::<u16>().read_unaligned()
            })];
            &tag[..]
        }
        _ => input,
    };
    #[cfg(any(
        target_arch = "arm",
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "loongarch64",
        target_arch = "s390x"
    ))]
    let old_pc = if !fp && reg == native::PC {
        field.first_chunk::<{ size_of::<PcWord>() }>().copied()
    } else {
        None
    };
    field.copy_from_slice(input);
    // SAFETY: io retains the length reported by GETREGSET.
    if unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, pid, slot.note, &raw mut io) } == 0 {
        #[cfg(any(
            target_arch = "arm",
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "loongarch64",
            target_arch = "s390x"
        ))]
        if let Some(old) = old_pc {
            // SAFETY: value holds the word that was just written, and arg is live.
            unsafe {
                let write = &mut (*arg.cast::<Handle>()).pc_write;
                *write = Some(native::PcWrite {
                    original: write.map_or(PcWord::from_ne_bytes(old), |write| write.original),
                    written: value.cast::<PcWord>().read_unaligned(),
                });
            }
        }
        0
    } else {
        bad
    }
}

/// Read an opmask or APX register from the tracee's XSAVE regset.
#[cfg(target_arch = "x86_64")]
pub(crate) fn read_extended(pid: c_int, register: ExtendedRegister) -> Option<u64> {
    use reunwind_ptrace_backend::xsave::{Component, NT_X86_XSTATE};

    let (number, index) = register.xsave_slot();
    let component = Component::from_cpu(number)?;
    // Ask only for the state up to the component. The 8 KiB of AMX tiles come later.
    let mut state = [0u8; 4096];
    let state = state.get_mut(..component.end()?)?;
    let mut io = libc::iovec {
        iov_base: state.as_mut_ptr().cast(),
        iov_len: state.len(),
    };
    // SAFETY: PTRACE_GETREGSET writes at most iov_len bytes and stores their number there.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET as _,
            pid,
            NT_X86_XSTATE as usize,
            &raw mut io,
        )
    };
    if rc != 0 {
        return None;
    }
    component.read(
        reunwind_core::ByteOrder::NATIVE,
        state.get(..io.iov_len)?,
        index,
    )
}

#[cfg(any(target_arch = "arm", target_arch = "x86"))]
type PcWord = u32;
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "loongarch64",
    target_arch = "s390x"
))]
type PcWord = u64;

// DEVIATION(arm-ptrace-instruction-set, AAPCS32 §6.3): Continue in the instruction set that bit 0
// of the written PC selects, as an interworking return does.
// Why: libunwind (commit 80cf9885) leaves CPSR.T alone, so Thumb code runs as Arm code or the
// reverse.
//
// DEVIATION(ptrace-syscall-restart, unw_resume man page): Cancel pending Linux
// syscall restart on x86-64, i386, LoongArch64 and s390x when a register write
// changed the PC before _UPT_resume continues the tracee. libunwind leaves the
// kernel's restart state armed, so resuming out of an interrupted syscall rewinds
// the target PC by one syscall instruction and overwrites the return register.
// On s390x, clearing NT_S390_SYSTEM_CALL cancels restart at signal-delivery and
// PTRACE_ATTACH stops (after arch_do_signal_or_restart snapshots
// thread.system_call; PTRACE_SYSCALL exit stops precede that snapshot and expose
// no regset for PIF_SYSCALL).
// Why: Linux x86, LoongArch and s390 apply -ERESTART* adjustments after ptrace
// stop without comparing the resumed PC, and libunwind's _UPT_resume (commit
// 80cf9885) issues PTRACE_CONT directly.
#[cfg(any(
    target_arch = "arm",
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "loongarch64",
    target_arch = "s390x"
))]
pub(crate) fn prepare_resume(handle: &mut Handle) -> bool {
    let Some(write) = handle.pc_write else {
        return true;
    };
    let mut registers: [PcWord; native::GREG_SIZE / size_of::<PcWord>()] =
        [0; native::GREG_SIZE / size_of::<PcWord>()];
    let mut io = libc::iovec {
        iov_base: registers.as_mut_ptr().cast(),
        iov_len: native::GREG_SIZE,
    };
    let note = reunwind_ptrace_backend::NT_PRSTATUS;
    // SAFETY: io describes the writable registers.
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, handle.pid, note, &raw mut io) };
    if rc != 0 {
        return false;
    }
    if io.iov_len != native::GREG_SIZE {
        handle.pc_write = None;
        return true;
    }
    #[cfg(target_arch = "arm")]
    let update = write.select_instruction_set(&mut registers);
    #[cfg(target_arch = "x86_64")]
    let update = reunwind_ptrace_backend::cancel_x86_64_restart(write, &mut registers);
    #[cfg(target_arch = "x86")]
    let update = reunwind_ptrace_backend::cancel_x86_restart(write, &mut registers);
    #[cfg(target_arch = "loongarch64")]
    let update = reunwind_ptrace_backend::cancel_loongarch64_restart(write, &mut registers);
    #[cfg(target_arch = "s390x")]
    let update = false;
    if update {
        // SAFETY: io describes the initialized registers.
        if unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, handle.pid, note, &raw mut io) } != 0
        {
            return false;
        }
    }
    #[cfg(target_arch = "s390x")]
    if reunwind_ptrace_backend::s390x_pc_changed(write, &registers) {
        let mut syscall = [0u8; size_of::<u32>()];
        let mut sys_io = libc::iovec {
            iov_base: syscall.as_mut_ptr().cast(),
            iov_len: syscall.len(),
        };
        let sys_note = reunwind_ptrace_backend::NT_S390_SYSTEM_CALL;
        // SAFETY: sys_io describes the 4-byte NT_S390_SYSTEM_CALL buffer.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET as _,
                handle.pid,
                sys_note,
                &raw mut sys_io,
            )
        };
        if rc != 0 || sys_io.iov_len != syscall.len() {
            return false;
        }
        if u32::from_ne_bytes(syscall) != 0 {
            let mut zero = 0u32.to_ne_bytes();
            let mut zero_io = libc::iovec {
                iov_base: zero.as_mut_ptr().cast(),
                iov_len: zero.len(),
            };
            // SAFETY: zero_io describes the initialized 4-byte zero value.
            if unsafe {
                libc::ptrace(
                    libc::PTRACE_SETREGSET as _,
                    handle.pid,
                    sys_note,
                    &raw mut zero_io,
                )
            } != 0
            {
                return false;
            }
        }
    }
    handle.pc_write = None;
    true
}
