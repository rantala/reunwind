// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD arm64 signal frame: `struct sigframe` in `<machine/frame.h>` and `mcontext_t` in
//! `<machine/ucontext.h>`.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

/// Offset of `sf_uc`, after the `siginfo_t`.
pub(crate) const SIGINFO_SIZE: u64 = 80;
/// Offset of `uc_mcontext`, after `uc_sigmask` (`<sys/_ucontext.h>`). It starts with
/// `struct gpregs`: x0 to x30, SP, ELR and SPSR.
pub(crate) const UCONTEXT_GPRS: u64 = 16;
/// Offset of `mc_fpregs`, which starts with the V registers.
const FPREGS: u64 = UCONTEXT_GPRS + 34 * 8;
/// Offset of `mc_flags`.
const FLAGS: u64 = FPREGS + 528;
/// `_MC_FP_VALID`.
const FP_VALID: u32 = 1;
/// Offset of `mc_ptr`, the address of the first `struct arm64_reg_context`.
const EXTRA: u64 = FLAGS + 8;
/// The signal frame without the records that `mc_ptr` points to.
#[cfg(target_arch = "aarch64")]
pub(crate) const SIGNAL_FRAME_BYTES: usize = SIGINFO_SIZE as usize + 960;

#[cfg(target_arch = "aarch64")]
const _: () = {
    use core::mem::offset_of;
    use libc::{mcontext_t, siginfo_t, ucontext_t};
    assert!(size_of::<siginfo_t>() as u64 == SIGINFO_SIZE);
    assert!(SIGINFO_SIZE as usize + size_of::<ucontext_t>() == SIGNAL_FRAME_BYTES);
    assert!(offset_of!(ucontext_t, uc_mcontext) as u64 == UCONTEXT_GPRS);
    assert!(offset_of!(mcontext_t, mc_fpregs) as u64 == FPREGS - UCONTEXT_GPRS);
    assert!(offset_of!(mcontext_t, mc_flags) as u64 == FLAGS - UCONTEXT_GPRS);
};

/// The trampoline after its call to the handler (`sys/arm64/arm64/sigtramp.S`):
/// `mov x0, sp; add x0, x0, #SF_UC; mov x8, #SYS_sigreturn; svc 0`.
pub(crate) const TRAMPOLINE: [u32; 4] = [0x9100_03e0, 0x9101_4000, 0xd280_3428, 0xd400_0001];
/// The stack pointer is the same at all four instructions.
pub(crate) const ABI_CURSOR_MATCHES_INSIDE: bool = true;

/// Address of V0 in a signal context, if the kernel saved the V registers.
pub(crate) fn signal_fp_base(
    memory: &dyn MemoryAccess,
    ucontext: u64,
) -> Result<Option<u64>, UnwindError> {
    let slot = |offset| ucontext.checked_add(offset).ok_or(UnwindError::BadFrame);
    let valid = memory.read_u32(slot(FLAGS)?)? & FP_VALID != 0;
    let base = slot(FPREGS)?;
    Ok(valid.then_some(base))
}

/// Interrupted VG from the kernel's `struct sve_context`, or none without a usable record.
///
/// AADWARF64 §4.1: VG is the vector length in bytes divided by eight.
pub(crate) fn signal_vector_granule(
    memory: &dyn MemoryAccess,
    frame: u64,
) -> Result<RegisterLocation, UnwindError> {
    // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
    // -UNW_ESTOPUNWIND from reads of the register context records.
    match sve_vector_length(memory, frame) {
        Ok(Some(vl)) => Ok(RegisterLocation::Val(u64::from(vl) / 8)),
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        _ => Ok(RegisterLocation::Null),
    }
}

fn sve_vector_length(memory: &dyn MemoryAccess, frame: u64) -> Result<Option<u16>, UnwindError> {
    /// `ARM64_CTX_SVE` (`<machine/ucontext.h>`).
    const SVE: u32 = 0x0065_7673;
    /// `ARM64_CTX_END` (`<machine/ucontext.h>`).
    const END: u32 = 0xa5a5_a5a5;
    /// `sizeof(struct arm64_reg_context)`.
    const HEADER: u32 = 8;
    /// `sizeof(struct sve_context)`.
    const SVE_SIZE: u32 = 16;
    /// `SVE` is the only record type. Allow for a few more.
    const MAX_RECORDS: usize = 8;

    let bad = UnwindError::BadFrame;
    let slot = frame.checked_add(SIGINFO_SIZE + EXTRA).ok_or(bad)?;
    let mut addr = memory.read_u64(slot)?;
    for _ in 0..MAX_RECORDS {
        if addr == 0 || !addr.is_multiple_of(4) {
            return Ok(None);
        }
        let field = |offset| addr.checked_add(offset).ok_or(bad);
        let id = memory.read_u32(addr)?;
        let size = memory.read_u32(field(4)?)?;
        if id == END {
            return Ok(None);
        }
        if id == SVE {
            if size < SVE_SIZE {
                return Ok(None);
            }
            let vl = memory.read_u16(field(8)?)?;
            // Arm ARM: vector lengths are multiples of 128 bits up to 2048 bits.
            let valid = (16..=256).contains(&vl) && vl.is_multiple_of(16);
            return Ok(valid.then_some(vl));
        }
        if size <= HEADER {
            return Ok(None);
        }
        addr = field(size.into())?;
    }
    Ok(None)
}

/// Whether an integer-only `unw_getcontext` capture also holds the V registers, and the
/// address where V0 belongs.
///
/// The macro in `libunwind-aarch64.h` stores neither them nor `mc_flags`.
#[cfg(all(
    target_arch = "aarch64",
    target_os = "freebsd",
    target_endian = "little"
))]
pub(crate) fn captured_fp(address: u64) -> Result<(u64, bool), UnwindError> {
    let base = address.checked_add(FPREGS).ok_or(UnwindError::BadFrame)?;
    Ok((base, false))
}

/// The Z registers of a signal context that a resume must keep equal to the V registers: none.
///
/// `sys_sigreturn` copies the V registers over the low parts of the Z registers.
#[cfg(all(
    target_arch = "aarch64",
    target_os = "freebsd",
    target_endian = "little"
))]
pub(crate) fn signal_sve_registers(_ucontext: u64) -> Result<Option<(u64, u64)>, UnwindError> {
    Ok(None)
}
