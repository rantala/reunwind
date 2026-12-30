// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux arm64 signal frame: UAPI asm/sigcontext.h, fpsimd_context and sve_context.

// Linux arm64 kernel/signal.c: siginfo_t directly precedes the signal ucontext.
pub(crate) const SIGINFO_SIZE: u64 = 128;
// libunwind-aarch64.h and Linux arm64 uapi/asm/{ucontext,sigcontext}.h: the
// compact and full Linux contexts share the prefix up through PSTATE. The
// aligned ucontext prefix (176) and fault_address (8) precede x0.
pub(crate) const UCONTEXT_GPRS: u64 = 184;
// siginfo, the ucontext prefix, the registers of sigcontext and its records.
#[cfg(target_arch = "aarch64")]
pub(crate) const SIGNAL_FRAME_BYTES: usize = 128 + 176 + 288 + 4096;
// Linux arm64 kernel/vdso/sigreturn.S and uapi/asm-generic/unistd.h:
// mov x8, #__NR_rt_sigreturn (139); svc #0.
pub(crate) const TRAMPOLINE: [u32; 2] = [0xd280_1168, 0xd400_0001];
pub(crate) const ABI_CURSOR_MATCHES_INSIDE: bool = false;
// Linux arm64 uapi/asm/{ucontext,sigcontext}.h: the named records in
// sigcontext.__reserved are 16-byte aligned, and FPSIMD saves 128 bits per V register.
const SIGNAL_RECORDS: u64 = 176 + 288;
const SIGNAL_RECORDS_SIZE: u64 = 4096;
const FPSIMD_MAGIC: u32 = 0x46508001;
const FPSIMD_SIZE: u64 = 16 + 32 * 16;

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

// sigcontext.__reserved, 16-byte aligned after pstate. Measured from the
// rt_sigframe start: siginfo + uc_mcontext + the reserved field.
const RT_SIGFRAME_RESERVED: u64 = 592;
const RESERVED_LIMIT: u64 = 4096;
const RECORD_ALIGN: u64 = 16;
// Linux arm64 uapi/asm/sigcontext.h.
const SVE_SIG_FLAG_SM: u16 = 0x1;
// Linux arm64 uapi/asm/sve_context.h: VL is a multiple of 16, from 16 to 8192.
const SVE_VL_MIN: u16 = 16;
const SVE_VL_MAX: u16 = 8192;

// Linux arch/arm64/include/uapi/asm/sigcontext.h, struct sve_context.
const SVE_MAGIC: u32 = 0x53564501;
// Linux arch/arm64/include/uapi/asm/sigcontext.h, struct extra_context.
const EXTRA_MAGIC: u32 = 0x45585401;
// Linux arch/arm64/include/uapi/asm/sigcontext.h, _aarch64_ctx record alignment.
const ALIGNMENT: u64 = 16;
// Linux arch/arm64/kernel/signal.c, SIGFRAME_MAXSZ.
const MAX_FRAME: u64 = 256 * 1024;

pub(crate) fn signal_fp_base(
    memory: &dyn MemoryAccess,
    ucontext: u64,
) -> Result<Option<u64>, UnwindError> {
    match find_record(memory, ucontext, FPSIMD_MAGIC)? {
        Some((addr, FPSIMD_SIZE)) => Ok(Some(
            addr.checked_add(ALIGNMENT).ok_or(UnwindError::BadFrame)?,
        )),
        Some(_) => Err(UnwindError::BadFrame),
        None => Ok(None),
    }
}

fn find_record(
    memory: &dyn MemoryAccess,
    ucontext: u64,
    wanted: u32,
) -> Result<Option<(u64, u64)>, UnwindError> {
    let bad = UnwindError::BadFrame;
    let mut addr = ucontext.checked_add(SIGNAL_RECORDS).ok_or(bad)?;
    let mut end = addr.checked_add(SIGNAL_RECORDS_SIZE).ok_or(bad)?;
    let mut extra = false;
    let mut found = None;
    while end - addr >= 8 {
        let preserve_stop = |e| if e == UnwindError::StopUnwind { e } else { bad };
        let magic = memory.read_u32(addr).map_err(preserve_stop)?;
        let size_addr = addr.checked_add(4).ok_or(bad)?;
        let size = u64::from(memory.read_u32(size_addr).map_err(preserve_stop)?);
        if magic == 0 && size == 0 {
            return Ok(found);
        }
        if magic == 0 || size == 0 || !size.is_multiple_of(ALIGNMENT) || size > end - addr {
            return Err(bad);
        }
        if magic == wanted && found.replace((addr, size)).is_some() {
            return Err(bad);
        }
        // FPSIMD must be inline. Only follow extensions when looking for SVE.
        if magic == EXTRA_MAGIC && wanted == SVE_MAGIC {
            // Linux arm64 UAPI asm/sigcontext.h: extra_context is a 32-byte record
            // with datap at +8 and size at +16, followed by a null _aarch64_ctx.
            if extra || size != 32 || end - addr - size < 8 {
                return Err(bad);
            }
            let data_addr = addr.checked_add(8).ok_or(bad)?;
            let len_addr = addr.checked_add(16).ok_or(bad)?;
            let data = memory.read_u64(data_addr)?;
            let len = u64::from(memory.read_u32(len_addr)?);
            let terminator = addr.checked_add(size).ok_or(bad)?;
            if memory.read_u64(terminator)? != 0 {
                return Err(bad);
            }
            // Linux pads the terminator to 16 bytes. QEMU linux-user 8.2
            // places the payload immediately after its 8-byte terminator.
            let padding = data.checked_sub(terminator).ok_or(bad)?;
            let frame = ucontext.checked_sub(SIGINFO_SIZE).ok_or(bad)?;
            end = data.checked_add(len).ok_or(bad)?;
            if !matches!(padding, 8 | 16)
                || len < 8
                || !len.is_multiple_of(8)
                || end - frame > MAX_FRAME
            {
                return Err(bad);
            }
            addr = data;
            extra = true;
        } else {
            addr += size;
        }
    }
    Err(bad)
}

/// Interrupted VG from `sve_context`, or none when that record cannot be used.
///
/// Linux arm64 `uapi/asm/sigcontext.h`: `vl` is the vector length in bytes and
/// `SVE_SIG_FLAG_SM` selects the streaming length. AADWARF64 §4.1: VG is that
/// length divided by eight. SME documentation §4: the handler itself runs with
/// streaming mode off, so its VG is not this value.
pub(crate) fn signal_vector_granule(
    memory: &dyn MemoryAccess,
    frame: u64,
) -> Result<RegisterLocation, UnwindError> {
    let Some(reserved) = frame.checked_add(RT_SIGFRAME_RESERVED) else {
        return Ok(RegisterLocation::Null);
    };
    // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
    // -UNW_ESTOPUNWIND from signal SVE/extra_context record reads.
    match scan_sve_vl(memory, frame, reserved) {
        Ok(Some(vg)) => Ok(RegisterLocation::Val(vg)),
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        _ => Ok(RegisterLocation::Null),
    }
}

fn scan_sve_vl(
    memory: &dyn MemoryAccess,
    frame: u64,
    reserved: u64,
) -> Result<Option<u64>, UnwindError> {
    let mut addr = reserved;
    let mut end = reserved
        .checked_add(RESERVED_LIMIT)
        .ok_or(UnwindError::BadFrame)?;
    let mut extra = false;
    let mut found = None;
    loop {
        let window = end.saturating_sub(addr);
        if window < 8 {
            return keep(found, UnwindError::BadFrame);
        }
        let magic = match memory.read_u32(addr) {
            Ok(magic) => magic,
            Err(error) => return keep(found, error),
        };
        let size_addr = addr.checked_add(4).ok_or(UnwindError::BadFrame)?;
        let size = match memory.read_u32(size_addr) {
            Ok(size) => u64::from(size),
            Err(error) => return keep(found, error),
        };
        if magic == 0 && size == 0 {
            return Ok(found);
        }
        if magic == 0 || size == 0 || !size.is_multiple_of(RECORD_ALIGN) || size > window {
            return keep(found, UnwindError::BadFrame);
        }
        if magic == SVE_MAGIC {
            if found.is_some() {
                return Err(UnwindError::BadFrame);
            }
            found = Some(sve_granule(memory, addr, size)?);
        } else if magic == EXTRA_MAGIC {
            if extra || size != 32 || window - size < 8 {
                return keep(found, UnwindError::BadFrame);
            }
            let data_addr = addr.checked_add(8).ok_or(UnwindError::BadFrame)?;
            let len_addr = addr.checked_add(16).ok_or(UnwindError::BadFrame)?;
            let data = match memory.read_u64(data_addr) {
                Ok(data) => data,
                Err(error) => return keep(found, error),
            };
            let len = match memory.read_u32(len_addr) {
                Ok(len) => u64::from(len),
                Err(error) => return keep(found, error),
            };
            let terminator = addr.checked_add(size).ok_or(UnwindError::BadFrame)?;
            match memory.read_u64(terminator) {
                Ok(0) => {}
                Ok(_) => return keep(found, UnwindError::BadFrame),
                Err(error) => return keep(found, error),
            }
            // Linux pads the terminator to 16 bytes. QEMU linux-user 8.2
            // places the payload immediately after its 8-byte terminator.
            let Some(padding) = data.checked_sub(terminator) else {
                return keep(found, UnwindError::BadFrame);
            };
            let extra_end = data.checked_add(len).ok_or(UnwindError::BadFrame)?;
            if !matches!(padding, 8 | 16)
                || len < 8
                || !len.is_multiple_of(8)
                || extra_end.saturating_sub(frame) > MAX_FRAME
            {
                return keep(found, UnwindError::BadFrame);
            }
            addr = data;
            end = extra_end;
            extra = true;
            continue;
        }
        addr = addr.checked_add(size).ok_or(UnwindError::BadFrame)?;
    }
}

fn sve_granule(memory: &dyn MemoryAccess, addr: u64, size: u64) -> Result<u64, UnwindError> {
    // The header holds vl and flags. The scalable payload may be absent or
    // truncated; a later row that does not read VG can still unwind.
    if size < RECORD_ALIGN {
        return Err(UnwindError::BadFrame);
    }
    let vl_addr = addr.checked_add(8).ok_or(UnwindError::BadFrame)?;
    let flags_addr = addr.checked_add(10).ok_or(UnwindError::BadFrame)?;
    let vl = memory.read_u16(vl_addr)?;
    let flags = memory.read_u16(flags_addr)?;
    if flags & !SVE_SIG_FLAG_SM != 0 || !sve_vl_valid(vl) {
        return Err(UnwindError::BadFrame);
    }
    Ok(u64::from(vl) / 8)
}

fn sve_vl_valid(vl: u16) -> bool {
    (SVE_VL_MIN..=SVE_VL_MAX).contains(&vl) && vl.is_multiple_of(SVE_VL_MIN)
}

fn keep(found: Option<u64>, error: UnwindError) -> Result<Option<u64>, UnwindError> {
    if error == UnwindError::StopUnwind {
        return Err(error);
    }
    match found {
        Some(vg) => Ok(Some(vg)),
        None => Err(error),
    }
}

/// Whether an integer-only `unw_getcontext` capture also holds the V registers, and the
/// address where V0 belongs.
#[cfg(all(target_arch = "aarch64", target_os = "linux", target_endian = "little"))]
pub(crate) fn captured_fp(address: u64) -> Result<(u64, bool), UnwindError> {
    let memory = &crate::local::LocalMemory;
    let record = address
        .checked_add(SIGNAL_RECORDS)
        .ok_or(UnwindError::BadFrame)?;
    let base = record.checked_add(16).ok_or(UnwindError::BadFrame)?;
    // Older libunwind-aarch64.h macros captured only integer registers.
    // Their reserved slots remain accessible through the public FP API.
    let size_slot = record.checked_add(4).ok_or(UnwindError::BadFrame)?;
    let initialized = memory.read_u32(record) == Ok(FPSIMD_MAGIC)
        && memory.read_u32(size_slot) == Ok(FPSIMD_SIZE as u32);
    Ok((base, initialized))
}

/// Locate the first Z register and its byte stride in a signal context when SVE is live.
#[cfg(all(target_arch = "aarch64", target_os = "linux", target_endian = "little"))]
pub(crate) fn signal_sve_registers(ucontext: u64) -> Result<Option<(u64, u64)>, UnwindError> {
    let memory = &crate::local::LocalMemory;
    let Some((addr, size)) = find_record(memory, ucontext, SVE_MAGIC)? else {
        return Ok(None);
    };
    if size == ALIGNMENT {
        return Ok(None); // Header only: no scalable state to restore.
    }
    let vl_addr = addr.checked_add(8).ok_or(UnwindError::BadFrame)?;
    let flags_addr = addr.checked_add(10).ok_or(UnwindError::BadFrame)?;
    let vl = memory.read_u16(vl_addr)?;
    let flags = memory.read_u16(flags_addr)?;
    // SVE_SIG_CONTEXT_SIZE: 32 Z registers, 16 predicates and FFR.
    if flags & !SVE_SIG_FLAG_SM != 0
        || !sve_vl_valid(vl)
        || size < ALIGNMENT + crate::FP_COUNT as u64 * u64::from(vl) + 17 * (u64::from(vl) / 8)
    {
        return Err(UnwindError::BadFrame);
    }
    Ok(Some((
        addr.checked_add(ALIGNMENT).ok_or(UnwindError::BadFrame)?,
        u64::from(vl),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::SliceMemory;

    #[test]
    fn scan_sve_vl_rejects_zero_magic_with_nonzero_size() {
        let mut frame = [0u8; 64];
        // Record 0: magic = 0, size = 16 (invalid terminator/header).
        frame[4..8].copy_from_slice(&16u32.to_le_bytes());
        // Record 1: valid SVE header with vl = 32 (vg = 4) that must not be reached.
        frame[16..20].copy_from_slice(&SVE_MAGIC.to_le_bytes());
        frame[20..24].copy_from_slice(&16u32.to_le_bytes());
        frame[24..26].copy_from_slice(&32u16.to_le_bytes());
        let mem = SliceMemory::new(0x1000, &frame);
        assert_eq!(scan_sve_vl(&mem, 0, 0x1000), Err(UnwindError::BadFrame));
    }
}
