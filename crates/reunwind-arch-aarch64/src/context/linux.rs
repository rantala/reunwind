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
    match find_record(memory, ucontext, FPSIMD_MAGIC, false)? {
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
    strict: bool,
) -> Result<Option<(u64, u64)>, UnwindError> {
    let bad = UnwindError::BadFrame;
    let finish = |found, error| {
        if strict {
            Err(error)
        } else {
            keep(found, error)
        }
    };
    let mut addr = ucontext.checked_add(SIGNAL_RECORDS).ok_or(bad)?;
    let mut end = addr.checked_add(SIGNAL_RECORDS_SIZE).ok_or(bad)?;
    let mut extra = false;
    let mut found = None;
    while end - addr >= 8 {
        let preserve_stop = |e| if e == UnwindError::StopUnwind { e } else { bad };
        let magic = match memory.read_u32(addr).map_err(preserve_stop) {
            Ok(magic) => magic,
            Err(error) => return finish(found, error),
        };
        let Some(size_addr) = addr.checked_add(4) else {
            return finish(found, bad);
        };
        let size = match memory.read_u32(size_addr).map_err(preserve_stop) {
            Ok(size) => u64::from(size),
            Err(error) => return finish(found, error),
        };
        if magic == 0 && size == 0 {
            return Ok(found);
        }
        if magic == 0 || size == 0 || !size.is_multiple_of(ALIGNMENT) || size > end - addr {
            return finish(found, bad);
        }
        if magic == wanted && found.replace((addr, size)).is_some() {
            return Err(bad);
        }
        // FPSIMD must be inline. Only follow extensions when looking for SVE.
        if magic == EXTRA_MAGIC && wanted == SVE_MAGIC {
            // Linux arm64 UAPI asm/sigcontext.h: extra_context is a 32-byte record
            // with datap at +8 and size at +16, followed by a null _aarch64_ctx.
            if extra || size != 32 || end - addr - size < 8 {
                return finish(found, bad);
            }
            let Some(data_addr) = addr.checked_add(8) else {
                return finish(found, bad);
            };
            let Some(len_addr) = addr.checked_add(16) else {
                return finish(found, bad);
            };
            let data = match memory.read_u64(data_addr).map_err(preserve_stop) {
                Ok(data) => data,
                Err(error) => return finish(found, error),
            };
            let len = match memory.read_u32(len_addr).map_err(preserve_stop) {
                Ok(len) => u64::from(len),
                Err(error) => return finish(found, error),
            };
            let Some(terminator) = addr.checked_add(size) else {
                return finish(found, bad);
            };
            match memory.read_u64(terminator).map_err(preserve_stop) {
                Ok(0) => {}
                Ok(_) => return finish(found, bad),
                Err(error) => return finish(found, error),
            }
            // Linux pads the terminator to 16 bytes. QEMU linux-user 8.2
            // places the payload immediately after its 8-byte terminator.
            let Some(padding) = data.checked_sub(terminator) else {
                return finish(found, bad);
            };
            let Some(frame) = ucontext.checked_sub(SIGINFO_SIZE) else {
                return finish(found, bad);
            };
            let Some(next_end) = data.checked_add(len) else {
                return finish(found, bad);
            };
            if !matches!(padding, 8 | 16)
                || len < 8
                || !len.is_multiple_of(8)
                || next_end - frame > MAX_FRAME
            {
                return finish(found, bad);
            }
            end = next_end;
            addr = data;
            extra = true;
        } else {
            addr += size;
        }
    }
    finish(found, bad)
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

fn keep<T>(found: Option<T>, error: UnwindError) -> Result<Option<T>, UnwindError> {
    if error == UnwindError::StopUnwind {
        return Err(error);
    }
    match found {
        Some(value) => Ok(Some(value)),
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
///
/// Uses a strict record scan so `unw_resume` rejects frames with damaged trailing records
/// before calling `rt_sigreturn`.
#[cfg(all(target_arch = "aarch64", target_os = "linux", target_endian = "little"))]
pub(crate) fn signal_sve_registers(ucontext: u64) -> Result<Option<(u64, u64)>, UnwindError> {
    signal_sve_registers_in(&crate::local::LocalMemory, ucontext)
}

#[cfg(any(
    test,
    all(target_arch = "aarch64", target_os = "linux", target_endian = "little")
))]
fn signal_sve_registers_in(
    memory: &dyn MemoryAccess,
    ucontext: u64,
) -> Result<Option<(u64, u64)>, UnwindError> {
    let Some((addr, size)) = find_record(memory, ucontext, SVE_MAGIC, true)? else {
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

    #[test]
    fn signal_fp_base_keeps_valid_record_across_trailing_truncation_or_corruption() {
        let uc = 0x2000u64;
        let rec_base = uc + SIGNAL_RECORDS;
        let expected = Ok(Some(rec_base + ALIGNMENT));

        // 1. Complete 528-byte FPSIMD record immediately followed by end-of-sample.
        let mut exact = [0u8; FPSIMD_SIZE as usize];
        exact[0..4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
        exact[4..8].copy_from_slice(&(FPSIMD_SIZE as u32).to_le_bytes());
        let mem = SliceMemory::new(rec_base, &exact);
        assert_eq!(signal_fp_base(&mem, uc), expected);

        // 2. Complete FPSIMD record followed by malformed trailing headers.
        for (tail_magic, tail_size) in [(0x1234u32, 0u32), (0x1234, 4096)] {
            let mut buf = [0u8; FPSIMD_SIZE as usize + 16];
            buf[..FPSIMD_SIZE as usize].copy_from_slice(&exact);
            buf[FPSIMD_SIZE as usize..FPSIMD_SIZE as usize + 4]
                .copy_from_slice(&tail_magic.to_le_bytes());
            buf[FPSIMD_SIZE as usize + 4..FPSIMD_SIZE as usize + 8]
                .copy_from_slice(&tail_size.to_le_bytes());
            let mem = SliceMemory::new(rec_base, &buf);
            assert_eq!(signal_fp_base(&mem, uc), expected);
        }

        // 3. Duplicate FPSIMD records are rejected.
        let mut dup = [0u8; FPSIMD_SIZE as usize * 2];
        dup[..FPSIMD_SIZE as usize].copy_from_slice(&exact);
        dup[FPSIMD_SIZE as usize..].copy_from_slice(&exact);
        let mem = SliceMemory::new(rec_base, &dup);
        assert_eq!(signal_fp_base(&mem, uc), Err(UnwindError::BadFrame));

        // 4. StopUnwind reading past a found FPSIMD record propagates.
        struct StopAfter<'a> {
            inner: SliceMemory<'a>,
            stop_at: u64,
        }
        impl MemoryAccess for StopAfter<'_> {
            fn byte_order(&self) -> reunwind_core::ByteOrder {
                self.inner.byte_order()
            }
            fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
                if addr >= self.stop_at {
                    Err(UnwindError::StopUnwind)
                } else {
                    self.inner.read_u8(addr)
                }
            }
            fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
                if addr >= self.stop_at {
                    Err(UnwindError::StopUnwind)
                } else {
                    self.inner.read_u16(addr)
                }
            }
            fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
                if addr >= self.stop_at {
                    Err(UnwindError::StopUnwind)
                } else {
                    self.inner.read_u32(addr)
                }
            }
            fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
                if addr >= self.stop_at {
                    Err(UnwindError::StopUnwind)
                } else {
                    self.inner.read_u64(addr)
                }
            }
        }
        let stop_mem = StopAfter {
            inner: SliceMemory::new(rec_base, &exact),
            stop_at: rec_base + FPSIMD_SIZE,
        };
        assert_eq!(signal_fp_base(&stop_mem, uc), Err(UnwindError::StopUnwind));

        // 5. Malformed record before FPSIMD is still rejected.
        let mut prefix_bad = [0u8; 16 + FPSIMD_SIZE as usize];
        prefix_bad[4..8].copy_from_slice(&16u32.to_le_bytes());
        prefix_bad[16..].copy_from_slice(&exact);
        let mem = SliceMemory::new(rec_base, &prefix_bad);
        assert_eq!(signal_fp_base(&mem, uc), Err(UnwindError::BadFrame));
    }

    #[test]
    fn signal_sve_registers_rejects_trailing_damage_for_resume() {
        const SVE_VL: u16 = 16;
        const SVE_SIZE: usize = 16 + 32 * 16 + 16 * 2 + 2 + 14; // 576 bytes, 16-byte aligned
        let uc = 0x2000u64;
        let rec_base = uc + SIGNAL_RECORDS;
        let write_fpsimd = |buf: &mut [u8], off: usize| {
            buf[off..off + 4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&(FPSIMD_SIZE as u32).to_le_bytes());
        };
        let write_sve = |buf: &mut [u8], off: usize| {
            buf[off..off + 4].copy_from_slice(&SVE_MAGIC.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&(SVE_SIZE as u32).to_le_bytes());
            buf[off + 8..off + 10].copy_from_slice(&SVE_VL.to_le_bytes());
        };

        // 1. Valid FPSIMD + valid SVE + (0, 0) terminator succeeds.
        let mut ok = [0u8; FPSIMD_SIZE as usize + SVE_SIZE + 16];
        write_fpsimd(&mut ok, 0);
        write_sve(&mut ok, FPSIMD_SIZE as usize);
        let mem = SliceMemory::new(rec_base, &ok);
        assert_eq!(
            signal_sve_registers_in(&mem, uc),
            Ok(Some((
                rec_base + FPSIMD_SIZE + ALIGNMENT,
                u64::from(SVE_VL)
            )))
        );

        // 2. Same followed by damaged trailing records or missing terminator is rejected.
        for (tail_magic, tail_size) in [(0xdead_beefu32, 12u32), (0xdead_beef, 0)] {
            let mut bad = ok;
            let tail = FPSIMD_SIZE as usize + SVE_SIZE;
            bad[tail..tail + 4].copy_from_slice(&tail_magic.to_le_bytes());
            bad[tail + 4..tail + 8].copy_from_slice(&tail_size.to_le_bytes());
            let mem = SliceMemory::new(rec_base, &bad);
            assert_eq!(
                signal_sve_registers_in(&mem, uc),
                Err(UnwindError::BadFrame)
            );
        }
        let trunc = &ok[..FPSIMD_SIZE as usize + SVE_SIZE];
        let mem = SliceMemory::new(rec_base, trunc);
        assert_eq!(
            signal_sve_registers_in(&mem, uc),
            Err(UnwindError::BadFrame)
        );

        // 3. Valid FPSIMD (no SVE) followed by a damaged trailing record is rejected.
        let mut fp_only_bad = [0u8; FPSIMD_SIZE as usize + 16];
        write_fpsimd(&mut fp_only_bad, 0);
        fp_only_bad[FPSIMD_SIZE as usize..FPSIMD_SIZE as usize + 4]
            .copy_from_slice(&0xdead_beefu32.to_le_bytes());
        fp_only_bad[FPSIMD_SIZE as usize + 4..FPSIMD_SIZE as usize + 8]
            .copy_from_slice(&12u32.to_le_bytes());
        let mem = SliceMemory::new(rec_base, &fp_only_bad);
        assert_eq!(
            signal_sve_registers_in(&mem, uc),
            Err(UnwindError::BadFrame)
        );

        // 4. Valid FPSIMD + extra_context -> valid SVE followed by damaged trailing record fails.
        const EXTRA_OFF: usize = SIGNAL_RECORDS_SIZE as usize - 48;
        const EXTRA_DATA_OFF: usize = SIGNAL_RECORDS_SIZE as usize;
        const EXTRA_LEN: usize = SVE_SIZE + 16;
        let mut ext = [0u8; EXTRA_DATA_OFF + EXTRA_LEN];
        write_fpsimd(&mut ext, 0);
        // Unknown 16-byte-aligned record bridging FPSIMD (528) to extra_context (4048).
        let spacer_off = FPSIMD_SIZE as usize;
        let spacer_size = (EXTRA_OFF - spacer_off) as u32;
        ext[spacer_off..spacer_off + 4].copy_from_slice(&0x1111_2222u32.to_le_bytes());
        ext[spacer_off + 4..spacer_off + 8].copy_from_slice(&spacer_size.to_le_bytes());
        let datap = rec_base + EXTRA_DATA_OFF as u64;
        ext[EXTRA_OFF..EXTRA_OFF + 4].copy_from_slice(&EXTRA_MAGIC.to_le_bytes());
        ext[EXTRA_OFF + 4..EXTRA_OFF + 8].copy_from_slice(&32u32.to_le_bytes());
        ext[EXTRA_OFF + 8..EXTRA_OFF + 16].copy_from_slice(&datap.to_le_bytes());
        ext[EXTRA_OFF + 16..EXTRA_OFF + 20].copy_from_slice(&(EXTRA_LEN as u32).to_le_bytes());
        write_sve(&mut ext, EXTRA_DATA_OFF);
        let mem = SliceMemory::new(rec_base, &ext);
        assert_eq!(
            signal_sve_registers_in(&mem, uc),
            Ok(Some((datap + ALIGNMENT, u64::from(SVE_VL))))
        );
        // Corrupt the trailing header after SVE inside extra_context.
        let ext_tail = EXTRA_DATA_OFF + SVE_SIZE;
        ext[ext_tail..ext_tail + 4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        ext[ext_tail + 4..ext_tail + 8].copy_from_slice(&12u32.to_le_bytes());
        let mem = SliceMemory::new(rec_base, &ext);
        assert_eq!(
            signal_sve_registers_in(&mem, uc),
            Err(UnwindError::BadFrame)
        );
    }
}
