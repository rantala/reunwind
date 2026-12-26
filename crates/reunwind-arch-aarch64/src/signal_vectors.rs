// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux arm64 UAPI asm/sigcontext.h, fpsimd_context and sve_context.

// Linux arm64 kernel/signal.c: siginfo_t directly precedes the signal ucontext.
pub(crate) const SIGINFO_SIZE: u64 = 128;
// Linux arm64 uapi/asm/{ucontext,sigcontext}.h: the named records in
// sigcontext.__reserved are 16-byte aligned, and FPSIMD saves 128 bits per V register.
pub(crate) const SIGNAL_RECORDS: u64 = 176 + 288;
pub(crate) const SIGNAL_RECORDS_SIZE: u64 = 4096;
pub(crate) const FPSIMD_MAGIC: u32 = 0x46508001;
pub(crate) const FPSIMD_SIZE: u64 = 16 + 32 * 16;

use reunwind_core::{MemoryAccess, UnwindError};

// Linux arch/arm64/include/uapi/asm/sigcontext.h, struct sve_context.
const SVE_MAGIC: u32 = 0x53564501;
// Linux arch/arm64/include/uapi/asm/sigcontext.h, struct extra_context.
const EXTRA_MAGIC: u32 = 0x45585401;
// Linux arch/arm64/include/uapi/asm/sigcontext.h, _aarch64_ctx record alignment.
const ALIGNMENT: u64 = 16;
// Linux arch/arm64/kernel/signal.c, SIGFRAME_MAXSZ.
const MAX_FRAME: u64 = 256 * 1024;

pub(super) fn signal_fp_base(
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

#[cfg(all(target_arch = "aarch64", target_os = "linux", target_endian = "little"))]
mod native {
    use super::*;
    use crate::{
        FP_COUNT,
        local::{LocalCursor, LocalMemory},
    };

    impl LocalCursor {
        /// Locate the first Z register and its byte stride when SVE is live.
        pub fn signal_sve_registers(&self) -> Result<Option<(u64, u64)>, UnwindError> {
            let frame = self.signal_frame_address().ok_or(UnwindError::BadFrame)?;
            let ucontext = frame
                .checked_add(SIGINFO_SIZE)
                .ok_or(UnwindError::BadFrame)?;
            let Some((addr, size)) = find_record(&LocalMemory, ucontext, SVE_MAGIC)? else {
                return Ok(None);
            };
            if size == ALIGNMENT {
                return Ok(None); // Header only: no scalable state to restore.
            }
            let vl_addr = addr.checked_add(8).ok_or(UnwindError::BadFrame)?;
            let vl = u64::from(LocalMemory.read_u16(vl_addr)?);
            // SVE_SIG_CONTEXT_SIZE: 32 Z registers, 16 predicates and FFR.
            if vl == 0
                || !vl.is_multiple_of(ALIGNMENT)
                || size < ALIGNMENT + FP_COUNT as u64 * vl + 17 * (vl / 8)
            {
                return Err(UnwindError::BadFrame);
            }
            Ok(Some((
                addr.checked_add(ALIGNMENT).ok_or(UnwindError::BadFrame)?,
                vl,
            )))
        }
    }
}
