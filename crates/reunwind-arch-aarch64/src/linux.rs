// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux AArch64 signal frames and procedure linkage table entries.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::signal_vectors::{SIGINFO_SIZE, signal_fp_base};
use crate::{Cursor, NUM_REGS, PC, SP};

// Linux arm64 kernel/vdso/sigreturn.S and uapi/asm-generic/unistd.h:
// mov x8, #__NR_rt_sigreturn (139); svc #0. A64 instructions are 4 bytes wide.
const MOV_X8_RT_SIGRETURN: u32 = 0xd280_1168;
const SVC_ZERO: u32 = 0xd400_0001;
const INSN_SIZE: u64 = 4;

// Linux arm64 kernel/signal.c and uapi/asm/{ucontext,sigcontext}.h:
// siginfo (128), ucontext prefix including alignment (176), fault_address (8).
const RT_SIGFRAME_REGS: u64 = 312;
const REG_SIZE: u64 = 8;
// sigcontext.__reserved, 16-byte aligned after pstate. Measured from the
// rt_sigframe start: siginfo + uc_mcontext + the reserved field.
const RT_SIGFRAME_RESERVED: u64 = 592;
const RESERVED_LIMIT: u64 = 4096;
// Linux arch/arm64/kernel/signal.c, SIGFRAME_MAXSZ.
const MAX_FRAME: u64 = 256 * 1024;
const RECORD_ALIGN: u64 = 16;
// Linux arm64 uapi/asm/sigcontext.h.
const SVE_MAGIC: u32 = 0x53564501;
const EXTRA_MAGIC: u32 = 0x45585401;
const SVE_SIG_FLAG_SM: u16 = 0x1;
// Linux arm64 uapi/asm/sve_context.h: VL is a multiple of 16, from 16 to 8192.
const SVE_VL_MIN: u16 = 16;
const SVE_VL_MAX: u16 = 8192;

impl Cursor {
    /// Recognize the four-instruction AArch64 PLT sequence at any of its instructions.
    pub fn is_plt_entry(&self, memory: &dyn MemoryAccess) -> bool {
        // Arm SysV ABI for AArch64, Procedure Linkage Table: ADRP x16, LDR x17,[x16],
        // ADD x16,x16, BR x17. Masks exclude the immediates and ADD's optional LSL #12 (Arm A64 ISA).
        const PLT: [(u32, u32); 4] = [
            (0x9f00_001f, 0x9000_0010),
            (0xffc0_03ff, 0xf940_0211),
            (0xff80_03ff, 0x9100_0210),
            (u32::MAX, 0xd61f_0220),
        ];
        self.pc != 0
            && self.pc.is_multiple_of(INSN_SIZE)
            && (0..PLT.len() as u64).any(|index| {
                let Some(start) = self.pc.checked_sub(index * INSN_SIZE) else {
                    return false;
                };
                PLT.iter().enumerate().all(|(i, &(mask, opcode))| {
                    start
                        .checked_add(i as u64 * INSN_SIZE)
                        .and_then(|addr| read_instruction(memory, addr).ok())
                        .is_some_and(|insn| insn & mask == opcode)
                })
            })
    }

    /// Recognize the Linux vDSO signal trampoline. The standalone cursor can stop
    /// at either instruction. Libunwind-compatible cursors match the pair at its start.
    pub fn is_linux_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.try_is_linux_signal_trampoline(memory).unwrap_or(false)
    }

    /// Like `is_linux_signal_trampoline`, but distinguish unreadable code
    /// from a non-matching sequence for explicit signal-frame queries.
    pub fn try_is_linux_signal_trampoline(
        &self,
        memory: &dyn MemoryAccess,
    ) -> Result<bool, UnwindError> {
        self.signal_trampoline(memory, false)
    }

    pub(super) fn signal_trampoline(
        &self,
        memory: &dyn MemoryAccess,
        allow_missing_code: bool,
    ) -> Result<bool, UnwindError> {
        if self.pc == 0 || !self.pc.is_multiple_of(INSN_SIZE) {
            return Ok(false);
        }
        // DEVIATION(aarch64-signal-read, unw_is_signal_frame man page): Return
        // ENOINFO for unavailable instructions. Preserve accessor stop requests.
        // Why: The pin (commit 7980a47f) reports EINVAL for unreadable code.
        // The documented ENOINFO distinguishes failed classification from
        // invalid arguments without requiring code bytes for ordinary stepping.
        let read = |addr| {
            read_instruction(memory, addr).map_err(|e| match e {
                UnwindError::StopUnwind => e,
                _ => UnwindError::NoInfo,
            })
        };
        // Perf samples can omit code entirely. Once a trampoline prefix
        // matches, require its second instruction before assuming an ordinary
        // frame. Explicit accessor stops always terminate the probe.
        let first = match read(self.pc) {
            Err(UnwindError::NoInfo) if allow_missing_code => return Ok(false),
            other => other?,
        };
        match first {
            MOV_X8_RT_SIGRETURN => {
                let next = self.pc.checked_add(INSN_SIZE).ok_or(UnwindError::NoInfo)?;
                Ok(read(next)? == SVC_ZERO)
            }
            // DEVIATION(aarch64-sigreturn-svc, unw_is_signal_frame man page): The standalone
            // cursor recognizes a sample at the SVC instruction and restores the interrupted
            // registers from rt_sigframe. The C ABI retains upstream's start-of-pair check.
            // Why: PR #1098 (commit ef97ad7c) fixed false signal frames by comparing the
            // exact Linux instruction pair at the IP. Here the same pair can also end at the IP.
            SVC_ZERO if !self.libunwind_remote => {
                let prev = self.pc.checked_sub(INSN_SIZE).ok_or(UnwindError::NoInfo)?;
                Ok(read(prev)? == MOV_X8_RT_SIGRETURN)
            }
            _ => Ok(false),
        }
    }

    /// Step through a Linux vDSO trampoline using the saved rt_sigframe on its stack.
    /// The interrupted PC is an activation address and is used as-is for the next CFI lookup.
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        self.try_step_linux_signal(memory)?
            .ok_or(UnwindError::NoInfo)
    }

    /// Probe and step a signal frame once. Return None for ordinary code or
    /// absent code, and propagate errors after identifying a possible restorer.
    pub fn try_step_linux_signal(
        &mut self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<bool>, UnwindError> {
        if !self.signal_trampoline(memory, true)? {
            return Ok(None);
        }

        // Truncated perf samples may contain only the integer context.
        // Never substitute live handler registers for missing vector state.
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
        // -UNW_ESTOPUNWIND from signal vector-record reads instead of skipping them.
        let fp = match self.sp.checked_add(SIGINFO_SIZE) {
            Some(uc) => match signal_fp_base(memory, uc) {
                Ok(fp) => fp,
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => None,
            },
            None => None,
        };
        self.step_signal_with_base(memory, fp).map(Some)
    }

    pub(crate) fn step_signal_with_base(
        &mut self,
        memory: &dyn MemoryAccess,
        fp: Option<u64>,
    ) -> Result<bool, UnwindError> {
        reunwind_core::FrameSource::Signal.note();
        let base = self
            .sp
            .checked_add(RT_SIGFRAME_REGS)
            .ok_or(UnwindError::BadFrame)?;
        base.checked_add(NUM_REGS as u64 * REG_SIZE - 1)
            .ok_or(UnwindError::BadFrame)?;
        // The kernel sigcontext stores x0–x30, SP and PC consecutively in DWARF order.
        let mut locations = [RegisterLocation::Null; NUM_REGS];
        for (index, slot) in locations.iter_mut().enumerate() {
            *slot = RegisterLocation::Mem(
                base.checked_add(index as u64 * REG_SIZE)
                    .ok_or(UnwindError::BadFrame)?,
            );
        }
        let pc_slot = base
            .checked_add(PC * REG_SIZE)
            .ok_or(UnwindError::BadFrame)?;
        let sp_slot = base
            .checked_add(SP * REG_SIZE)
            .ok_or(UnwindError::BadFrame)?;
        let pc = memory.read_u64(pc_slot)?;
        let sp = memory.read_u64(sp_slot)?;
        // DEVIATION(aarch64-signal-vg, AADWARF64 §4.1): Replace the handler's
        // VG with sve_context.vl divided by eight, including a record reached
        // through extra_context. A missing, truncated, or malformed record
        // leaves VG unavailable and the integer registers are still restored.
        // Pinned libunwind stores the address of that u16 inside __reserved
        // only, scales it when the register is read, and fails the signal
        // step when the scan returns an error. Interop impact: a perf snapshot
        // that truncates __reserved still reaches the interrupted caller here;
        // the pin stops at the trampoline. A streaming length stored only in
        // the extra area is visible here and not to the pin. Without a
        // record, a local pinned cursor reads the handler's own VG.
        // Why: commit 7001a99f scans only the 4096-byte reserved area and
        // returns its read error from the signal step. Linux sigcontext.h
        // places an oversized SVE record in extra_context. SME documentation
        // §4 enters the handler with streaming mode off, so the handler's VG
        // is not the interrupted length. AADWARF64 §4.1 defines VG as the
        // current vector size in bits divided by 64, which is vl in bytes
        // divided by eight. The pin reads the live VG since commit 3dfb1000,
        // which cannot know a length changed at signal entry.
        let vg = signal_vector_granule(memory, self.sp)?;
        let stepped = self.finish_step(locations, vg, pc, sp, true)?;
        // Linux arm64 sigcontext.h: the validated FPSIMD record holds
        // 32 consecutive 16-byte slots. Its full extent fits in __reserved.
        self.fp = core::array::from_fn(|i| {
            fp.map_or(RegisterLocation::Null, |base| {
                RegisterLocation::Mem(base + 16 * i as u64)
            })
        });
        self.wide_fp = u32::MAX;
        // The C ABI reports the actual rt_sigframe slots for these two saved registers.
        if self.libunwind_remote {
            self.locations[PC as usize] = locations[PC as usize];
            self.locations[SP as usize] = locations[SP as usize];
        }
        Ok(stepped)
    }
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
        if size == 0 || !size.is_multiple_of(RECORD_ALIGN) || size > window {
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

pub(super) fn read_instruction(
    memory: &dyn MemoryAccess,
    address: u64,
) -> Result<u32, UnwindError> {
    // Arm Architecture Reference Manual, A64 instruction set: instructions are little-endian.
    let mut bytes = [0; INSN_SIZE as usize];
    memory.read_bytes(address, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}
