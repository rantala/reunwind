// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux i386 signal trampoline recognition and integer context recovery.
//!
//! A signal handler returns into the restorer whose address the kernel stored in the frame's
//! `pretcode`: the vDSO's `__kernel_sigreturn` / `__kernel_rt_sigreturn` (Linux
//! arch/x86/entry/vdso/vdso32/sigreturn.S), or with `SA_RESTORER` the C library's `__restore` /
//! `__restore_rt` (musl src/signal/i386/restore.s, glibc
//! sysdeps/unix/sysv/linux/i386/libc_sigaction.c). All of them, and the legacy `retcode` the
//! kernel still writes into each frame (arch/x86/kernel/signal_32.c), use the same two
//! instruction sequences, so recognizing those bytes covers every restorer.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterLocation;

use crate::{Cursor, EAX, EBP, EBX, ECX, EDI, EDX, EIP, ESI, ESP, NUM_REGS, add32};

/// `sigreturn` restorer: `pop %eax` (58), `mov $__NR_sigreturn,%eax` (b8 imm32, 119), and
/// `int $0x80` (cd 80) (Intel SDM Vol. 2 POP, MOV, and INT n; Linux
/// arch/x86/entry/syscalls/syscall_32.tbl). The `pop` discards the signal number.
const SIGRETURN: [u8; 8] = [0x58, 0xb8, 0x77, 0x00, 0x00, 0x00, 0xcd, 0x80];
/// `rt_sigreturn` restorer: `mov $__NR_rt_sigreturn,%eax` (b8 imm32, 173) and `int $0x80`.
const RT_SIGRETURN: [u8; 7] = [0xb8, 0xad, 0x00, 0x00, 0x00, 0xcd, 0x80];

/// Offset of `sc` in `struct sigframe_ia32` (Linux arch/x86/include/asm/sigframe.h): after
/// `pretcode` and `sig`.
const SIGFRAME_SIGCONTEXT: u64 = 8;
/// Offset of `uc.uc_mcontext` in `struct rt_sigframe_ia32` (Linux
/// arch/x86/include/asm/sigframe.h): `pretcode`, `sig`, `pinfo`, and `puc` (16), the siginfo
/// (`SI_MAX_SIZE` 128, include/uapi/asm-generic/siginfo.h), then `uc_flags`, `uc_link`, and the
/// 12-byte `uc_stack` of `struct ucontext_ia32` (arch/x86/include/asm/ia32.h) before
/// `uc_mcontext`.
const RT_SIGFRAME_SIGCONTEXT: u64 = 16 + 128 + 20;
/// The handler's `ret` popped `pretcode`, so at the restorer's first instruction `%esp` is 4
/// above the frame (sigreturn.S: "-4 as pretcode has already been popped").
const PRETCODE_SIZE: u64 = 4;
/// `pop %eax` removes the 4-byte signal number.
const SIG_SIZE: u64 = 4;

/// Distance from `%esp` to the sigcontext at the `pop %eax` of the sigreturn restorer ...
const SIGFRAME_AT_ENTRY: u64 = SIGFRAME_SIGCONTEXT - PRETCODE_SIZE;
/// ... and after it.
const SIGFRAME_AFTER_POP: u64 = SIGFRAME_AT_ENTRY - SIG_SIZE;
/// Distance from `%esp` to the sigcontext anywhere in the rt_sigreturn restorer.
const RT_SIGFRAME_AT_ENTRY: u64 = RT_SIGFRAME_SIGCONTEXT - PRETCODE_SIZE;

/// Restorer bytes, sampled IP offset, and distance from ESP to the sigcontext. An INT
/// saves the address of the following instruction (Intel SDM Vol. 2, INT n). Linux labels
/// this position in both restorers (arch/x86/entry/vdso/vdso32/sigreturn.S).
// DEVIATION(x86-sigreturn-any-instruction, unw_is_signal_frame man page): A frame stopped at
// any instruction of a restorer or at its syscall landing pad is recognized using the
// complete restorer sequence. The stack pointer at each position locates the sigcontext.
// libunwind compares the bytes at the IP with the start of a restorer only. After
// `pop %eax` or at or just past `int $0x80` it reports
// no signal frame and steps by DWARF or the frame chain. Interop impact: asynchronous samples
// (such as perf's) that stop inside a C library restorer, which has no CFI, unwind into the
// interrupted frame here, where libunwind follows whatever `%ebp` holds; the vDSO's restorers
// have CFI for every instruction in current kernels.
// Why: libunwind has matched the restorer at the IP since it began reading code to recognize
// x86 signal frames (commit c91cfd2f), and commit b3ea72ec, which tells the two frame kinds
// apart by the restorer, still expects the IP at its first byte.
const TRAMPOLINES: [(&[u8], u64, u64); 7] = [
    // Match both entries before the syscall landing pads. In musl
    // (src/signal/i386/restore.s), __restore_rt starts at the address
    // immediately following the int $0x80 in __restore.
    // pop %eax
    (&SIGRETURN, 0, SIGFRAME_AT_ENTRY),
    // mov $173,%eax
    (&RT_SIGRETURN, 0, RT_SIGFRAME_AT_ENTRY),
    // mov $119,%eax
    (&SIGRETURN, 1, SIGFRAME_AFTER_POP),
    // int $0x80
    (&SIGRETURN, 6, SIGFRAME_AFTER_POP),
    (&RT_SIGRETURN, 5, RT_SIGFRAME_AT_ENTRY),
    (&SIGRETURN, SIGRETURN.len() as u64, SIGFRAME_AFTER_POP),
    (
        &RT_SIGRETURN,
        RT_SIGRETURN.len() as u64,
        RT_SIGFRAME_AT_ENTRY,
    ),
];

/// Offsets in `struct sigcontext_32` (Linux arch/x86/include/uapi/asm/sigcontext.h) of the
/// registers of each DWARF column.
const SIGCONTEXT_OFFSETS: [u64; NUM_REGS] = {
    let mut offsets = [0; NUM_REGS];
    offsets[EDI as usize] = 16;
    offsets[ESI as usize] = 20;
    offsets[EBP as usize] = 24;
    offsets[ESP as usize] = 28;
    offsets[EBX as usize] = 32;
    offsets[EDX as usize] = 36;
    offsets[ECX as usize] = 40;
    offsets[EAX as usize] = 44;
    offsets[EIP as usize] = 56;
    offsets
};
/// Byte offset of a public libunwind-x86.h register in Linux sigcontext_32,
/// which is also the prefix of the GNU/Linux i386 mcontext_t.
pub fn greg_offset(reg: i32) -> Option<u64> {
    if let Some(dwarf) = crate::unw_to_dwarf(reg) {
        return Some(SIGCONTEXT_OFFSETS[dwarf as usize]);
    }
    Some(match reg {
        9 => 64,                          // EFLAGS
        10 => 48,                         // TRAPNO
        44..=47 => (reg - 44) as u64 * 4, // GS, FS, ES, DS
        48 => 72,                         // SS
        49 => 60,                         // CS
        _ => return None,
    })
}

/// End of the last register read, `ip`.
const SIGCONTEXT_REGS_END: usize = 60;

/// Linux signal-stack location required for restoring the signal mask and extended state.
#[derive(Clone, Copy, Debug)]
pub struct SignalFrame {
    pub sigcontext: u64,
    pub realtime: bool,
}

impl Cursor {
    /// Recognize a Linux signal restorer at any of its instructions.
    pub fn is_linux_signal_trampoline(&self, memory: &dyn MemoryAccess) -> bool {
        self.signal_frame(memory).is_some()
    }

    /// Step out of a Linux signal restorer through the `sigframe_ia32` or `rt_sigframe_ia32`
    /// on its stack. The interrupted PC is an activation address and is used as-is for the
    /// next CFI lookup. Keeps the current frame on errors.
    pub fn step_linux_signal(&mut self, memory: &dyn MemoryAccess) -> Result<bool, UnwindError> {
        if self.exhausted {
            return Ok(false);
        }
        let signal = self.try_signal_frame(memory)?.ok_or(UnwindError::NoInfo)?;
        self.step_signal_frame(memory, signal)
    }

    /// Apply a previously recognized Linux signal frame.
    pub fn step_signal_frame(
        &mut self,
        memory: &dyn MemoryAccess,
        signal: SignalFrame,
    ) -> Result<bool, UnwindError> {
        if self.exhausted {
            return Ok(false);
        }
        reunwind_core::FrameSource::Signal.note();
        let sc = signal.sigcontext;
        add32(sc, SIGCONTEXT_REGS_END as u64).ok_or(UnwindError::BadFrame)?;
        // Read every saved register at once, so a truncated frame fails here rather than when
        // a register is read later.
        let mut regs = [0; SIGCONTEXT_REGS_END];
        memory.read_bytes(sc, &mut regs)?;
        let word = |reg: u64| -> Result<u64, UnwindError> {
            let offset = usize::try_from(
                *SIGCONTEXT_OFFSETS
                    .get(reg as usize)
                    .ok_or(UnwindError::BadFrame)?,
            )
            .map_err(|_| UnwindError::BadFrame)?;
            let bytes = regs
                .get(offset..)
                .and_then(|rest| rest.first_chunk::<4>())
                .ok_or(UnwindError::BadFrame)?;
            // IA-32 is little-endian (Intel SDM Vol. 1 §1.3.1).
            Ok(u64::from(u32::from_le_bytes(*bytes)))
        };
        let (pc, sp) = (word(EIP)?, word(ESP)?);
        let locations = SIGCONTEXT_OFFSETS.map(|offset| RegisterLocation::Mem(sc + offset));
        let stepped = self.finish_step(locations, pc, sp, true)?;
        self.simd = super::captured_simd();
        self.others = super::captured_others();
        Ok(stepped)
    }

    /// Like [`Self::signal_frame`], propagating an explicit accessor stop.
    pub fn try_signal_frame(
        &self,
        memory: &dyn MemoryAccess,
    ) -> Result<Option<SignalFrame>, UnwindError> {
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
        // -UNW_ESTOPUNWIND from i386 signal restorer instruction probes.
        let watch = reunwind_core::StopWatch::new(memory);
        let signal = self.signal_frame(&watch);
        watch.result()?;
        Ok(signal)
    }

    /// Identify the sigcontext and syscall ABI at any instruction of a restorer.
    pub fn signal_frame(&self, memory: &dyn MemoryAccess) -> Option<SignalFrame> {
        if self.pc == 0 {
            return None;
        }
        TRAMPOLINES
            .iter()
            .find(|&&(code, offset, _)| {
                let mut buffer = [0; SIGRETURN.len()];
                let Some(bytes) = buffer.get_mut(..code.len()) else {
                    return false;
                };
                self.pc
                    .checked_sub(offset)
                    .filter(|&start| add32(start, code.len() as u64 - 1).is_some())
                    .is_some_and(|start| memory.read_bytes(start, bytes).is_ok())
                    && *bytes == *code
            })
            // Keep the widened sum until step_signal_frame validates the extent.
            // Recognition depends on instruction bytes even for a malformed SP.
            .map(|&(code, _, distance)| SignalFrame {
                sigcontext: self.sp + distance,
                realtime: code == RT_SIGRETURN,
            })
    }
}
