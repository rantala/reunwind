// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

use reunwind_core::UnwindError;

#[cfg(any(target_arch = "riscv64", test))]
pub mod riscv_vector;
#[cfg(any(target_arch = "aarch64", test))]
pub mod sve;
#[cfg(any(target_arch = "x86_64", target_arch = "x86", test))]
pub mod xsave;

/// Linux UAPI linux/elf.h, general register set.
pub const NT_PRSTATUS: usize = 1;

/// Linux UAPI linux/elf.h, floating-point register set.
pub const NT_PRFPREG: usize = 2;

/// Linux x86 UAPI asm/ptrace-abi.h byte offsets, indexed in the order of the
/// public libunwind-x86_64.h registers (AMD64 psABI §3.6.2).
pub const X86_64_REG_OFFSETS: [i32; 17] = [
    80, 96, 88, 40, 104, 112, 32, 152, 72, 64, 56, 48, 24, 16, 8, 0, 128,
];

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum GeneralRegset {
    X86_64,
    LoongArch64,
}

impl GeneralRegset {
    /// Native register byte range within NT_PRSTATUS.
    pub fn slot(self, reg: i32) -> Result<core::ops::Range<usize>, UnwindError> {
        let start = match self {
            Self::X86_64 => *X86_64_REG_OFFSETS
                .get(reg as usize)
                .ok_or(UnwindError::BadReg)? as usize,
            // LoongArch Linux UAPI asm/ptrace.h: user_pt_regs has regs[32],
            // orig_a0, then csr_era. Public reg 32 is reserved.
            Self::LoongArch64 if matches!(reg, 0..=31 | 33) => reg as usize * 8,
            _ => return Err(UnwindError::BadReg),
        };
        Ok(start..start + 8)
    }

    /// Pass only the bytes actually returned by PTRACE_GETREGSET (ptrace(2)).
    pub fn read(self, bytes: &[u8], reg: i32) -> Result<u64, UnwindError> {
        let word = bytes.get(self.slot(reg)?).ok_or(UnwindError::BadReg)?;
        // LoongArch ISA Vol. 1 §2.1: architectural r0 always reads as zero.
        if self == Self::LoongArch64 && reg == 0 {
            return Ok(0);
        }
        Ok(u64::from_le_bytes(
            word.try_into().map_err(|_| UnwindError::BadReg)?,
        ))
    }

    /// Update one slot in a kernel-returned regset, preserving adjacent state.
    pub fn write(self, bytes: &mut [u8], reg: i32, value: u64) -> Result<(), UnwindError> {
        let word = bytes.get_mut(self.slot(reg)?).ok_or(UnwindError::BadReg)?;
        if self == Self::LoongArch64 && reg == 0 {
            return Err(UnwindError::ReadOnlyReg);
        }
        word.copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
}

#[cfg_attr(target_arch = "x86_64", path = "native/x86_64.rs")]
#[cfg_attr(target_arch = "aarch64", path = "native/aarch64.rs")]
#[cfg_attr(target_arch = "riscv64", path = "native/riscv64.rs")]
#[cfg_attr(target_arch = "arm", path = "native/arm.rs")]
#[cfg_attr(target_arch = "x86", path = "native/x86.rs")]
#[cfg_attr(target_arch = "s390x", path = "native/s390x.rs")]
#[cfg_attr(target_arch = "loongarch64", path = "native/loongarch64.rs")]
pub mod native;

/// Size of FreeBSD's `prstatus_t` (`<sys/procfs.h>`), which both `PT_GETREGSET` and core
/// files hold under `NT_PRSTATUS`.
#[cfg(target_os = "freebsd")]
pub const STATUS_SIZE: usize = STATUS_REGS + native::GREG_SIZE;
/// Offset of `pr_reg`.
#[cfg(target_os = "freebsd")]
pub const STATUS_REGS: usize = if cfg!(target_pointer_width = "64") {
    48
} else {
    28
};

// A slot describes only the bytes the public register occupies in its kernel note.
#[derive(Debug)]
pub struct Slot {
    pub note: usize,
    pub offset: usize,
    pub size: usize,
}
impl Slot {
    /// Byte offset of a narrower integer in a native unw_word_t.
    /// Linux AArch64 FPSR and FPCR are 32-bit fields of user_fpsimd_state.
    pub fn value_offset(&self, order: reunwind_core::ByteOrder, capacity: usize) -> Option<usize> {
        let padding = capacity.checked_sub(self.size)?;
        Some(if order == reunwind_core::ByteOrder::Big {
            padding
        } else {
            0
        })
    }

    fn general(offset: usize) -> Self {
        Self {
            note: NT_PRSTATUS,
            offset,
            size: size_of::<usize>(),
        }
    }
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    ))]
    fn fp(offset: usize, size: usize) -> Self {
        // Linux UAPI linux/elf.h: NT_PRFPREG.
        Self {
            note: NT_PRFPREG,
            offset,
            size,
        }
    }
}
#[derive(Debug)]
pub enum Register {
    #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
    Zero,
    Slot(Slot),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loongarch_sp_and_pc_are_distinct_from_ra_and_orig_a0() {
        let mut bytes = [0; 34 * 8];
        for (i, word) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            word.copy_from_slice(&(0x1000 + i as u64).to_le_bytes());
        }
        let regs = GeneralRegset::LoongArch64;
        assert_eq!(regs.read(&bytes, 3), Ok(0x1003));
        assert_eq!(regs.read(&bytes, 33), Ok(0x1021));
        assert_eq!(regs.read(&bytes, 0), Ok(0));
        assert_eq!(regs.read(&bytes, 32), Err(UnwindError::BadReg));
        assert_eq!(regs.read(&bytes[..271], 33), Err(UnwindError::BadReg));
    }

    #[test]
    fn amd64_checks_the_whole_slot_before_writing() {
        let mut bytes = [0xff; 160];
        let regs = GeneralRegset::X86_64;
        assert_eq!(
            regs.write(&mut bytes[..159], 7, 0),
            Err(UnwindError::BadReg)
        );
        assert_eq!(regs.read(&bytes, 7), Ok(u64::MAX));
        regs.write(&mut bytes, 7, 123).unwrap();
        assert_eq!(&bytes[152..], &123u64.to_le_bytes());
        assert_eq!(regs.read(&bytes, 16), Ok(u64::MAX));
        assert_eq!(regs.read(&bytes, -1), Err(UnwindError::BadReg));
    }
}

#[cfg(test)]
mod native_tests;
