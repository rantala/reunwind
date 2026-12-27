// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Core file notes that Linux writes (fs/binfmt_elf.c).

use reunwind_core::ByteOrder;
use reunwind_elf::corefile::{CoreFile, FileMappings, NT_FILE, Note};

/// Owner of the generic notes.
pub const OWNER: &[u8] = b"CORE\0";
/// Owner of the notes with architecture-specific register sets.
#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))]
pub const ARCH_OWNER: &[u8] = b"LINUX\0";
/// Owner of `NT_ARM_VFP`.
#[cfg(target_arch = "arm")]
pub const VFP_OWNER: &[u8] = b"LINUX\0";

/// File mappings that one note describes.
pub type Mappings<'a> = FileMappings<'a>;

pub fn mappings<'a>(core: &CoreFile<'a>, note: &Note<'a>) -> Option<Mappings<'a>> {
    if note.owner != OWNER || note.kind != NT_FILE {
        return None;
    }
    FileMappings::parse(note.data, core.word_size, core.order).filter(|maps| !maps.is_empty())
}

// Linux elfcore.h (elf_prstatus) and ELF gABI e_machine. The per-target
// sizes include pr_fpvalid and tail padding, as in the pinned linux-gnu ABI.
#[cfg(target_arch = "x86_64")]
const LAYOUT: (u16, usize) = (62, 336);
pub const MACHINE: u16 = LAYOUT.0;
pub const STATUS_SIZE: usize = LAYOUT.1;
pub const REG_SIZE: usize = reunwind_ptrace_backend::native::GREG_SIZE;
// pr_cursig follows elf_siginfo. The width of the signal masks and four timeval fields
// determines the offsets of pr_pid and pr_reg.
pub const PID: usize = if size_of::<usize>() == 8 { 32 } else { 24 };
pub const REGS: usize = if size_of::<usize>() == 8 { 112 } else { 72 };

pub fn signal(order: ByteOrder, status: &[u8]) -> Option<i32> {
    order.u16(status, 12).map(i32::from)
}

#[cfg(target_arch = "aarch64")]
const LAYOUT: (u16, usize) = (183, 392);

#[cfg(target_arch = "riscv64")]
const LAYOUT: (u16, usize) = (243, 376);

#[cfg(target_arch = "arm")]
const LAYOUT: (u16, usize) = (40, 148);

#[cfg(target_arch = "x86")]
const LAYOUT: (u16, usize) = (3, 144);

#[cfg(target_arch = "s390x")]
const LAYOUT: (u16, usize) = (22, 336);

#[cfg(target_arch = "loongarch64")]
const LAYOUT: (u16, usize) = (258, 480);
