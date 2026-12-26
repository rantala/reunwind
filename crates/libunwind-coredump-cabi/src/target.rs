// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Linux elfcore.h (elf_prstatus) and ELF gABI e_machine. The per-target
// sizes include pr_fpvalid and tail padding, as in the pinned linux-gnu ABI.
#[cfg(target_arch = "x86_64")]
const LAYOUT: (u16, usize) = (62, 336);
pub const MACHINE: u16 = LAYOUT.0;
pub const STATUS_SIZE: usize = LAYOUT.1;
pub const REG_SIZE: usize = reunwind_ptrace_backend::native::GREG_SIZE;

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
