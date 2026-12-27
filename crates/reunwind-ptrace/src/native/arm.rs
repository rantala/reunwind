// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Intended: libunwind's _UPT_reg_offset leaves all entries after R15
// (libunwind-arm.h) zero. See docs/intended-behaviour.md.
pub const OFFSETS: [i32; 288] = {
    let mut offsets = [0; 288];
    let mut i = 0;
    while i < 16 {
        offsets[i] = (i * 4) as i32;
        i += 1;
    }

    offsets
};
// ARM Linux UAPI asm/ptrace.h and linux/elf.h, FreeBSD <machine/reg.h> and <sys/elf_common.h>:
// NT_ARM_VFP supplies D0-D31.
// libunwind-arm.h also uses S0..S15 as accessor numbers for D0..D15.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let index = match (fp, reg) {
        (false, 0..=15) => return Some(Register::Slot(Slot::general(reg as usize * 4))),
        (true, 64..=79) => reg - 64,
        (true, 256..=287) => reg - 256,
        _ => return None,
    };
    Some(Register::Slot(Slot {
        note: 0x400,
        offset: index as usize * 8,
        size: 8,
    }))
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
#[cfg(not(target_os = "freebsd"))]
pub const GREG_SIZE: usize = 72;
/// Size of FreeBSD's `struct reg` (`<machine/reg.h>`): r0-r15 and the CPSR.
#[cfg(target_os = "freebsd")]
pub const GREG_SIZE: usize = 68;

/// Accessor number of the PC.
pub const PC: i32 = 15;
/// CPSR bits (Arm ARM §A2.5): the Thumb state and the state of an IT block.
const CPSR_T: u32 = 1 << 5;
const CPSR_IT: u32 = 0x0600_fc00;

/// Writes to the PC since the tracee last resumed.
#[derive(Clone, Copy, Debug)]
pub struct PcWrite {
    /// The PC before the first write.
    pub original: u32,
    /// The PC from the last write.
    pub written: u32,
}

impl PcWrite {
    /// Move bit 0 of a written PC to CPSR.T, as an interworking return does (AAPCS32 §6.3).
    /// Return false if the registers need no change.
    pub fn select_instruction_set(&self, registers: &mut [u32; GREG_SIZE / 4]) -> bool {
        let pc = registers[PC as usize];
        // The kernel reports a Thumb PC without bit 0. Restoring that value must keep the
        // state, and so must a PC that someone wrote without the accessors.
        if pc != self.written || pc == self.original {
            return false;
        }
        registers[PC as usize] = pc & !1;
        let cpsr = &mut registers[PC as usize + 1];
        // A return address or a function entry is never inside an IT block.
        *cpsr = (*cpsr & !(CPSR_T | CPSR_IT)) | if pc & 1 != 0 { CPSR_T } else { 0 };
        true
    }
}

#[test]
fn a_written_pc_selects_the_instruction_set() {
    const FLAGS: u32 = 0x6000_0010;
    let select = |original, written, pc, cpsr| {
        let mut registers = [0; GREG_SIZE / 4];
        registers[15] = pc;
        registers[16] = cpsr;
        let changed = PcWrite { original, written }.select_instruction_set(&mut registers);
        (changed, registers[15], registers[16])
    };
    let thumb = FLAGS | CPSR_T;
    assert_eq!(select(0x1000, 0x2001, 0x2001, FLAGS), (true, 0x2000, thumb));
    assert_eq!(
        select(0x1000, 0x2000, 0x2000, thumb | CPSR_IT),
        (true, 0x2000, FLAGS)
    );
    // The original value came back, or the tracee has another PC by now.
    for cpsr in [FLAGS, thumb] {
        assert_eq!(select(0x1000, 0x1000, 0x1000, cpsr), (false, 0x1000, cpsr));
        assert_eq!(select(0x1000, 0x2000, 0x3000, cpsr), (false, 0x3000, cpsr));
    }
}
