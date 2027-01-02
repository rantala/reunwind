// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::{Register, Slot};

// Cursor size and register numbering from the target libunwind public header.
// Public _UPT_reg_offset array, indexed as in libunwind-x86.h.
pub const OFFSETS: [i32; 61] = {
    let mut offsets = [0; 61];
    let gprs = [24, 8, 4, 0, 12, 16, 20, 60, 48];
    let mut i = 0;
    while i < gprs.len() {
        offsets[i] = gprs[i];
        i += 1;
    }
    offsets
};

/// Linux UAPI linux/elf.h, NN_PRXFPREG ("LINUX") and NT_PRXFPREG.
pub const NT_PRXFPREG: u32 = 0x46e6_2b7f;
/// Linux asm/user_32.h, struct user_i387_ia32_struct in NT_PRFPREG.
pub const FPREG_SIZE: usize = 108;
/// Linux arch/x86/include/asm/fpu/types.h, struct fxregs_state (FXSAVE).
pub const FXSAVE_SIZE: usize = 512;

// DEVIATION(x86-companion-xmm, unw_create_addr_space man page): Use the
// Linux FXSAVE slots for ptrace and core reads and for ptrace writes.
// libunwind-x86.h x86_regnum_t orders the halves low then high for each
// register. Linux struct fxregs_state::xmm_space follows a 32-byte header
// and eight 16-byte x87 slots. Both sets of names index the same bytes.
fn xmm(index: i32, size: usize) -> Slot {
    Slot {
        note: NT_PRXFPREG as usize,
        offset: 160 + index as usize * size,
        size,
    }
}

// Linux x86 sys/user.h: user_regs_struct and legacy user_fpregs_struct.
// NT_PRFPREG contains seven control words followed by eight packed 80-bit registers.
pub fn register(reg: i32, fp: bool) -> Option<Register> {
    let slot = match (fp, reg) {
        (false, 0..=8) => Slot::general(OFFSETS[reg as usize] as usize),
        (false, 9) => Slot::general(56),
        // DEVIATION(x86-fp-controls, unw_create_addr_space man page): Expose
        // the x87 environment and MXCSR through the integer accessor.
        // Why: libunwind (commit 80cf9885) lacks mappings for these libunwind-x86.h numbers.
        // Linux user_i387_ia32_struct has a full tag word and selectors.
        (false, 19..=21) => Slot::fp((reg as usize - 19) * 4, 2),
        (false, 23) => Slot::fp(16, 2),
        (false, 24) => Slot::fp(12, 4),
        (false, 25) => Slot::fp(20, 4),
        (false, 26) => Slot::fp(24, 2),
        // Legacy fcs[31:16] does not carry FOP on x86-64 kernels.
        (false, 22 | 43) => fxsave(reg)?,
        // Linux arch/x86/include/uapi/asm/ptrace.h, i386 pt_regs.
        // libunwind-x86.h orders the selectors GS, FS, ES, DS, SS, CS.
        (false, 44..=49) => Slot::general([40, 36, 32, 28, 64, 52][(reg - 44) as usize]),
        (true, 11..=18) => Slot::fp(28 + (reg as usize - 11) * 10, 10),
        (true, 27..=42) => xmm(reg - 27, 8),
        (true, 53..=60) => xmm(reg - 53, 16),
        _ => return None,
    };
    Some(Register::Slot(slot))
}

/// Linux arch/x86/include/asm/fpu/types.h, fxregs_state::st_space.
/// FXSAVE puts each 80-bit payload in a separate 16-byte slot.
pub fn fxsave(reg: i32) -> Option<Slot> {
    // Intel SDM Vol. 2, FXSAVE (32-bit mode). A compat kernel
    // uses 64-bit FIP/FDP, so never overwrite their high halves.
    let (offset, size) = match reg {
        11..=18 => (32 + (reg as usize - 11) * 16, 10),
        19 => (0, 2),
        20 => (2, 2),
        21 => (4, 1),
        22 => (6, 2),
        24 => (8, 4),
        25 => (16, 4),
        43 => (24, 4),
        27..=42 => return Some(xmm(reg - 27, 8)),
        53..=60 => return Some(xmm(reg - 53, 16)),
        _ => return None,
    };
    Some(Slot {
        note: NT_PRXFPREG as usize,
        offset,
        size,
    })
}

/// Intel SDM Vol. 2, FXSAVE: one set bit per nonempty x87 register.
pub fn abridged_tag(tag: u16) -> u8 {
    (0..8).fold(0, |bits, i| {
        bits | (u8::from((tag >> (2 * i)) & 3 != 3) << i)
    })
}

/// Linux UAPI asm/elf.h, sizeof(elf_gregset_t) in NT_PRSTATUS.
pub const GREG_SIZE: usize = 68;

/// Accessor number of the PC (`UNW_X86_EIP`).
pub const PC: i32 = 8;
/// Writes to the PC since the tracee last resumed.
pub type PcWrite = crate::PcWrite<u32>;

/// Intel SDM Vol. 1 §§13.4–13.5. Both XSAVE formats start with
/// a 512-byte legacy area and a 64-byte header containing XSTATE_BV.
/// An omitted component is in architectural initial state, regardless
/// of stale bytes in the legacy area.
pub fn read_xstate(bytes: &[u8], reg: i32) -> Option<[u8; 16]> {
    let legacy = bytes.get(..FXSAVE_SIZE)?;
    let header = bytes.get(FXSAVE_SIZE..FXSAVE_SIZE + 64)?;
    let present = header[0];
    fxsave(reg)?;
    let mut result = [0; 16];
    let live = match reg {
        // MXCSR is shared by SSE and AVX.
        43 => present & 6 != 0,
        27..=42 | 53..=60 => present & 2 != 0,
        _ => present & 1 != 0,
    };
    if !live {
        // Intel SDM Vol. 1 §§8.1.5, 10.2.3: FCW, full FTW and MXCSR.
        let initial: u32 = match reg {
            19 => 0x37f,
            21 => 0xffff,
            43 => 0x1f80,
            _ => 0,
        };
        result[..4].copy_from_slice(&initial.to_le_bytes());
    } else {
        return read_fxsave(legacy, reg);
    }
    Some(result)
}

/// Intel SDM Vol. 2, FXSAVE. Returns the register's slot in the lowest bytes
/// of the result, with the full tag word rebuilt from the abridged one. An
/// image cut short still supplies the slots it contains.
pub fn read_fxsave(bytes: &[u8], reg: i32) -> Option<[u8; 16]> {
    let slot = fxsave(reg)?;
    let mut result = [0; 16];
    if reg == 21 {
        result[..2].copy_from_slice(&full_tag(bytes.first_chunk()?)?.to_le_bytes());
    } else {
        result[..slot.size].copy_from_slice(bytes.get(slot.offset..slot.offset + slot.size)?);
    }
    Some(result)
}

// Intel SDM Vol. 2, FXSAVE (tag reconstruction table). FTW uses
// physical register indices, while the eight ST slots start at TOP.
fn full_tag(legacy: &[u8; 160]) -> Option<u16> {
    let top = usize::from((legacy[3] >> 3) & 7);
    let mut tags = 0;
    for i in 0..8 {
        let start = 32 + ((i + 8 - top) % 8) * 16;
        let significand = u64::from_le_bytes(legacy.get(start..start + 8)?.try_into().ok()?);
        let exponent = u16::from_le_bytes([legacy[start + 8], legacy[start + 9]]) & 0x7fff;
        let tag = match (legacy[4] & (1 << i), exponent, significand) {
            (0, _, _) => 3,
            (_, 0, 0) => 1,
            (_, 0 | 0x7fff, _) => 2,
            (_, _, value) if value >> 63 == 0 => 2,
            _ => 0,
        };
        tags |= tag << (i * 2);
    }
    Some(tags)
}
