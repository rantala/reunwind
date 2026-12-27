// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Bounded stack recovery for a stopped AArch64 leaf without CFI.

use reunwind_core::{MemoryAccess, StopWatch, UnwindError};

// Arm Architecture Reference Manual, A64 instruction set.
const INSTRUCTION_BYTES: usize = size_of::<u32>();
// Bound the instruction reads in a profiler or signal handler.
const MAX_INSTRUCTIONS: usize = 64;
// AAPCS64 §6.4.5: SP must be aligned at a public interface.
const STACK_ALIGNMENT: u64 = 16;

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "freebsd"),
    target_endian = "little"
))]
pub(super) fn local_sp(
    memory: &dyn MemoryAccess,
    range: core::ops::Range<u64>,
    pc: u64,
    sp: u64,
) -> Result<Option<u64>, UnwindError> {
    let Some(length) = range
        .end
        .checked_sub(range.start)
        .and_then(|len| usize::try_from(len).ok())
    else {
        return Ok(None);
    };
    if length > MAX_INSTRUCTIONS * INSTRUCTION_BYTES || !length.is_multiple_of(INSTRUCTION_BYTES) {
        return Ok(None);
    }

    // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
    // -UNW_ESTOPUNWIND from instruction reads while scanning an AArch64 leaf.
    let watch = StopWatch::new(memory);
    let mut code = [0; MAX_INSTRUCTIONS * INSTRUCTION_BYTES];
    let result = watch.read_bytes(range.start, &mut code[..length]);
    watch.result()?;
    if result.is_err() {
        return Ok(None);
    }
    let (instructions, _) = code[..length].as_chunks::<INSTRUCTION_BYTES>();

    Ok(scan(range.start, instructions.len(), pc, sp, |i| {
        Some(u32::from_le_bytes(instructions[i]))
    }))
}

pub(super) fn remote_sp(
    memory: &dyn MemoryAccess,
    start: u64,
    pc: u64,
    sp: u64,
) -> Result<Option<u64>, UnwindError> {
    // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Propagate
    // -UNW_ESTOPUNWIND from instruction reads while scanning an AArch64 leaf.
    // unw_create_addr_space(3) supplies a symbol offset but no size.
    // Fetch only reachable instructions, stopping at returns and rejecting
    // unreadable code or transfers outside the bounded window.
    let watch = StopWatch::new(memory);
    let sp = scan(start, MAX_INSTRUCTIONS, pc, sp, |i| {
        let address = start.checked_add((i * INSTRUCTION_BYTES) as u64)?;
        super::signal::read_instruction(&watch, address).ok()
    });
    watch.result()?;
    Ok(sp)
}

fn scan(
    start: u64,
    count: usize,
    pc: u64,
    sp: u64,
    read: impl Fn(usize) -> Option<u32>,
) -> Option<u64> {
    let offset = usize::try_from(pc.checked_sub(start)?).ok()?;
    if offset >= count * INSTRUCTION_BYTES || !(start | pc).is_multiple_of(INSTRUCTION_BYTES as u64)
    {
        return None;
    }

    // Visit each reachable instruction once. Reaching an instruction with
    // different SP values makes the recovery ambiguous, including when a
    // backedge reaches the stopped PC after an allocation or deallocation.
    let mut offsets = [None; MAX_INSTRUCTIONS];
    let mut queue = [0; MAX_INSTRUCTIONS];
    offsets[0] = Some(0);
    let mut pending = 0..1;
    while let Some(index) = pending.next() {
        let position = queue[index];
        let instruction = read(position)?;
        let displacement = offsets[position]? + stack_delta(instruction)?;
        if displacement > 0 {
            return None;
        }
        for successor in next_instructions(instruction, position)?
            .into_iter()
            .flatten()
        {
            if successor >= count {
                return None;
            }
            match offsets[successor] {
                Some(previous) if previous != displacement => return None,
                Some(_) => {}
                None => {
                    offsets[successor] = Some(displacement);
                    *queue.get_mut(pending.end)? = successor;
                    pending.end += 1;
                }
            }
        }
    }
    let displacement = offsets[offset / INSTRUCTION_BYTES]?;
    let caller = sp.checked_add_signed(-displacement)?;
    caller.is_multiple_of(STACK_ALIGNMENT).then_some(caller)
}

fn next_instructions(instruction: u32, position: usize) -> Option<[Option<usize>; 2]> {
    // Arm ARM, B and BL (imm26), B.cond and CBZ/CBNZ (imm19), TBZ/TBNZ
    // (imm14), and FEAT_CMPBR CB<cc> (imm9). Displacements are in instructions.
    let next = Some(position + 1);
    let conditional_offset = if instruction & 0x7c00_0000 == 0x1400_0000 {
        if instruction & (1 << 31) != 0 {
            return None;
        }
        let offset = ((instruction << 6) as i32) >> 6;
        return Some([Some(position.checked_add_signed(offset as isize)?), None]);
    } else if instruction & 0xff00_0000 == 0x5400_0000 || instruction & 0x7e00_0000 == 0x3400_0000 {
        ((instruction << 8) as i32) >> 13
    } else if instruction & 0x7e00_0000 == 0x3600_0000 {
        ((instruction << 13) as i32) >> 18
    } else if instruction & 0x7e00_0000 == 0x7400_0000 {
        ((instruction << 18) as i32) >> 23
    } else if instruction & 0xfe00_0000 == 0xd600_0000 {
        // Arm ARM, RET, RETAA and RETAB. Other indirect branches cannot
        // be resolved by this scan.
        return matches!(instruction, 0xd65f_03c0 | 0xd65f_0bff | 0xd65f_0fff)
            .then_some([None, None]);
    } else {
        return Some([next, None]);
    };
    Some([
        next,
        Some(position.checked_add_signed(conditional_offset as isize)?),
    ])
}

fn stack_delta(instruction: u32) -> Option<i64> {
    // Arm ARM, ADD (immediate) and SUB (immediate): non-flag-setting writes to
    // SP may use the 12-bit immediate with an optional 12-bit left shift.
    // An SP assignment from another register has no constant displacement.
    match instruction & 0x7f80_001f {
        0x1100_001f | 0x5100_001f => {
            if instruction & 0x8000_03e0 != 0x8000_03e0 {
                return None;
            }
            let immediate = i64::from((instruction >> 10) & 0xfff);
            let shift = if instruction & (1 << 22) == 0 { 0 } else { 12 };
            let delta = immediate << shift;
            return Some(if instruction & (1 << 30) == 0 {
                delta
            } else {
                -delta
            });
        }
        _ => {}
    }

    // Arm ARM, ADD/SUB (extended register), ADDVL/ADDPL/ADDSVL/ADDSPL,
    // ADDG/SUBG, IRG and logical (immediate): SP changes by an unknown
    // amount or its MTE tag can change.
    if matches!(instruction & 0x7fe0_001f, 0x0b20_001f | 0x4b20_001f)
        || matches!(instruction & 0xffc0_001f, 0x9180_001f | 0xd180_001f)
        || instruction & 0xffa0_f01f == 0x0420_501f
        || instruction & 0xffe0_fc1f == 0x9ac0_101f
        || (instruction & 0x1f80_001f == 0x1200_001f && (instruction >> 29) & 3 != 3)
    {
        return None;
    }

    // Arm ARM, load/store register pair: pre/post-index forms write back
    // the signed imm7 scaled by the size of one GPR or SIMD/FP element.
    // STGP instead scales by the 16-byte MTE granule.
    if instruction & 0x3a00_03e0 == 0x2800_03e0 && (instruction >> 23) & 1 != 0 {
        let opc = instruction >> 30;
        let vector = instruction & (1 << 26) != 0;
        let load = instruction & (1 << 22) != 0;
        let scale = match (vector, opc, load) {
            (_, 3, _) => return None,
            (false, 1, false) => 4,
            (false, _, _) => 2 + opc / 2,
            (true, _, _) => 2 + opc,
        };
        let immediate = ((instruction << 10) as i32) >> 25;
        return Some(i64::from(immediate) << scale);
    }

    // Arm ARM, load/store register (immediate): pre/post-index forms write
    // back the signed, unscaled imm9. The base register must be SP.
    if instruction & 0x3b20_03e0 == 0x3800_03e0 && (instruction >> 10) & 1 != 0 {
        let immediate = ((instruction << 11) as i32) >> 23;
        return Some(i64::from(immediate));
    }

    // Arm ARM, LDRAA/LDRAB, STG/STZG/ST2G/STZ2G, and Advanced SIMD
    // load/store structures: these writeback encodings are distinct.
    if instruction & 0xff20_0fe0 == 0xf820_0fe0
        || instruction & 0xff20_07e0 == 0xd920_07e0
        || instruction & 0xbe80_03e0 == 0x0c80_03e0
    {
        return None;
    }

    Some(0)
}
