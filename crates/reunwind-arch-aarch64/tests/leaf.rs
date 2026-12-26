// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]

use reunwind_arch_aarch64::{Cursor, LR, PC, SP, SliceMemory};

#[test]
fn remote_leaf_requires_an_unambiguous_reachable_stack_offset() {
    // Arm ARM A64: sub sp,sp,#32; cbz x0,+8; add sp,sp,#32; ret.
    // The two paths reach RET with different SP values.
    let mut code = [0; 16];
    for (dst, insn) in code.as_chunks_mut::<4>().0.iter_mut().zip([
        0xd10083ff_u32,
        0xb4000040,
        0x910083ff,
        0xd65f03c0,
    ]) {
        dst.copy_from_slice(&insn.to_le_bytes());
    }
    let recover = |code: &[u8], pc, sp| {
        let mut regs = [0; PC as usize + 1];
        regs[PC as usize] = pc;
        regs[LR as usize] = 0x2004;
        regs[SP as usize] = sp;
        let memory = SliceMemory::new(0x1000, code);
        let mut cursor = Cursor::new_remote(&regs).unwrap();
        assert_eq!(
            cursor.step_frame_pointer_from(&memory, &regs, 0x1000),
            Ok(true)
        );
        assert_eq!(cursor.pc(), 0x2004);
        cursor.read_reg(SP, &memory, &regs).unwrap()
    };
    // If the scan cannot determine an offset, the fallback retains the sampled SP.
    assert_eq!(recover(&code, 0x100c, 0x8000), 0x8000);
    // Arm ARM A64: replace the conditional branch with NOP.
    code[4..8].copy_from_slice(&0xd503201f_u32.to_le_bytes());
    assert_eq!(recover(&code, 0x1004, 0x8000), 0x8020);
    assert_eq!(recover(&code[..12], 0x1004, 0x8000), 0x8000);
    assert_eq!(recover(&code, 0x1010, 0x8000), 0x8000);
    assert_eq!(recover(&code, 0x1005, 0x8000), 0x8000);
    assert_eq!(recover(&code, 0x1004, u64::MAX - 15), u64::MAX - 15);
}
