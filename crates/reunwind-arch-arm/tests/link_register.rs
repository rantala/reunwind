// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_arm::{Cursor, LR, PC, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::RegisterReader;

struct Sample {
    pc: u64,
    lr: u64,
}

impl RegisterReader for Sample {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        match reg {
            PC => Ok(self.pc),
            SP => Ok(0x8000),
            LR => Ok(self.lr),
            _ => Err(UnwindError::BadReg),
        }
    }
}

#[test]
fn link_register_with_only_the_thumb_bit_changed_does_not_advance() {
    // AAPCS32 §6.3: Thumb BL tags LR, while the sampled PC can be untagged.
    let sample = Sample {
        pc: 0x1000,
        lr: 0x1001,
    };
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new_remote(&sample).unwrap();

    assert_eq!(cursor.step_link_register(&memory, &sample), Ok(false));
    assert_eq!((cursor.pc(), cursor.sp()), (0x1000, 0x8000));
    assert!(cursor.is_activation());
    assert_eq!(cursor.lookup_ip(), 0x1000);
}

#[test]
fn link_register_fallback_ends_after_consuming_the_saved_address() {
    let sample = Sample {
        pc: 0x1000,
        lr: 0x2001,
    };
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new_remote(&sample).unwrap();

    assert_eq!(cursor.step_link_register(&memory, &sample), Ok(true));
    assert_eq!((cursor.pc(), cursor.sp()), (0x2001, 0x8000));
    assert_eq!(
        cursor.read_reg(LR, &memory, &sample),
        Err(UnwindError::BadReg)
    );

    assert_eq!(cursor.step_link_register(&memory, &sample), Ok(false));
    assert_eq!((cursor.pc(), cursor.sp()), (0x2001, 0x8000));
}

#[test]
fn null_call_activation_recovers_lr_while_terminal_pc_does_not() {
    use reunwind_arch_arm::{CfaRule, CfiRegState, RegRule};

    // An initial PC of zero represents a null indirect call (null-call-recovery)
    // and recovers the caller from the live LR.
    let sample = Sample { pc: 0, lr: 0x2001 };
    let memory = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new_remote(&sample).unwrap();
    assert_eq!(cursor.step_link_register(&memory, &sample), Ok(true));
    assert_eq!(cursor.pc(), 0x2001);

    // Stepping through a frame whose return address is undefined leaves a
    // non-activation cursor at PC zero, which must not consume a live LR.
    let caller = Sample {
        pc: 0x1000,
        lr: 0x2001,
    };
    let mut row = CfiRegState::new(LR, 4, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    row.set_reg_rule(LR, RegRule::Undefined).unwrap();
    let mut cursor = Cursor::new_remote(&caller).unwrap();
    assert_eq!(
        cursor.step_dwarf(&row, &memory, &memory, &caller),
        Ok(false)
    );
    assert_eq!(cursor.pc(), 0);
    assert!(!cursor.is_activation());
    assert_eq!(cursor.step_link_register(&memory, &caller), Ok(false));
    assert_eq!(cursor.pc(), 0);
}
