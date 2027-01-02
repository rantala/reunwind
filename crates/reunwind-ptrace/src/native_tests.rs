// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Expected offsets from the Linux UAPI asm/ptrace.h, asm/elf.h and
// linux/elf.h layouts, indexed by the staged libunwind-<arch>.h enums.
use super::{NT_PRSTATUS, Register, native};

fn check(reg: i32, fp: bool, note: usize, offset: usize, size: usize) {
    let Some(Register::Slot(slot)) = native::register(reg, fp) else {
        panic!("missing register {reg}");
    };
    assert_eq!(
        (slot.note, slot.offset, slot.size),
        (note, offset, size),
        "register {reg}"
    );
    assert!(native::register(reg, !fp).is_none());
}

fn general(reg: i32, offset: usize) {
    check(reg, false, NT_PRSTATUS, offset, size_of::<usize>());
}

#[test]
fn native_register_layout() {
    for reg in [i32::MIN, -1, i32::MAX] {
        assert!(native::register(reg, false).is_none() && native::register(reg, true).is_none());
    }
    #[cfg(target_arch = "x86_64")]
    {
        for (reg, index) in if cfg!(target_os = "freebsd") {
            // `struct reg` in FreeBSD's <x86/reg.h>. The trap number and the segment registers
            // take the words 15 and 16.
            [14, 12, 13, 11, 9, 8, 10, 20, 7, 6, 5, 4, 3, 2, 1, 0, 17]
        } else {
            [10, 12, 11, 5, 13, 14, 4, 19, 9, 8, 7, 6, 3, 2, 1, 0, 16]
        }
        .into_iter()
        .enumerate()
        {
            general(reg as i32, index * 8);
        }
        let rflags = native::rflags();
        let expected = if cfg!(target_os = "freebsd") {
            152
        } else {
            144
        };
        assert_eq!(
            (rflags.note, rflags.offset, rflags.size),
            (NT_PRSTATUS, expected, 8)
        );
    }

    #[cfg(target_arch = "x86")]
    {
        // Linux sys/user.h: user_regs_struct, user_fpregs_struct,
        // user_fpxregs_struct. libunwind-x86.h lists low halves first.
        for (reg, index) in [6, 2, 1, 0, 3, 4, 5, 15, 12, 14].into_iter().enumerate() {
            general(reg as i32, index * 4);
        }
        for (i, index) in [10, 9, 8, 7, 16, 13].into_iter().enumerate() {
            general(44 + i as i32, index * 4);
        }
        const EXT: usize = 0x46e6_2b7f;
        for i in 0..8 {
            check(11 + i, true, 2, 28 + 10 * i as usize, 10);
            check(53 + i, true, EXT, 160 + 16 * i as usize, 16);
            check(27 + 2 * i, true, EXT, 160 + 16 * i as usize, 8);
            check(28 + 2 * i, true, EXT, 168 + 16 * i as usize, 8);
        }
        for (i, (note, offset, size)) in [
            (2, 0, 2),
            (2, 4, 2),
            (2, 8, 2),
            (EXT, 6, 2),
            (2, 16, 2),
            (2, 12, 4),
            (2, 20, 4),
            (2, 24, 2),
        ]
        .into_iter()
        .enumerate()
        {
            check(19 + i as i32, false, note, offset, size);
        }
        check(43, false, EXT, 24, 4);
        assert_eq!(native::abridged_tag(0xffff), 0);
        assert_eq!(native::abridged_tag(0x0000), 0xff);
        assert_eq!(native::abridged_tag(0xfffc), 1);
    }

    #[cfg(target_arch = "aarch64")]
    {
        for i in 0..34 {
            general(i, i as usize * 8);
        }
        for i in 0..32 {
            check(64 + i, true, 2, i as usize * 16, 16);
        }
        check(96, false, 2, 512, 4);
        check(97, false, 2, 516, 4);

        for order in [
            reunwind_core::ByteOrder::Little,
            reunwind_core::ByteOrder::Big,
        ] {
            let mut full = [0u8; 16];
            let first = 0x1122_3344_5566_7788u64;
            let second = 0x8877_6655_4433_2211u64;
            let (a, b) = if order == reunwind_core::ByteOrder::Little {
                (first.to_le_bytes(), second.to_le_bytes())
            } else {
                (first.to_be_bytes(), second.to_be_bytes())
            };
            full[..8].copy_from_slice(&a);
            full[8..16].copy_from_slice(&b);
            for len in [0, 8, 15] {
                assert_eq!(native::code_mask(order, &full[..len]), None);
            }
            let expected = if cfg!(target_os = "freebsd") {
                first
            } else {
                second
            };
            assert_eq!(native::code_mask(order, &full), Some(expected));
        }
    }

    #[cfg(target_arch = "arm")]
    {
        for i in 0..16 {
            general(i, i as usize * 4);
            check(64 + i, true, 0x400, i as usize * 8, 8);
        }
        for i in 0..32 {
            check(256 + i, true, 0x400, i as usize * 8, 8);
        }
    }

    #[cfg(any(target_arch = "loongarch64", target_arch = "riscv64"))]
    {
        assert!(matches!(native::register(0, false), Some(Register::Zero)));
        #[cfg(not(target_os = "freebsd"))]
        for i in 1..32 {
            general(i, i as usize * 8);
        }
    }
    #[cfg(all(target_arch = "riscv64", target_os = "freebsd"))]
    {
        // ra, tp, t2, s0, a0, a7, s2, s11, t3, t6 and the PC.
        let slots = [
            (1, 0),
            (4, 3),
            (7, 6),
            (8, 11),
            (10, 23),
            (17, 30),
            (18, 13),
            (27, 22),
            (28, 7),
            (31, 10),
            (64, 31),
        ];
        for (reg, index) in slots {
            general(reg, index * 8);
        }
        for i in 0..32 {
            check(32 + i, true, 2, i as usize * 16, 8);
        }
    }
    #[cfg(all(target_arch = "riscv64", not(target_os = "freebsd")))]
    {
        general(64, 0);
        for i in 0..32 {
            check(32 + i, true, 2, i as usize * 8, 8);
        }
    }
    #[cfg(target_arch = "loongarch64")]
    {
        assert!(native::register(32, false).is_none());
        general(33, 264);
    }
    #[cfg(target_arch = "s390x")]
    {
        general(32, 8);
        for i in 0..16 {
            general(i, 16 + i as usize * 8);
            check(16 + i, true, 2, 8 + i as usize * 8, 8);
        }
    }
}

#[cfg(target_arch = "x86")]
#[test]
fn xstate_tags_use_physical_register_numbers() {
    // Intel SDM Vol. 2, FXSAVE: TOP=7, ST0 valid, ST1 zero, ST2 special.
    let mut image = [0; 576];
    image[512] = 1;
    image[3] = 7 << 3;
    image[4] = 0x83;
    image[39] = 0x80;
    image[40..42].copy_from_slice(&0x3fffu16.to_le_bytes());
    image[72..74].copy_from_slice(&0x7fffu16.to_le_bytes());
    assert_eq!(
        &native::read_xstate(&image, 21).unwrap()[..2],
        &0x3ff9u16.to_le_bytes()
    );
}
