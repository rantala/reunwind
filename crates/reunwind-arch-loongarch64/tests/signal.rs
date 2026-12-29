// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_arch_loongarch64::{Cursor, RA, SP};
use reunwind_core::{SliceMemory, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState};

// Linux arch/loongarch/vdso/sigreturn.S, assembled for LA64: li.w a7,139; syscall 0.
const TRAMPOLINE: [u8; 8] = [0x0b, 0x2c, 0x82, 0x03, 0x00, 0x00, 0x2b, 0x00];

#[test]
fn trampoline_requires_the_complete_aligned_instruction_pair() {
    for ip in [0, 0x1002] {
        let mem = SliceMemory::new(ip, &TRAMPOLINE);
        assert_eq!(Cursor::new(ip, 0).signal_trampoline(&mem), Ok(false));
    }
    let empty = SliceMemory::new(0, &[]);
    let mut cursor = Cursor::new(0x1004, 0);
    assert_eq!(cursor.signal_trampoline(&empty), Err(UnwindError::Invalid));
    assert_eq!(cursor.step_linux_signal(&empty), Err(UnwindError::NoInfo));
    assert_eq!(cursor.try_step_linux_signal(&empty), Ok(None));
    // The pair may start on a four-byte boundary within an eight-byte word.
    // loongarch64-sigreturn-syscall: both `ori a7,zero,139` (0x1004) and `syscall 0` (0x1008)
    // are recognized as the signal restorer.
    let bytes = [[0; 4].as_slice(), &TRAMPOLINE].concat();
    let mem = SliceMemory::new(0x1000, &bytes);
    for ip in [0x1004, 0x1008] {
        assert!(
            Cursor::new(ip, 0).is_linux_signal_trampoline(&mem),
            "{ip:#x}"
        );
    }
    for ip in [0, 0x1000, 0x1005, 0x100c] {
        assert!(
            !Cursor::new(ip, 0).is_linux_signal_trampoline(&mem),
            "{ip:#x}"
        );
    }
    for i in [0, 4] {
        let mut wrong = TRAMPOLINE;
        wrong[i] ^= 1;
        let mem = SliceMemory::new(0x1004, &wrong);
        assert_eq!(
            Cursor::new(0x1004, 0).step_linux_signal(&mem),
            Err(UnwindError::NoInfo)
        );
    }
    let partial = SliceMemory::new(0x1004, &TRAMPOLINE[..7]);
    assert!(!Cursor::new(0x1004, 0).is_linux_signal_trampoline(&partial));
}

#[test]
fn signal_restores_interrupted_registers_and_exact_lookup_ip() {
    let code = 0x2000;
    let sp = code + 16;
    let mut image = vec![0; 16 + 128 + 176];
    image[..8].copy_from_slice(&TRAMPOLINE);
    // Linux struct sigcontext holds sc_pc, then all 32 sc_regs (including r0).
    image.extend(0x3100_u64.to_le_bytes());
    for r in 0..32_u64 {
        image.extend((0x4000 + r * 16).to_le_bytes());
    }
    let mem = SliceMemory::new(code, &image);
    // loongarch64-sigreturn-syscall: recovery at both `ori a7,zero,139` and `syscall 0`.
    for pc in [code, code + 4] {
        let mut cursor = Cursor::new(pc, sp);
        assert_eq!(cursor.step_linux_signal(&mem), Ok(true), "{pc:#x}");
        assert_eq!(
            (cursor.lookup_ip(), cursor.pc(), cursor.sp()),
            (0x3100, 0x3100, 0x4030)
        );
        let unavailable = [0u64; 0];
        assert_eq!(cursor.read_reg(0, &mem, &unavailable), Ok(0));
        for r in 1..32 {
            assert_eq!(cursor.read_reg(r, &mem, &unavailable), Ok(0x4000 + r * 16));
        }
        // A leaf interrupted before spilling r1 can still return using the restored r1.
        let mut row = CfiRegState::new(RA, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
        assert_eq!(cursor.step_dwarf(&row, &mem, &mem, &unavailable), Ok(true));
        assert_eq!((cursor.pc(), cursor.lookup_ip()), (0x4010, 0x400f));
    }
}

#[test]
fn unreadable_or_nonadvancing_signal_frames_leave_the_cursor_intact() {
    let mut image = vec![0; 16 + 128 + 176];
    image[..8].copy_from_slice(&TRAMPOLINE);
    image.extend(0x2000_u64.to_le_bytes()); // interrupted PC
    image.extend([0; 24]); // r0 through r2
    let mut cursor = Cursor::new(0x2000, 0x2010);
    assert_eq!(
        cursor.step_linux_signal(&SliceMemory::new(0x2000, &image)),
        Err(UnwindError::Invalid)
    );
    assert_eq!((cursor.pc(), cursor.sp()), (0x2000, 0x2010));
    image.extend(0x2010_u64.to_le_bytes()); // interrupted SP
    let mem = SliceMemory::new(0x2000, &image);
    assert_eq!(cursor.step_linux_signal(&mem), Err(UnwindError::BadFrame));
    assert_eq!((cursor.pc(), cursor.sp()), (0x2000, 0x2010));
    let mut overflow = Cursor::new(0x2000, u64::MAX - 320);
    assert_eq!(overflow.step_linux_signal(&mem), Err(UnwindError::BadFrame));
    assert_eq!(overflow.sp(), u64::MAX - 320);
}

#[test]
#[ignore = "scripts/verify-loongarch64.sh supplies a GNU/Linux signal-handler capture"]
fn replay_signal_handler_capture() {
    let path = std::env::var_os("LOONGARCH64_SIGNAL_CAPTURE").unwrap();
    let capture = std::fs::read(path).unwrap();
    // capture_loongarch64_signal.c writes the expected PC and r0–r31,
    // the two restorer instructions, then the frame relative to the entry SP.
    let (expected, image) = capture.split_at(33 * size_of::<u64>());
    let code = 0xff8;
    let mem = SliceMemory::new(code, image);
    let mut cursor = Cursor::new(code, code + 8);
    assert_eq!(cursor.step_linux_signal(&mem), Ok(true));

    let (pc, gprs) = expected.as_chunks::<8>().0.split_first().unwrap();
    let pc = u64::from_le_bytes(*pc);
    assert_eq!((cursor.pc(), cursor.lookup_ip()), (pc, pc));
    for (r, bytes) in (0..).zip(gprs) {
        let value = u64::from_le_bytes(*bytes);
        assert_eq!(cursor.read_reg(r, &mem, &[0; 0]), Ok(value), "r{r}");
        if r == SP {
            assert_eq!(cursor.sp(), value);
        }
    }
}
