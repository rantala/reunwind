// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_riscv::{CONTEXT_FCSR, PC, RA, SP, context_offset, regnum::UNW_RISCV_F0};

/// Offset of a register that has a slot in the platform's `ucontext_t`. For constants only.
#[expect(clippy::panic, reason = "Stops the compiler")]
pub(super) const fn slot(reg: u64) -> usize {
    match context_offset(reg) {
        Some(offset) => offset as usize,
        None => panic!("the register has no slot"),
    }
}

/// Bytes of the `ucontext_t` up to and including its FCSR. The registers precede it.
pub(super) const CONTEXT_BYTES: usize = CONTEXT_FCSR + size_of::<u64>();

const F0: u64 = UNW_RISCV_F0 as u64;
/// Bytes from one floating-point register to the next.
pub(super) const FPR_STRIDE: usize = slot(F0 + 1) - slot(F0);

// The assembly below addresses a run of registers from its first one.
const _: () = {
    let mut reg = 1;
    while reg < 32 {
        let first = match reg {
            1..=4 => 1,
            5..=7 => 5,
            8..=9 => 8,
            10..=17 => 10,
            18..=27 => 18,
            _ => 28,
        };
        assert!(slot(reg) == slot(first) + 8 * (reg - first) as usize);
        assert!(slot(F0 + reg) == slot(F0) + FPR_STRIDE * reg as usize);
        reg += 1;
    }
};

// SAFETY: The caller supplies a writable, aligned RV64 ucontext_t.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uriscv_getcontext(_context: *mut c_void) -> c_int {
    naked_asm!("j {capture}", capture = sym capture);
}

// SAFETY: The caller provides aligned storage through the LP64D FCSR slot.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn capture(_context: *mut c_void) -> c_int {
    // RISC-V psABI, Register Convention and Hardware Floating-Point Calling Convention.
    // The caller's PC is ra, sp is unchanged in this leaf, and LP64D has 64-bit FP registers.
    naked_asm!(
        "beqz a0, 2f",
        "sd ra, {pc}(a0)",
        ".irp reg,1,2,3,4",
        r"sd x\reg, {ra} + 8 * (\reg - 1) (a0)",
        ".endr",
        ".irp reg,5,6,7",
        r"sd x\reg, {t0} + 8 * (\reg - 5) (a0)",
        ".endr",
        ".irp reg,8,9",
        r"sd x\reg, {s0} + 8 * (\reg - 8) (a0)",
        ".endr",
        // The resumed call reports success in a0, just as this call does.
        "sd zero, {a0}(a0)",
        ".irp reg,11,12,13,14,15,16,17",
        r"sd x\reg, {a0} + 8 * (\reg - 10) (a0)",
        ".endr",
        ".irp reg,18,19,20,21,22,23,24,25,26,27",
        r"sd x\reg, {s2} + 8 * (\reg - 18) (a0)",
        ".endr",
        ".irp reg,28,29,30,31",
        r"sd x\reg, {t3} + 8 * (\reg - 28) (a0)",
        ".endr",
        ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"fsd f\reg, {f0} + {stride} * \reg (a0)",
        ".endr",
        "frcsr t0",
        "sw t0, {fcsr}(a0)",
        "li a0, 0",
        "ret",
        "2: li a0, -1",
        "ret",
        pc = const slot(PC),
        ra = const slot(RA),
        t0 = const slot(5),
        s0 = const slot(8),
        a0 = const slot(10),
        s2 = const slot(18),
        t3 = const slot(28),
        f0 = const slot(F0),
        stride = const FPR_STRIDE,
        fcsr = const CONTEXT_FCSR,
    );
}

// SAFETY: The argument is an aligned context describing a live continuation in this thread.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Uriscv_setcontext(_context: *const c_void) -> c_int {
    naked_asm!(
        "beqz a0, 2f",
        "tail {restore}",
        "2: li a0, -1",
        "ret",
        restore = sym restore_registers,
    );
}

// SAFETY: The context must describe a live ABI continuation on the calling thread.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn restore_registers(_context: *const c_void) -> ! {
    // Under the psABI Integer Register Convention, leave the current thread's gp/tp in place and use
    // scratch registers t0/t1 for PC/SP. Finish reading the context before
    // releasing its stack so an asynchronous signal cannot overwrite it.
    naked_asm!(
        "lw t0, {fcsr}(a0)",
        "fscsr t0",
        ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"fld f\reg, {f0} + {stride} * \reg (a0)",
        ".endr",
        "ld ra, {ra}(a0)",
        "ld x7, {t0} + 8 * 2 (a0)",
        "ld s0, {s0}(a0)",
        "ld s1, {s0} + 8 (a0)",
        ".irp reg,11,12,13,14,15,16,17",
        r"ld x\reg, {a0} + 8 * (\reg - 10) (a0)",
        ".endr",
        ".irp reg,18,19,20,21,22,23,24,25,26,27",
        r"ld x\reg, {s2} + 8 * (\reg - 18) (a0)",
        ".endr",
        ".irp reg,28,29,30,31",
        r"ld x\reg, {t3} + 8 * (\reg - 28) (a0)",
        ".endr",
        "ld t0, {pc}(a0)",
        "ld t1, {sp}(a0)",
        "ld a0, {a0}(a0)",
        "mv sp, t1",
        "jr t0",
        pc = const slot(PC),
        ra = const slot(RA),
        sp = const slot(SP),
        t0 = const slot(5),
        s0 = const slot(8),
        a0 = const slot(10),
        s2 = const slot(18),
        t3 = const slot(28),
        f0 = const slot(F0),
        stride = const FPR_STRIDE,
        fcsr = const CONTEXT_FCSR,
    );
}
