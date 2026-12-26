// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_riscv::linux::SIGCONTEXT_OFFSET;

// SAFETY: The caller supplies a writable, aligned Linux RV64 ucontext_t.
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
    // RISC-V psABI v1.0 §§1.1, 1.3, 2.2: the caller's PC is ra, its SP
    // is unchanged in this leaf, and an LP64D FP register holds 64 bits.
    // Linux UAPI asm/{ptrace,sigcontext}.h puts PC in the x0 slot, precedes
    // the FP registers with the GPRs, and stores the 32-bit FCSR after f31.
    naked_asm!(
        "beqz a0, 2f",
        "sd ra, {base}(a0)",
        ".irp reg,1,2,3,4,5,6,7,8,9,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"sd x\reg, {base} + 8 * \reg (a0)",
        ".endr",
        // The resumed call reports success in a0, just as this call does.
        "sd zero, {base} + 8 * 10 (a0)",
        ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"fsd f\reg, {base} + 8 * (32 + \reg) (a0)",
        ".endr",
        "frcsr t0",
        "sw t0, {base} + 8 * 64 (a0)",
        "li a0, 0",
        "ret",
        "2: li a0, -1",
        "ret",
        base = const SIGCONTEXT_OFFSET,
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
        "addi a0, a0, {base}",
        "tail {restore}",
        "2: li a0, -1",
        "ret",
        base = const SIGCONTEXT_OFFSET,
        restore = sym restore_registers,
    );
}

/// Register image in Linux LP64D mcontext order (asm/{ptrace,sigcontext}.h).
#[repr(C)]
pub(super) struct Registers {
    pub(super) gprs: [u64; 32],
    pub(super) fprs: [u64; 32],
    pub(super) fcsr: u32,
}

// SAFETY: The register image must describe a live ABI continuation on the calling thread.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn restore_registers(_registers: *const Registers) -> ! {
    // psABI v1.0 §1.1: leave the current thread's gp/tp in place and use
    // scratch registers t0/t1 for PC/SP. Finish reading the image before
    // releasing its stack so an asynchronous signal cannot overwrite it.
    naked_asm!(
        "lw t0, 8 * 64(a0)",
        "fscsr t0",
        ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"fld f\reg, 8 * (32 + \reg) (a0)",
        ".endr",
        ".irp reg,1,7,8,9,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        r"ld x\reg, 8 * \reg (a0)",
        ".endr",
        "ld t0, 0(a0)",
        "ld t1, 8 * 2(a0)",
        "ld a0, 8 * 10(a0)",
        "mv sp, t1",
        "jr t0",
    );
}
