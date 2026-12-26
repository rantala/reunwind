// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Unwinding real frames of this test binary. Run under QEMU with
//! `scripts/cargo-test-qemu.sh riscv64gc-unknown-linux-musl -p reunwind-arch-riscv`.

#![cfg(all(target_arch = "riscv64", target_os = "linux"))]

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicU64, Ordering};

use reunwind_arch_riscv::{Cursor, FP, PC, RA, SP};
use reunwind_core::{MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::{
    CfaRule, CfiRegState, PointerBases, RegisterReader, TableFormat, evaluate_cfi, parse_fde,
    search_unwind_table,
};
use reunwind_os_linux::{mem_validate, phdr::find_eh_frame_hdr_for_ip};

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        usize::try_from(reg)
            .ok()
            .and_then(|index| self.0.get(index).copied())
            .ok_or(UnwindError::BadReg)
    }
}

/// This process's memory, read without faulting.
struct LiveMemory;

impl LiveMemory {
    fn read<const N: usize>(addr: u64) -> Result<[u8; N], UnwindError> {
        let mut bytes = [0; N];
        mem_validate::read(addr, &mut bytes)
            .then_some(bytes)
            .ok_or(UnwindError::Invalid)
    }
}

impl MemoryAccess for LiveMemory {
    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        Self::read::<1>(addr).map(|[byte]| byte)
    }
    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        Self::read(addr).map(u16::from_le_bytes)
    }
    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        Self::read(addr).map(u32::from_le_bytes)
    }
    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        Self::read(addr).map(u64::from_le_bytes)
    }
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        mem_validate::read(addr, buf)
            .then_some(())
            .ok_or(UnwindError::Invalid)
    }
}

/// The CFI row for `ip`, found through the loaded `.eh_frame_hdr` of the object containing it.
fn row_at(ip: u64) -> Result<CfiRegState, UnwindError> {
    let header = find_eh_frame_hdr_for_ip(ip).ok_or(UnwindError::NoInfo)?;
    let format = if header.is_64bit_table {
        TableFormat::Sdata8Segbase
    } else {
        TableFormat::Sdata4Segbase
    };
    let fde = search_unwind_table(
        &LiveMemory,
        header.table_data,
        header.fde_count,
        header.segbase,
        format,
        ip,
    )?;
    let bases = PointerBases::new_64(Some(header.segbase));
    let fde = parse_fde(&LiveMemory, fde, None, &bases)?;
    if !(fde.start_ip..fde.end_ip).contains(&ip) {
        return Err(UnwindError::NoInfo);
    }
    evaluate_cfi(&LiveMemory, &fde, ip, &bases)
}

// A frame with a frame pointer (psABI v1.0 §1.1): s0 holds the CFA, the entry sp, and ra, s0 and
// s1 are saved below it. The capture point stores pc, sp, s0, s1, ra and the four frame words.
core::arch::global_asm!(
    ".text",
    ".globl riscv_frame_fixture",
    ".hidden riscv_frame_fixture",
    ".type riscv_frame_fixture, @function",
    "riscv_frame_fixture:",
    ".cfi_startproc",
    "addi sp, sp, -32",
    ".cfi_def_cfa_offset 32",
    "sd ra, 24(sp)",
    "sd s0, 16(sp)",
    "sd s1, 8(sp)",
    ".cfi_offset ra, -8",
    ".cfi_offset s0, -16",
    ".cfi_offset s1, -24",
    "addi s0, sp, 32",
    ".cfi_def_cfa s0, 0",
    "li s1, 0x5151",
    ".Lriscv_frame_capture:",
    "lla t0, .Lriscv_frame_capture",
    "sd t0, 0(a0)",
    "sd sp, 8(a0)",
    "sd s0, 16(a0)",
    "sd s1, 24(a0)",
    "sd ra, 32(a0)",
    "ld t1, 0(sp)",
    "sd t1, 40(a0)",
    "ld t1, 8(sp)",
    "sd t1, 48(a0)",
    "ld t1, 16(sp)",
    "sd t1, 56(a0)",
    "ld t1, 24(sp)",
    "sd t1, 64(a0)",
    ".cfi_def_cfa sp, 32",
    "ld s1, 8(sp)",
    ".cfi_restore s1",
    "ld s0, 16(sp)",
    ".cfi_restore s0",
    "ld ra, 24(sp)",
    ".cfi_restore ra",
    "addi sp, sp, 32",
    ".cfi_def_cfa_offset 0",
    "ret",
    ".cfi_endproc",
    ".size riscv_frame_fixture, .-riscv_frame_fixture",
);

#[test]
fn unwinds_an_assembly_frame_through_the_loaded_eh_frame_hdr() {
    unsafe extern "C" {
        fn riscv_frame_fixture(output: *mut u64);
    }

    let mut capture = [0; 9];
    // SAFETY: The fixture writes nine u64s to the buffer and follows the psABI calling convention.
    unsafe { riscv_frame_fixture(capture.as_mut_ptr()) };
    let [pc, sp, s0, s1, ra, _padding, saved_s1, saved_s0, saved_ra] = capture;
    assert_eq!(s0, sp + 32);
    assert_eq!(saved_ra, ra);

    let mut registers = Registers([0; PC as usize + 1]);
    registers.0[PC as usize] = pc;
    registers.0[SP as usize] = sp;
    registers.0[RA as usize] = ra;
    registers.0[FP as usize] = s0;
    registers.0[9] = s1;
    let mut cursor = Cursor::new(&registers).unwrap();
    // The fixture's frame is dead now; unwind it from the copy taken at the capture point.
    let frame: Vec<u8> = capture[5..]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let stack = SliceMemory::new(sp, &frame);

    let row = row_at(cursor.lookup_ip()).unwrap();
    assert_eq!(row.cfa, CfaRule::RegisterOffset { reg: FP, offset: 0 });
    assert_eq!(row.return_addr_reg, RA);
    assert!(
        cursor
            .step_dwarf(&row, &LiveMemory, &stack, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), ra);
    assert_eq!(cursor.read_reg(SP, &stack, &registers).unwrap(), sp + 32);
    assert_eq!(cursor.read_reg(FP, &stack, &registers).unwrap(), saved_s0);
    assert_eq!(cursor.read_reg(9, &stack, &registers).unwrap(), saved_s1);
    assert_eq!(
        cursor.read_reg(RA, &stack, &registers),
        Err(UnwindError::BadReg)
    );
    // The caller is found from inside its call instruction.
    assert_eq!(cursor.lookup_ip(), ra - 1);
    row_at(cursor.lookup_ip()).unwrap();
}

/// Linux riscv64 `struct ucontext` (arch/riscv/include/uapi/asm/ucontext.h), whose `uc_mcontext`
/// is `struct sigcontext` (uapi/asm/sigcontext.h) starting with `user_regs_struct`
/// (uapi/asm/ptrace.h): pc, then x1–x31. The 16-byte alignment comes from the Q-extension state
/// in its floating-point union.
#[allow(dead_code)]
#[repr(C)]
struct UContext {
    uc_flags: u64,
    uc_link: *mut UContext,
    uc_stack: StackT,
    uc_sigmask: u64,
    unused: [u8; 1024 / 8 - 8],
    uc_mcontext: SigContext,
}

#[allow(dead_code)]
#[repr(C)]
struct StackT {
    ss_sp: *mut c_void,
    ss_flags: c_int,
    ss_size: usize,
}

#[allow(dead_code)]
#[repr(C, align(16))]
struct SigContext {
    sc_regs: [u64; 32],
    sc_fpregs: [u64; 66],
}

/// musl's `struct sigaction` (include/signal.h) with its 128-byte `sigset_t`.
#[repr(C)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: [u64; 16],
    sa_flags: c_int,
    sa_restorer: usize,
}

unsafe extern "C" {
    fn sigaction(signal: c_int, action: *const SigAction, old: *mut SigAction) -> c_int;
    fn riscv_signal_fixture(output: *mut u64);
    fn riscv_signal_handler();
}

// Linux include/uapi/asm-generic/signal.h and signal-defs.h.
const SIGUSR1: c_int = 10;
const SA_SIGINFO: c_int = 4;
const S2: u64 = 0x5252_5252_5252_5252;
const S3: u64 = 0x5353_5353_5353_5353;
const T6: u64 = 0x7f7f_7f7f_7f7f_7f7f;

// Loads distinct values into s2, s3 and t6, then sends itself SIGUSR1 with tkill(gettid(), ...)
// (__NR_gettid 178 and __NR_tkill 130, include/uapi/asm-generic/unistd.h). The signal is
// delivered when tkill returns, so the interrupted PC is the label after the ecall. Afterwards
// the fixture stores that label, its sp and its return address.
core::arch::global_asm!(
    ".text",
    ".globl riscv_signal_fixture",
    ".hidden riscv_signal_fixture",
    ".type riscv_signal_fixture, @function",
    "riscv_signal_fixture:",
    ".cfi_startproc",
    "addi sp, sp, -32",
    ".cfi_def_cfa_offset 32",
    "sd ra, 24(sp)",
    "sd s2, 16(sp)",
    "sd s3, 8(sp)",
    "sd s4, 0(sp)",
    ".cfi_offset ra, -8",
    ".cfi_offset s2, -16",
    ".cfi_offset s3, -24",
    ".cfi_offset s4, -32",
    "mv s4, a0",
    "li s2, {s2}",
    "li s3, {s3}",
    "li t6, {t6}",
    "li a7, 178",
    "ecall",
    "li a1, {signal}",
    "li a7, 130",
    "ecall",
    ".Lriscv_signal_return:",
    "lla t0, .Lriscv_signal_return",
    "sd t0, 0(s4)",
    "sd sp, 8(s4)",
    "ld t0, 24(sp)",
    "sd t0, 16(s4)",
    "ld s4, 0(sp)",
    ".cfi_restore s4",
    "ld s3, 8(sp)",
    ".cfi_restore s3",
    "ld s2, 16(sp)",
    ".cfi_restore s2",
    "ld ra, 24(sp)",
    ".cfi_restore ra",
    "addi sp, sp, 32",
    ".cfi_def_cfa_offset 0",
    "ret",
    ".cfi_endproc",
    ".size riscv_signal_fixture, .-riscv_signal_fixture",
    "",
    // The kernel enters the handler with a0–a2 = signal, siginfo, ucontext, ra = the sigreturn
    // trampoline and sp = the rt_sigframe. Pass ra and sp on as the fourth and fifth arguments.
    ".globl riscv_signal_handler",
    ".hidden riscv_signal_handler",
    ".type riscv_signal_handler, @function",
    "riscv_signal_handler:",
    "mv a3, ra",
    "mv a4, sp",
    "tail {record}",
    ".size riscv_signal_handler, .-riscv_signal_handler",
    s2 = const S2,
    s3 = const S3,
    t6 = const T6,
    signal = const SIGUSR1,
    record = sym record_signal,
);

/// x0–x31 as the cursor recovered them, then its PC.
static RECOVERED: [AtomicU64; 33] = [const { AtomicU64::new(0) }; 33];
/// `sc_regs` of the handler's ucontext: pc, then x1–x31.
static CONTEXT: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
static FACTS: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
const ENTRY_SP: usize = 0;
const INFO: usize = 1;
const UCONTEXT: usize = 2;
const TRAMPOLINE: usize = 3;
const STEPPED: usize = 4;
const LOOKUP_IP: usize = 5;
const CALLER_PC: usize = 6;
const CALLER_SP: usize = 7;
const HANDLED: usize = 8;

extern "C" fn record_signal(
    _signal: c_int,
    info: *mut c_void,
    ucontext: *mut UContext,
    restorer: u64,
    sp: u64,
) {
    let store = |slot: &AtomicU64, value: u64| slot.store(value, Ordering::Relaxed);
    store(&FACTS[HANDLED], 1);
    store(&FACTS[ENTRY_SP], sp);
    store(&FACTS[INFO], info as u64);
    store(&FACTS[UCONTEXT], ucontext as u64);
    // SAFETY: The kernel passes a pointer to the ucontext in the signal frame on this stack.
    let sc_regs = unsafe { (*ucontext).uc_mcontext.sc_regs };
    for (slot, value) in CONTEXT.iter().zip(sc_regs) {
        store(slot, value);
    }

    // Start where the handler returns to: the trampoline, with the stack pointer it will see.
    let mut registers = Registers([0; PC as usize + 1]);
    registers.0[PC as usize] = restorer;
    registers.0[SP as usize] = sp;
    let Ok(mut cursor) = Cursor::new(&registers) else {
        return;
    };
    store(
        &FACTS[TRAMPOLINE],
        cursor.is_linux_signal_trampoline(&LiveMemory).into(),
    );
    if cursor.step_linux_signal(&LiveMemory) != Ok(true) {
        return;
    }
    store(&FACTS[STEPPED], 1);
    store(&FACTS[LOOKUP_IP], cursor.lookup_ip());
    for (reg, slot) in (0..).zip(&RECOVERED[..32]) {
        store(
            slot,
            cursor
                .read_reg(reg, &LiveMemory, &registers)
                .unwrap_or(u64::MAX),
        );
    }
    store(&RECOVERED[32], cursor.pc());

    // The interrupted fixture frame is still live below the signal frame.
    let Ok(row) = row_at(cursor.lookup_ip()) else {
        return;
    };
    if cursor.step_dwarf(&row, &LiveMemory, &LiveMemory, &registers) == Ok(true) {
        store(&FACTS[CALLER_PC], cursor.pc());
        let sp = cursor.read_reg(SP, &LiveMemory, &registers);
        store(&FACTS[CALLER_SP], sp.unwrap_or(u64::MAX));
    }
}

#[test]
fn recovers_the_frame_a_signal_interrupted() {
    let load = |slot: &AtomicU64| slot.load(Ordering::Relaxed);
    assert_eq!(core::mem::offset_of!(UContext, uc_mcontext), 176);

    let action = SigAction {
        sa_sigaction: riscv_signal_handler as *const () as usize,
        sa_mask: [0; 16],
        sa_flags: SA_SIGINFO,
        sa_restorer: 0,
    };
    let mut old = SigAction {
        sa_sigaction: 0,
        sa_mask: [0; 16],
        sa_flags: 0,
        sa_restorer: 0,
    };
    let mut output = [0u64; 3];
    // SAFETY: Both actions are valid musl `struct sigaction`s, the handler is the assembly shim
    // above, and the fixture writes three u64s to the buffer.
    unsafe {
        assert_eq!(sigaction(SIGUSR1, &action, &mut old), 0);
        riscv_signal_fixture(output.as_mut_ptr());
        assert_eq!(sigaction(SIGUSR1, &old, core::ptr::null_mut()), 0);
    }
    let [resume_pc, fixture_sp, fixture_ra] = output;

    assert_eq!(load(&FACTS[HANDLED]), 1);
    // rt_sigframe at the handler's sp: the 128-byte siginfo, then the ucontext.
    let frame = load(&FACTS[ENTRY_SP]);
    assert_eq!(load(&FACTS[INFO]), frame);
    assert_eq!(load(&FACTS[UCONTEXT]), frame + 128);
    assert_eq!(load(&FACTS[TRAMPOLINE]), 1);
    assert_eq!(load(&FACTS[STEPPED]), 1);

    let recovered = |reg: usize| load(&RECOVERED[reg]);
    assert_eq!(recovered(32), resume_pc);
    assert_eq!(load(&FACTS[LOOKUP_IP]), resume_pc);
    assert_eq!(load(&CONTEXT[0]), resume_pc);
    assert_eq!(recovered(0), 0);
    assert_eq!(recovered(SP as usize), fixture_sp);
    assert_eq!(recovered(17), 130);
    assert_eq!(recovered(18), S2);
    assert_eq!(recovered(19), S3);
    assert_eq!(recovered(20), output.as_ptr() as u64);
    assert_eq!(recovered(31), T6);
    for (reg, saved) in CONTEXT.iter().enumerate().skip(1) {
        assert_eq!(recovered(reg), load(saved), "x{reg}");
    }

    // From the interrupted PC, used as-is, the fixture's CFI leads back to this test.
    assert_eq!(load(&FACTS[CALLER_PC]), fixture_ra);
    assert_eq!(load(&FACTS[CALLER_SP]), fixture_sp + 32);
}
