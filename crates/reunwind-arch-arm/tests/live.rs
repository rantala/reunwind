// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Unwinds live frames of this test binary through its loaded `.ARM.exidx`, and live signal
//! frames built by the kernel (or by qemu-user, which emulates it).

#![cfg(test)]
#![cfg(all(target_arch = "arm", target_os = "linux"))]

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicPtr, Ordering};
use std::hint::black_box;

use reunwind_arch_arm::ehabi::IndexTable;
use reunwind_arch_arm::{Cursor, LR, PC, SP};
use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::RegisterReader;
use reunwind_elf::PT_ARM_EXIDX;
use reunwind_os::mem_validate;
use reunwind_os::phdr::find_segment_for_ip;

/// Memory of this process, read without faulting.
struct LocalMemory;

impl LocalMemory {
    fn read<const N: usize>(addr: u64) -> Result<[u8; N], UnwindError> {
        let mut bytes = [0; N];
        mem_validate::read(addr, &mut bytes)
            .then_some(bytes)
            .ok_or(UnwindError::Invalid)
    }
}

impl MemoryAccess for LocalMemory {
    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        Self::read(addr).map(u8::from_le_bytes)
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

struct Registers([u64; PC as usize + 1]);

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

/// The `.ARM.exidx` table of the object containing `ip`, from its `PT_ARM_EXIDX` segment.
fn exidx(ip: u64) -> IndexTable {
    let segment = find_segment_for_ip(ip, PT_ARM_EXIDX).expect("PT_ARM_EXIDX");
    IndexTable {
        addr: segment.vaddr,
        len: segment.memsz,
    }
}

fn address(function: *const ()) -> u64 {
    function as usize as u64 & !1
}

/// Start of the `.ARM.exidx` entry that covers a function. A linker may merge the entries of
/// adjacent functions with equal unwinding instructions, as LLD does, so this can be the start
/// of an earlier function.
fn entry(function: fn(&mut Fixture)) -> Result<u64, UnwindError> {
    let start = address(function as *const ());
    exidx(start)
        .lookup(&LocalMemory, start)
        .map(|entry| entry.start_ip)
}

// Rust -> `arm_unwind_outer` (Arm state) -> `thumb_unwind_inner` (Thumb state) -> callback,
// with the unwinding directives of GNU as and LLVM (`.fnstart`, `.save`, `.setfp`, `.pad`,
// `.fnend`) building the `.ARM.exidx` entries. Each function records its registers in the
// `Fixture` at r0 before calling on, keeping SP 8-byte aligned at the calls (AAPCS32 §6.2.1.2).
core::arch::global_asm!(
    ".syntax unified",
    ".text",
    ".arm",
    ".p2align 2",
    ".globl arm_unwind_outer",
    ".hidden arm_unwind_outer",
    ".type arm_unwind_outer, %function",
    "arm_unwind_outer:",
    ".fnstart",
    "str sp, [r0, #28]",
    "str lr, [r0, #32]",
    "push {{r4-r7, r11, lr}}",
    ".save {{r4-r7, r11, lr}}",
    "add r11, sp, #16",
    ".setfp r11, sp, #16",
    "sub sp, sp, #8",
    ".pad #8",
    "mov r4, #0x14",
    "mov r5, #0x15",
    "mov r6, #0x16",
    "adr r2, .Larm_unwind_outer_return",
    "str r2, [r0, #16]",
    "str sp, [r0, #20]",
    "str r11, [r0, #24]",
    "bl thumb_unwind_inner",
    ".Larm_unwind_outer_return:",
    "sub sp, r11, #16",
    "pop {{r4-r7, r11, pc}}",
    ".fnend",
    ".size arm_unwind_outer, .-arm_unwind_outer",
    ".thumb",
    ".p2align 2",
    ".globl thumb_unwind_inner",
    ".hidden thumb_unwind_inner",
    ".type thumb_unwind_inner, %function",
    ".thumb_func",
    "thumb_unwind_inner:",
    ".fnstart",
    "push {{r4-r7, lr}}",
    ".save {{r4-r7, lr}}",
    "add r7, sp, #12",
    ".setfp r7, sp, #12",
    "sub sp, #20",
    ".pad #20",
    "movs r4, #0x24",
    "movs r5, #0x25",
    "movs r6, #0x26",
    ".Lthumb_unwind_inner_capture:",
    "adr.w r2, .Lthumb_unwind_inner_capture",
    "str r2, [r0]",
    "mov r2, sp",
    "str r2, [r0, #4]",
    "str r7, [r0, #8]",
    "str.w lr, [r0, #12]",
    "str.w r11, [r0, #36]",
    "blx r1",
    "sub.w r4, r7, #12",
    "mov sp, r4",
    "pop {{r4-r7, pc}}",
    ".fnend",
    ".size thumb_unwind_inner, .-thumb_unwind_inner",
    ".arm",
);

/// Registers recorded by the assembly fixture, and the frames the callback unwound.
#[repr(C)]
#[derive(Default)]
struct Fixture {
    inner_pc: u32,
    inner_sp: u32,
    inner_r7: u32,
    inner_lr: u32,
    outer_return: u32,
    outer_sp: u32,
    outer_r11: u32,
    entry_sp: u32,
    entry_lr: u32,
    inner_r11: u32,
    frames: Vec<Frame>,
}

#[derive(Debug)]
struct Frame {
    pc: u64,
    regs: [Result<u64, UnwindError>; PC as usize + 1],
    /// Start of the function whose `.ARM.exidx` entry covers the frame.
    function: Result<u64, UnwindError>,
    step: Result<bool, UnwindError>,
}

unsafe extern "C" {
    fn arm_unwind_outer(fixture: *mut c_void, callback: extern "C" fn(&mut Fixture));
    fn thumb_unwind_inner();
}

/// Unwinds from the Thumb activation the fixture recorded, while its frames are live.
extern "C" fn unwind_from_inner(fixture: &mut Fixture) {
    let mut regs = [0; PC as usize + 1];
    regs[4..7].copy_from_slice(&[0x24, 0x25, 0x26]);
    regs[7] = fixture.inner_r7.into();
    regs[11] = fixture.inner_r11.into();
    regs[SP as usize] = fixture.inner_sp.into();
    regs[LR as usize] = fixture.inner_lr.into();
    regs[PC as usize] = u64::from(fixture.inner_pc) | 1;
    let registers = Registers(regs);
    let Ok(mut cursor) = Cursor::new(&registers) else {
        return;
    };
    let table = exidx(cursor.lookup_ip());
    for _ in 0..5 {
        let function = table
            .lookup(&LocalMemory, cursor.lookup_ip())
            .map(|entry| entry.start_ip);
        let regs =
            core::array::from_fn(|reg| cursor.read_reg(reg as u64, &LocalMemory, &registers));
        let pc = cursor.pc();
        let step = cursor.step_ehabi(&table, &LocalMemory, &LocalMemory, &registers);
        fixture.frames.push(Frame {
            pc,
            regs,
            function,
            step,
        });
        if step != Ok(true) {
            break;
        }
    }
}

/// Calls the fixture and continues after it with code that can panic, so that the function
/// has unwinding instructions rather than `EXIDX_CANTUNWIND`.
#[inline(never)]
fn chain_middle(fixture: &mut Fixture) {
    // SAFETY: The fixture only writes the leading `u32` fields of `fixture` and preserves the
    // AAPCS32 callee-saved registers; the callback receives the same pointer.
    unsafe { arm_unwind_outer((fixture as *mut Fixture).cast(), unwind_from_inner) };
    assert_ne!(black_box(fixture.inner_pc), 0);
}

#[inline(never)]
fn chain_top(fixture: &mut Fixture) {
    chain_middle(black_box(&mut *fixture));
    assert!(!black_box(&fixture.frames).is_empty());
}

// The test function itself may be inlined into the closure of the test harness.
#[inline(never)]
fn chain_root(fixture: &mut Fixture) {
    chain_top(black_box(&mut *fixture));
    assert_ne!(black_box(fixture.entry_sp), 0);
}

#[test]
fn ehabi_unwinds_assembly_and_rust_frames() {
    let mut fixture = Fixture::default();
    chain_root(&mut fixture);
    let frames = &fixture.frames;
    assert_eq!(frames.len(), 5, "{frames:#x?}");
    let reg = |frame: &Frame, reg: u64| frame.regs[reg as usize];

    // The Thumb activation.
    let inner = &frames[0];
    assert_eq!(inner.pc, u64::from(fixture.inner_pc) | 1);
    assert_eq!(inner.function, Ok(address(thumb_unwind_inner as *const ())));
    assert_eq!(inner.step, Ok(true));

    // `.setfp r7` and `.save {r4-r7, lr}` restore the Arm caller and its r4-r6.
    let outer = &frames[1];
    assert_eq!(outer.pc, u64::from(fixture.outer_return));
    assert_eq!(outer.pc & 1, 0);
    assert_eq!(outer.function, Ok(address(arm_unwind_outer as *const ())));
    assert_eq!(reg(outer, SP), Ok(fixture.outer_sp.into()));
    assert_eq!(reg(outer, 4), Ok(0x14));
    assert_eq!(reg(outer, 5), Ok(0x15));
    assert_eq!(reg(outer, 6), Ok(0x16));
    assert_eq!(reg(outer, 11), Ok(fixture.outer_r11.into()));
    assert_eq!(reg(outer, 0), Err(UnwindError::BadReg));
    assert_eq!(outer.step, Ok(true));

    // `.setfp r11` and `.save {r4-r7, r11, lr}` restore the Rust caller.
    let middle = &frames[2];
    assert_eq!(middle.pc, u64::from(fixture.entry_lr));
    assert_eq!(reg(middle, SP), Ok(fixture.entry_sp.into()));
    assert_eq!(middle.function, entry(chain_middle));
    assert_eq!(middle.step, Ok(true));
    assert_eq!(frames[3].function, entry(chain_top));
    assert_eq!(frames[3].step, Ok(true));
    assert_eq!(frames[4].function, entry(chain_root));

    // The three functions can share an index entry, so tell the callers apart by PC and SP.
    let starts = [chain_middle, chain_top, chain_root]
        .map(|function: fn(&mut Fixture)| address(function as *const ()));
    for (frame, start) in frames[2..].iter().zip(starts) {
        let nearest = starts.into_iter().filter(|&start| start < frame.pc).max();
        assert_eq!(nearest, Some(start), "{frames:#x?}");
    }
    assert!(
        frames[2..]
            .windows(2)
            .all(|pair| reg(&pair[0], SP).unwrap() < reg(&pair[1], SP).unwrap()),
        "{frames:#x?}"
    );
}

// A function that raises a signal at itself with known register values (EABI syscalls take
// the number in r7: getpid 20, gettid 224, tgkill 268), and a signal handler entry that passes
// the SP and r14 it was entered with, which the restorer will run with, to the Rust handler.
core::arch::global_asm!(
    ".syntax unified",
    ".text",
    ".arm",
    ".p2align 2",
    ".globl arm_signal_fixture",
    ".hidden arm_signal_fixture",
    ".type arm_signal_fixture, %function",
    "arm_signal_fixture:",
    ".fnstart",
    "push {{r4-r11, lr}}",
    ".save {{r4-r11, lr}}",
    "sub sp, sp, #4",
    ".pad #4",
    "mov r12, r0",
    "mov r3, r1",
    "mov r4, #0x44",
    "mov r5, #0x55",
    "mov r6, #0x66",
    "mov r8, #0x88",
    "mov r9, #0x99",
    "mov r10, #0xaa",
    "mov r11, #0xbb",
    "str sp, [r12]",
    "adr r0, .Larm_signal_fixture_resume",
    "str r0, [r12, #4]",
    "str lr, [r12, #8]",
    "mov r7, #20",
    "svc #0",
    "mov r2, r0",
    "mov r7, #224",
    "svc #0",
    "mov r1, r0",
    "mov r0, r2",
    "mov r2, r3",
    "mov r7, #268",
    "svc #0",
    ".Larm_signal_fixture_resume:",
    "add sp, sp, #4",
    "pop {{r4-r11, pc}}",
    ".fnend",
    ".size arm_signal_fixture, .-arm_signal_fixture",
    ".p2align 2",
    ".globl arm_signal_entry",
    ".hidden arm_signal_entry",
    ".type arm_signal_entry, %function",
    "arm_signal_entry:",
    "push {{r3, lr}}",
    "add r3, sp, #8",
    "str r3, [sp]",
    "mov r3, sp",
    "bl reunwind_arm_signal_handler",
    "pop {{r3, pc}}",
    ".size arm_signal_entry, .-arm_signal_entry",
);

// musl arch/arm/bits/signal.h and include/signal.h.
const SIGUSR1: c_int = 10;
const SIGUSR2: c_int = 12;
const SA_SIGINFO: c_int = 4;

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u32; 32],
    flags: c_int,
    restorer: usize,
}

/// `mcontext_t` (`struct sigcontext`) of musl's arch/arm/bits/signal.h.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MContext {
    trap_no: u32,
    error_code: u32,
    oldmask: u32,
    regs: [u32; 16],
    cpsr: u32,
    fault_address: u32,
}

/// The leading members of musl's `ucontext_t`.
#[repr(C)]
struct UContext {
    flags: u32,
    link: u32,
    stack: [u32; 3],
    mcontext: MContext,
}

unsafe extern "C" {
    fn sigaction(sig: c_int, act: *const SigAction, old: *mut SigAction) -> c_int;
    fn arm_signal_fixture(record: *mut c_void, sig: c_int);
    fn arm_signal_entry();
}

/// What `arm_signal_fixture` recorded and what the handler unwound.
#[repr(C)]
struct SignalRecord {
    sp: u32,
    resume: u32,
    lr: u32,
    table: IndexTable,
    trampoline: bool,
    step: Result<bool, UnwindError>,
    pc: u64,
    regs: [Result<u64, UnwindError>; PC as usize + 1],
    mcontext: Option<MContext>,
    caller_step: Result<bool, UnwindError>,
    caller_pc: u64,
    caller_sp: Result<u64, UnwindError>,
}

static SIGNAL: AtomicPtr<SignalRecord> = AtomicPtr::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
extern "C" fn reunwind_arm_signal_handler(
    sig: c_int,
    _info: *mut c_void,
    context: *const UContext,
    entry: *const [u32; 2],
) {
    let record = SIGNAL.load(Ordering::Acquire);
    if record.is_null() {
        return;
    }
    // SAFETY: The test publishes a live `SignalRecord` before raising the signal at its own
    // thread and only reads it after the fixture returns.
    let record = unsafe { &mut *record };
    // SAFETY: `arm_signal_entry` passes a pointer to the two words it stored on its stack.
    let [sp, lr] = unsafe { *entry };
    let mut regs = [0; PC as usize + 1];
    regs[SP as usize] = sp.into();
    regs[PC as usize] = lr.into();
    let registers = Registers(regs);
    let Ok(mut cursor) = Cursor::new(&registers) else {
        return;
    };
    record.trampoline = cursor.is_signal_trampoline(&LocalMemory);
    record.step = cursor.step_signal(&LocalMemory);
    record.pc = cursor.pc();
    record.regs = core::array::from_fn(|reg| cursor.read_reg(reg as u64, &LocalMemory, &registers));
    if sig == SIGUSR1 {
        // SAFETY: An `SA_SIGINFO` handler receives the kernel's `ucontext_t` in r2.
        record.mcontext = Some(unsafe { (*context).mcontext });
    }
    record.caller_step = cursor.step_ehabi(&record.table, &LocalMemory, &LocalMemory, &registers);
    record.caller_pc = cursor.pc();
    record.caller_sp = cursor.read_reg(SP, &LocalMemory, &registers);
}

fn set_handler(sig: c_int, handler: usize, flags: c_int) {
    let action = SigAction {
        handler,
        mask: [0; 32],
        flags,
        restorer: 0,
    };
    // SAFETY: `action` is a valid musl `struct sigaction`; the old action is not requested.
    let result = unsafe { sigaction(sig, &action, core::ptr::null_mut()) };
    assert_eq!(result, 0);
}

#[test]
fn signal_frames_unwind_to_the_interrupted_code() {
    // SIGUSR1 gets an `rt_sigframe` and musl's `__restore_rt`, SIGUSR2 a `sigframe` and
    // `__restore`.
    for (sig, flags) in [(SIGUSR1, SA_SIGINFO), (SIGUSR2, 0)] {
        let mut record = SignalRecord {
            sp: 0,
            resume: 0,
            lr: 0,
            table: exidx(arm_signal_fixture as *const () as usize as u64),
            trampoline: false,
            step: Err(UnwindError::Unspecified),
            pc: 0,
            regs: [Err(UnwindError::Unspecified); PC as usize + 1],
            mcontext: None,
            caller_step: Err(UnwindError::Unspecified),
            caller_pc: 0,
            caller_sp: Err(UnwindError::Unspecified),
        };
        set_handler(sig, arm_signal_entry as *const () as usize, flags);
        let pointer = &raw mut record;
        SIGNAL.store(pointer, Ordering::Release);
        // SAFETY: The fixture writes the first three words of `record`, raises `sig` at this
        // thread, and returns with the AAPCS32 callee-saved registers preserved.
        unsafe { arm_signal_fixture(pointer.cast(), sig) };
        SIGNAL.store(core::ptr::null_mut(), Ordering::Release);
        set_handler(sig, 0, 0);

        assert!(record.trampoline, "signal {sig}");
        assert_eq!(record.step, Ok(true));
        let resume = u64::from(record.resume);
        // The fixture runs in Arm state.
        assert_eq!(record.pc, resume);
        let reg = |reg: u64| record.regs[reg as usize];
        assert_eq!(reg(PC), Ok(resume));
        assert_eq!(reg(SP), Ok(record.sp.into()));
        assert_eq!(reg(LR), Ok(record.lr.into()));
        let known = [
            (0, 0),
            (2, sig as u64),
            (3, sig as u64),
            (4, 0x44),
            (5, 0x55),
            (6, 0x66),
            (7, 268),
            (8, 0x88),
            (9, 0x99),
            (10, 0xaa),
            (11, 0xbb),
            (12, &raw const record as usize as u64),
        ];
        for (number, value) in known {
            assert_eq!(reg(number), Ok(value), "signal {sig} r{number}");
        }
        if sig == SIGUSR1 {
            let mcontext = record.mcontext.expect("ucontext");
            for (number, value) in mcontext.regs.iter().enumerate() {
                assert_eq!(
                    reg(number as u64),
                    Ok((*value).into()),
                    "ucontext r{number}"
                );
            }
            assert_eq!(mcontext.cpsr & (1 << 5), 0);
        }

        // The interrupted frame continues through the fixture's `.ARM.exidx` entry.
        assert_eq!(record.caller_step, Ok(true));
        assert_eq!(record.caller_pc, u64::from(record.lr));
        assert_eq!(record.caller_sp, Ok(u64::from(record.sp) + 4 + 9 * 4));
    }
}
