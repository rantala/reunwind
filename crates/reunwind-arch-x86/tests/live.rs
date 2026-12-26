// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Unwinding real i386 frames: assembled CFI found through the loaded `.eh_frame_hdr`, and the
//! signal frames that the kernel (or qemu-user) builds.

#![cfg(all(target_arch = "x86", target_os = "linux"))]

use core::ffi::c_int;
use core::sync::atomic::{AtomicU32, Ordering};

use reunwind_arch_x86::{Cursor, EAX, EBP, EBX, ECX, EDI, EDX, EIP, ESI, ESP, NUM_REGS};
use reunwind_core::{MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::{
    PointerBases, RegisterLocation, RegisterReader, TableFormat, evaluate_cfi, parse_fde,
    search_unwind_table,
};
use reunwind_os_linux::mem_validate;
use reunwind_os_linux::phdr::find_eh_frame_hdr_for_ip;

/// This process's memory, read without faulting.
struct LocalMemory;

impl LocalMemory {
    fn read<const N: usize>(addr: u64) -> Result<[u8; N], UnwindError> {
        let mut bytes = [0; N];
        if mem_validate::read(addr, &mut bytes) {
            Ok(bytes)
        } else {
            Err(UnwindError::Invalid)
        }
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
        if mem_validate::read(addr, buf) {
            Ok(())
        } else {
            Err(UnwindError::Invalid)
        }
    }
}

/// A capture of %eip and %esp, and optionally more registers; the rest are unknown.
struct Registers([Option<u64>; NUM_REGS]);

impl Registers {
    fn new(pc: u32, sp: u32) -> Self {
        let mut regs = [None; NUM_REGS];
        regs[EIP as usize] = Some(u64::from(pc));
        regs[ESP as usize] = Some(u64::from(sp));
        Self(regs)
    }
}

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0
            .get(reg as usize)
            .copied()
            .flatten()
            .ok_or(UnwindError::BadReg)
    }
}

// i386 psABI v1.2 §2.2.2 Table 2.2 frame with %ebp as frame pointer, and a saved %ebx, described
// by CFI (DWARF 5 §6.4.2). The fixture stores, at the capture point: [0] its PC, [1] %esp,
// [2] %ebp, [3] %ebx, then the stack slots [4] saved %ebx, [5] saved %ebp, [6] return address.
core::arch::global_asm!(
    ".text",
    ".globl x86_cfi_fixture",
    ".hidden x86_cfi_fixture",
    ".type x86_cfi_fixture, @function",
    "x86_cfi_fixture:",
    ".cfi_startproc",
    "push %ebp",
    ".cfi_def_cfa_offset 8",
    ".cfi_offset %ebp, -8",
    "mov %esp, %ebp",
    ".cfi_def_cfa_register %ebp",
    "push %ebx",
    ".cfi_offset %ebx, -12",
    "mov $0x5eb05eb0, %ebx",
    "mov 8(%ebp), %eax",
    "call .Lx86_cfi_get_pc",
    ".Lx86_cfi_capture:",
    "mov %ecx, 0(%eax)",
    "mov %esp, 4(%eax)",
    "mov %ebp, 8(%eax)",
    "mov %ebx, 12(%eax)",
    "mov -4(%ebp), %ecx",
    "mov %ecx, 16(%eax)",
    "mov 0(%ebp), %ecx",
    "mov %ecx, 20(%eax)",
    "mov 4(%ebp), %ecx",
    "mov %ecx, 24(%eax)",
    "pop %ebx",
    ".cfi_restore %ebx",
    "pop %ebp",
    ".cfi_def_cfa %esp, 4",
    ".cfi_restore %ebp",
    "ret",
    // Loads its return address, the capture point, into %ecx.
    ".Lx86_cfi_get_pc:",
    "mov (%esp), %ecx",
    "ret",
    ".cfi_endproc",
    ".size x86_cfi_fixture, .-x86_cfi_fixture",
    options(att_syntax),
);

unsafe extern "C" {
    fn x86_cfi_fixture(output: *mut u32);
}

#[test]
fn unwinds_an_assembled_frame_through_the_loaded_eh_frame_hdr() {
    let mut capture = [0u32; 7];
    // SAFETY: The fixture writes seven u32s to the buffer and preserves the cdecl
    // callee-saved registers (i386 psABI v1.2 §2.2.1).
    unsafe { x86_cfi_fixture(capture.as_mut_ptr()) };
    let [pc, sp, ebp, ebx, saved_ebx, saved_ebp, ra] = capture;
    assert_eq!(sp, ebp - 4);
    assert_eq!(ebx, 0x5eb0_5eb0);

    let mut registers = Registers::new(pc, sp);
    registers.0[EBP as usize] = Some(u64::from(ebp));
    registers.0[EBX as usize] = Some(u64::from(ebx));
    let mut cursor = Cursor::new(&registers).unwrap();
    // The fixture's frame is gone; unwind a snapshot of its slots instead.
    let slots: Vec<u8> = [saved_ebx, saved_ebp, ra]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let stack = SliceMemory::new(u64::from(sp), &slots);

    // The unwind tables as loaded: segbase-relative sdata4 search table entries and
    // 4-byte pointers (LSB Core 5.0 §10.6.2, §10.5.1).
    let header = find_eh_frame_hdr_for_ip(cursor.lookup_ip()).unwrap();
    assert!(!header.is_64bit_table);
    let fde = search_unwind_table(
        &LocalMemory,
        header.table_data,
        header.fde_count,
        header.segbase,
        TableFormat::Sdata4Segbase,
        cursor.lookup_ip(),
    )
    .unwrap();
    let mut bases = PointerBases::new_64(Some(header.segbase));
    bases.addr_size = 4;
    let fde = parse_fde(&LocalMemory, fde, None, &bases).unwrap();
    assert!(fde.start_ip <= cursor.lookup_ip() && cursor.lookup_ip() < fde.end_ip);
    let row = evaluate_cfi(&LocalMemory, &fde, cursor.lookup_ip(), &bases).unwrap();
    assert_eq!((row.return_addr_reg, row.addr_size), (EIP, 4));

    let mut by_ebp = cursor.clone();
    assert!(
        cursor
            .step_dwarf(&row, &LocalMemory, &stack, &registers)
            .unwrap()
    );
    assert_eq!(cursor.pc(), u64::from(ra));
    assert_eq!(cursor.lookup_ip(), u64::from(ra) - 1);
    assert_eq!(
        cursor.read_reg(ESP, &stack, &registers).unwrap(),
        u64::from(ebp) + 8
    );
    assert_eq!(
        cursor.read_reg(EBP, &stack, &registers).unwrap(),
        u64::from(saved_ebp)
    );
    assert_eq!(
        cursor.read_reg(EBX, &stack, &registers).unwrap(),
        u64::from(saved_ebx)
    );

    // The frame-pointer walk reaches the same caller.
    assert!(by_ebp.step_frame_pointer(&stack, &registers).unwrap());
    assert_eq!(by_ebp.pc(), u64::from(ra));
    assert_eq!(
        by_ebp.read_reg(ESP, &stack, &registers).unwrap(),
        u64::from(ebp) + 8
    );
    assert_eq!(
        by_ebp.read_reg(EBP, &stack, &registers).unwrap(),
        u64::from(saved_ebp)
    );
}

/// Linux i386 `SIGUSR1` and `SA_SIGINFO` (arch/x86/include/uapi/asm/signal.h).
const SIGUSR1: c_int = 10;
const SA_SIGINFO: c_int = 4;

/// `struct sigaction` of musl (include/signal.h) and glibc (bits/sigaction.h) on i386: the
/// handler, a 128-byte `sigset_t`, the flags, and the restorer.
#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u32; 32],
    flags: c_int,
    restorer: usize,
}

unsafe extern "C" {
    fn sigaction(sig: c_int, act: *const SigAction, old: *mut SigAction) -> c_int;
    fn x86_signal_fixture(output: *mut u32, sig: c_int);
    fn x86_signal_handler();
}

// Sends `sig` to the calling thread with tgkill(2) through `int $0x80` with known values in
// every register. The kernel delivers the signal on return from the system call, so the
// handler interrupts the instruction after `int $0x80` with %eax = 0 (the result), %ebx = the
// TGID, %ecx = the TID, %edx = `sig`, and %esi, %edi, %ebp set below. Stores [0] that
// instruction's address, [1] %esp there, [2] the TGID, [3] the TID. System call numbers are from
// Linux arch/x86/entry/syscalls/syscall_32.tbl: getpid 20, gettid 224, tgkill 270.
core::arch::global_asm!(
    ".text",
    ".globl x86_signal_fixture",
    ".hidden x86_signal_fixture",
    ".type x86_signal_fixture, @function",
    "x86_signal_fixture:",
    "push %ebp",
    "push %ebx",
    "push %esi",
    "push %edi",
    "mov 20(%esp), %esi",
    "call .Lx86_signal_get_pc",
    ".Lx86_signal_pc:",
    "lea (.Lx86_signal_interrupted - .Lx86_signal_pc)(%ecx), %ecx",
    "mov %ecx, 0(%esi)",
    "mov %esp, 4(%esi)",
    "mov $20, %eax",
    "int $0x80",
    "mov %eax, %ebx",
    "mov %ebx, 8(%esi)",
    "mov $224, %eax",
    "int $0x80",
    "mov %eax, %ecx",
    "mov %ecx, 12(%esi)",
    "mov 24(%esp), %edx",
    "mov $0x51515151, %esi",
    "mov $0xd1d1d1d1, %edi",
    "mov $0xb9b9b9b9, %ebp",
    "mov $270, %eax",
    "int $0x80",
    ".Lx86_signal_interrupted:",
    "pop %edi",
    "pop %esi",
    "pop %ebx",
    "pop %ebp",
    "ret",
    ".Lx86_signal_get_pc:",
    "mov (%esp), %ecx",
    "ret",
    ".size x86_signal_fixture, .-x86_signal_fixture",
    // The handler returns to the restorer in `pretcode`, which pops it (Linux
    // arch/x86/include/asm/sigframe.h), so the restorer runs with %esp 4 above the handler's
    // entry %esp. Pass the restorer, that %esp, and the third handler argument (the ucontext
    // with SA_SIGINFO) to x86_signal_record on a 16-byte aligned stack (i386 psABI v1.2 §2.2.2).
    ".globl x86_signal_handler",
    ".hidden x86_signal_handler",
    ".type x86_signal_handler, @function",
    "x86_signal_handler:",
    "push %ebp",
    "mov %esp, %ebp",
    "and $-16, %esp",
    "sub $4, %esp",
    "push 16(%ebp)",
    "lea 8(%ebp), %eax",
    "push %eax",
    "push 4(%ebp)",
    "call x86_signal_record",
    "leave",
    "ret",
    ".size x86_signal_handler, .-x86_signal_handler",
    options(att_syntax),
);

/// What the handler found: whether it recognized the restorer, the step result (1 stepped,
/// 2 ended, 3 failed), the address of the recovered sigcontext, the third handler argument, and
/// the recovered registers in DWARF order.
static RECORD: [AtomicU32; 5 + NUM_REGS] = [const { AtomicU32::new(0) }; 5 + NUM_REGS];
const TRAMPOLINE: usize = 0;
const STEP: usize = 1;
const SIGCONTEXT: usize = 2;
const UCONTEXT: usize = 3;
const READ_FAILED: usize = 4;
const REGS: usize = 5;

/// Offset of %eax in `struct sigcontext_32` (Linux arch/x86/include/uapi/asm/sigcontext.h).
const SC_EAX: u64 = 44;
/// Offset of `uc_mcontext` in the i386 ucontext (Linux arch/x86/include/asm/ia32.h).
const UC_MCONTEXT: u32 = 20;

/// Steps out of the signal frame from the restorer, as an unwinder sampling there would.
/// Async-signal-safe: no allocation, locks, or panics.
#[unsafe(no_mangle)]
extern "C" fn x86_signal_record(restorer: u32, sp: u32, ucontext: u32) {
    let registers = Registers::new(restorer, sp);
    let Ok(mut cursor) = Cursor::new(&registers) else {
        return;
    };
    let trampoline = cursor.is_linux_signal_trampoline(&LocalMemory);
    RECORD[TRAMPOLINE].store(u32::from(trampoline), Ordering::SeqCst);
    let step = match cursor.step_linux_signal(&LocalMemory) {
        Ok(true) => 1,
        Ok(false) => 2,
        Err(_) => 3,
    };
    RECORD[STEP].store(step, Ordering::SeqCst);
    if let RegisterLocation::Mem(eax) = cursor.location(EAX) {
        RECORD[SIGCONTEXT].store(eax.wrapping_sub(SC_EAX) as u32, Ordering::SeqCst);
    }
    RECORD[UCONTEXT].store(ucontext, Ordering::SeqCst);
    for reg in 0..NUM_REGS as u64 {
        match cursor.read_reg(reg, &LocalMemory, &registers) {
            Ok(value) => RECORD[REGS + reg as usize].store(value as u32, Ordering::SeqCst),
            Err(_) => {
                RECORD[READ_FAILED].fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

fn raise_in_fixture(flags: c_int) -> [u32; 4] {
    for slot in &RECORD {
        slot.store(0, Ordering::SeqCst);
    }
    let action = SigAction {
        handler: x86_signal_handler as *const () as usize,
        mask: [0; 32],
        flags,
        restorer: 0,
    };
    let mut old = SigAction {
        handler: 0,
        mask: [0; 32],
        flags: 0,
        restorer: 0,
    };
    let mut output = [0u32; 4];
    // SAFETY: Both actions are valid `struct sigaction`s; the handler only calls the
    // async-signal-safe recorder. The fixture writes four u32s to the buffer and preserves the
    // callee-saved registers. The previous action is restored afterwards.
    unsafe {
        assert_eq!(sigaction(SIGUSR1, &action, &mut old), 0);
        x86_signal_fixture(output.as_mut_ptr(), SIGUSR1);
        assert_eq!(sigaction(SIGUSR1, &old, core::ptr::null_mut()), 0);
    }
    output
}

fn recorded(index: usize) -> u32 {
    RECORD[index].load(Ordering::SeqCst)
}

/// The libc restorers return through `sigreturn` without `SA_SIGINFO` and `rt_sigreturn` with
/// it (musl src/signal/sigaction.c; glibc uses the vDSO's equivalents), and the kernel builds
/// `struct sigframe_ia32` or `struct rt_sigframe_ia32` to match.
#[test]
fn steps_out_of_live_signal_frames() {
    for flags in [0, SA_SIGINFO] {
        let [eip, esp, tgid, tid] = raise_in_fixture(flags);
        assert_eq!(tgid, std::process::id());
        assert_eq!(recorded(TRAMPOLINE), 1, "flags {flags}");
        assert_eq!(recorded(STEP), 1, "flags {flags}");
        assert_eq!(recorded(READ_FAILED), 0, "flags {flags}");
        let expected = [
            (EAX, 0),
            (ECX, tid),
            (EDX, SIGUSR1 as u32),
            (EBX, tgid),
            (ESP, esp),
            (EBP, 0xb9b9_b9b9),
            (ESI, 0x5151_5151),
            (EDI, 0xd1d1_d1d1),
            (EIP, eip),
        ];
        for (reg, value) in expected {
            assert_eq!(
                recorded(REGS + reg as usize),
                value,
                "flags {flags} reg {reg}"
            );
        }
        if flags == SA_SIGINFO {
            // The sigcontext found from the restorer's %esp is the handler's ucontext's.
            assert_eq!(recorded(SIGCONTEXT), recorded(UCONTEXT) + UC_MCONTEXT);
        }
    }
}
