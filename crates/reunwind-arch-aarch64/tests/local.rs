// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]
#![cfg(all(target_arch = "aarch64", target_os = "linux", target_endian = "little"))]

use core::ffi::c_void;

use reunwind_arch_aarch64::{
    CfaRule, CfiRegState, LR, PSTATE, RegRule, RegisterLocation, SP, VG, local::LocalCursor,
};
use reunwind_core::UnwindError;

#[repr(C, align(16))]
struct Context([u8; 992]); // libunwind-aarch64.h: compact Linux unw_tdep_context_t.

#[derive(Default)]
struct Observation {
    expected: [u64; 3],
    observed: Option<Result<[u64; 3], UnwindError>>,
}

type Inspect = extern "C" fn(*const c_void, *mut c_void, u64, u64, u64);

unsafe extern "C" {
    fn local_walk_fixture(context: *mut c_void, result: *mut c_void, inspect: Inspect);
    fn local_leaf_without_cfi();
    fn local_leaf_with_stack_changing_backedge();
    fn local_leaf_with_simd_post_index();
}

// AAPCS64 §6.4.5–6.4.6 and AADWARF64 §4.4: keep a saved FP and signed LR on the stack
// but leave the live FP zero, so reaching the caller requires the linked DWARF FDE.
// The compact Linux context places x29, x30, SP and PC at offsets 416 through 440
// (libunwind-aarch64.h and Linux arm64 uapi/asm/{ucontext,sigcontext}.h).
core::arch::global_asm!(
    ".text",
    ".globl local_walk_fixture",
    ".hidden local_walk_fixture",
    ".type local_walk_fixture, %function",
    "local_walk_fixture:",
    ".cfi_startproc",
    "mov x3, x30",
    "hint #25",
    ".cfi_negate_ra_state",
    "stp x29, x30, [sp, #-16]!",
    ".cfi_def_cfa_offset 16",
    ".cfi_offset x29, -16",
    ".cfi_offset x30, -8",
    "mov x29, xzr",
    "mov x9, x2",
    "mov x10, sp",
    "adr x2, 1f",
    "str x29, [x0, #416]",
    "stp x30, x10, [x0, #424]",
    "str x2, [x0, #440]",
    "add x4, sp, #16",
    "1: blr x9",
    "ldp x29, x30, [sp], #16",
    ".cfi_def_cfa_offset 0",
    ".cfi_restore x29",
    ".cfi_restore x30",
    "hint #29",
    ".cfi_negate_ra_state",
    "ret",
    ".cfi_endproc",
    ".size local_walk_fixture, .-local_walk_fixture",
    ".globl local_leaf_without_cfi",
    ".hidden local_leaf_without_cfi",
    ".type local_leaf_without_cfi, %function",
    "local_leaf_without_cfi:",
    "sub sp, sp, #32",
    "stp x19, x20, [sp, #-32]!",
    "str x21, [sp, #-16]!",
    "ldr x21, [sp], #16",
    "ldp x19, x20, [sp], #32",
    "add sp, sp, #32",
    "ret",
    ".size local_leaf_without_cfi, .-local_leaf_without_cfi",
    ".globl local_leaf_with_stack_changing_backedge",
    ".hidden local_leaf_with_stack_changing_backedge",
    ".type local_leaf_with_stack_changing_backedge, %function",
    "local_leaf_with_stack_changing_backedge:",
    "sub sp, sp, #32",
    "mov w0, #1",
    "2: nop",
    "cbz w0, 3f",
    "add sp, sp, #32",
    "mov w0, #0",
    "b 2b",
    "3: ret",
    ".size local_leaf_with_stack_changing_backedge, .-local_leaf_with_stack_changing_backedge",
    ".globl local_leaf_with_simd_post_index",
    ".hidden local_leaf_with_simd_post_index",
    ".type local_leaf_with_simd_post_index, %function",
    "local_leaf_with_simd_post_index:",
    "sub sp, sp, #16",
    "ld1 {{v0.16b}}, [sp], #16",
    "nop",
    "ret",
    ".size local_leaf_with_simd_post_index, .-local_leaf_with_simd_post_index",
);

#[test]
fn unwinds_native_linux_contexts() {
    // QEMU linux-user 8.2 can crash emulating /proc/self/maps while another guest
    // thread changes its mappings. Run these cases on a single test thread.
    steps_real_pac_frame_from_linux_context_without_a_frame_pointer();
    strips_pac_from_live_lr_and_frame_record_without_dwarf();
    steps_leaf_with_a_stack_allocation_without_dwarf();
    reads_processor_state_only_for_signal_contexts();
    restores_vg_without_a_live_vector_length();
}

fn restores_vg_without_a_live_vector_length() {
    // Linux arm64 sigcontext.h. A zero terminator without an SVE record
    // leaves VG unknown even when the thread running the test has SVE.
    #[repr(C, align(16))]
    struct SignalContext([u8; 464 + 4096]);
    let mut context = SignalContext([0; 464 + 4096]);
    let stack = [8u64, 0x2004];
    // libunwind-aarch64.h: Linux context offsets of SP and PC.
    context.0[432..440].copy_from_slice(&(stack.as_ptr() as u64).to_ne_bytes());
    context.0[440..448].copy_from_slice(&0x1000u64.to_ne_bytes());
    let mut cursor = LocalCursor::from_ucontext(context.0.as_ptr() as u64, true).unwrap();
    assert_eq!(cursor.read_reg(VG), Err(UnwindError::BadReg));
    assert_eq!(cursor.generic_save_location(VG), RegisterLocation::Null);
    let mut row = CfiRegState::new(LR, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 16,
    };
    row.set_reg_rule(VG, RegRule::Offset(-16)).unwrap();
    row.set_reg_rule(LR, RegRule::Offset(-8)).unwrap();
    assert_eq!(cursor.apply_dwarf_row(&row), Ok(true));
    assert_eq!(cursor.read_reg(VG), Ok(8));
    let slot = RegisterLocation::Mem(stack.as_ptr() as u64);
    assert_eq!(cursor.save_location(VG), slot);
    assert_eq!(cursor.generic_save_location(VG), slot);
}

fn steps_leaf_with_a_stack_allocation_without_dwarf() {
    let start = local_leaf_without_cfi as *const () as u64;
    let mut context = Context([0; 992]);
    // libunwind-aarch64.h: compact Linux context offsets of x29, x30, SP, PC.
    let return_pc = 0x2000_u64;
    let caller_sp = 0x9000_u64;
    context.0[424..432].copy_from_slice(&return_pc.to_ne_bytes());
    // aarch64-frameless-leaf: the scan must restore SP even if X29 is zero.
    for fp in [0_u64, 0xa000] {
        context.0[416..424].copy_from_slice(&fp.to_ne_bytes());
        for (index, allocated) in [0, 32, 64, 80, 64, 32, 0].into_iter().enumerate() {
            let stopped_pc = start + 4 * index as u64;
            context.0[432..440].copy_from_slice(&(caller_sp - allocated).to_ne_bytes());
            context.0[440..448].copy_from_slice(&stopped_pc.to_ne_bytes());
            let mut cursor =
                LocalCursor::from_libunwind_context(context.0.as_ptr() as u64, false).unwrap();
            assert_eq!(cursor.step(), Ok(true));
            assert_eq!(cursor.pc(), return_pc);
            assert_eq!(
                cursor.read_reg(SP),
                Ok(caller_sp),
                "instruction {index}, FP {fp:#x}"
            );
            if fp == 0 {
                assert_eq!(cursor.step(), Ok(false));
            }
        }
    }

    // At the marked NOP, both examples have already restored SP. The scan
    // cannot infer a unique displacement through the backedge or an
    // unsupported Advanced SIMD writeback.
    for symbol in [
        local_leaf_with_stack_changing_backedge as *const (),
        local_leaf_with_simd_post_index as *const (),
    ] {
        let stopped_pc = symbol as u64 + 8;
        context.0[432..440].copy_from_slice(&caller_sp.to_ne_bytes());
        context.0[440..448].copy_from_slice(&stopped_pc.to_ne_bytes());
        let mut cursor =
            LocalCursor::from_libunwind_context(context.0.as_ptr() as u64, false).unwrap();
        assert_eq!(cursor.step(), Ok(true));
        assert_eq!(cursor.pc(), return_pc);
        assert_eq!(cursor.read_reg(SP), Ok(caller_sp));
    }
}

fn steps_real_pac_frame_from_linux_context_without_a_frame_pointer() {
    extern "C" fn inspect(
        context: *const c_void,
        result: *mut c_void,
        capture_pc: u64,
        return_pc: u64,
        caller_sp: u64,
    ) {
        // SAFETY: The assembly forwards the test's exclusive pointer to an Observation.
        let result = unsafe { &mut *result.cast::<Observation>() };
        result.expected = [capture_pc, return_pc, caller_sp];
        result.observed = Some((|| {
            let mut cursor = LocalCursor::from_ucontext(context as u64, false)?;
            let capture_pc = cursor.pc();
            if !cursor.step()? {
                return Err(UnwindError::NoInfo);
            }
            Ok([capture_pc, cursor.pc(), cursor.read_reg(SP)?])
        })());
    }

    let mut context = Context([0; 992]);
    let mut result = Observation::default();
    // SAFETY: The assembly fixture writes captured registers into the provided context
    // and calls `inspect` with that buffer and the live `result` before unwinding its frame.
    unsafe {
        local_walk_fixture(
            context.0.as_mut_ptr().cast(),
            (&raw mut result).cast(),
            inspect,
        )
    };
    assert_eq!(result.observed, Some(Ok(result.expected)));
}

fn strips_pac_from_live_lr_and_frame_record_without_dwarf() {
    // AAPCS64 §6.4.6: two quadword-aligned frame records, with a zero link in
    // the final record. The PCs lie below the normal Linux userspace mapping range.
    #[repr(C, align(16))]
    struct Records([u64; 4]);

    fn sign(mut address: u64) -> u64 {
        // SAFETY: Arm Architecture Reference Manual, PACIASP: HINT #25 signs the
        // x30 input using SP and has no memory or other register effects.
        unsafe {
            core::arch::asm!(
                "hint #25",
                inout("x30") address,
                options(nomem, nostack, preserves_flags),
            );
        }
        address
    }

    let mut records = Records([0, sign(0x200), 0, 0]);
    let fp = records.0.as_ptr() as u64;
    records.0[0] = fp + 16;
    // Keep the frame record materialized for the unwinder's kernel-mediated memory read.
    let fp = core::hint::black_box(&records).0.as_ptr() as u64;
    let mut context = Context([0; 992]);
    // libunwind-aarch64.h: compact Linux context offsets of x29, x30, SP, PC.
    context.0[416..424].copy_from_slice(&fp.to_ne_bytes());
    context.0[424..432].copy_from_slice(&sign(0x180).to_ne_bytes());
    context.0[432..440].copy_from_slice(&fp.to_ne_bytes());
    context.0[440..448].copy_from_slice(&0x100_u64.to_ne_bytes());

    let mut cursor = LocalCursor::from_ucontext(context.0.as_ptr() as u64, false).unwrap();
    assert_eq!(cursor.step(), Ok(true));
    assert_eq!(cursor.pc(), 0x180);
    assert_eq!(cursor.step(), Ok(true));
    assert_eq!(cursor.pc(), 0x200);
    assert_eq!(cursor.read_reg(SP), Ok(fp + 16));
}

fn reads_processor_state_only_for_signal_contexts() {
    let mut context = Context([0; 992]);
    // Linux arm64 uapi/asm/{ucontext,sigcontext}.h: the PSTATE word follows PC.
    context.0[448..456].copy_from_slice(&0xa000_0000u64.to_ne_bytes());
    let address = context.0.as_ptr() as u64;
    assert_eq!(
        LocalCursor::from_ucontext(address, true)
            .unwrap()
            .read_reg(PSTATE),
        Ok(0xa000_0000)
    );
    assert_eq!(
        LocalCursor::from_ucontext(address, false)
            .unwrap()
            .read_reg(PSTATE),
        Err(UnwindError::BadReg)
    );
    assert!(matches!(
        LocalCursor::from_ucontext(0, false),
        Err(UnwindError::Invalid)
    ));
}
