// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg(test)]
#![cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "freebsd"),
    target_endian = "little"
))]

use core::ffi::c_void;

use reunwind_arch_aarch64::{
    AArch64SignKey, CONTEXT_GPRS, CfaRule, CfiRegState, FP, LR, PC, PSTATE, RegRule,
    RegisterLocation, RegisterReader, SP, SliceMemory, VG, local::LocalCursor,
};
use reunwind_core::UnwindError;
use reunwind_dwarf::{ExprResult, eval_expression};

/// The compact Linux `unw_tdep_context_t` of libunwind-aarch64.h or FreeBSD's `ucontext_t`.
#[repr(C, align(16))]
struct Context([u8; SIZE]);
const SIZE: usize = if cfg!(target_os = "freebsd") {
    960
} else {
    992
};

/// Offset of a register in the context.
const fn slot(reg: u64) -> usize {
    CONTEXT_GPRS + 8 * reg as usize
}

fn set(context: &mut [u8], reg: u64, value: u64) {
    context[slot(reg)..slot(reg) + 8].copy_from_slice(&value.to_ne_bytes());
}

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
    "str x29, [x0, #{fp}]",
    "stp x30, x10, [x0, #{lr}]",
    "str x2, [x0, #{pc}]",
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
    fp = const slot(FP),
    lr = const slot(LR),
    pc = const slot(PC),
);

#[test]
fn unwinds_native_contexts() {
    // QEMU linux-user 8.2 can crash emulating /proc/self/maps while another guest
    // thread changes its mappings. Run these cases on a single test thread.
    steps_real_pac_frame_from_context_without_a_frame_pointer();
    strips_pac_from_live_lr_and_frame_record_without_dwarf();
    steps_leaf_with_a_stack_allocation_without_dwarf();
    reads_processor_state_only_for_signal_contexts();
    generic_save_location_tracks_pstate_and_vectors_and_narrow_fp_slot();
    restores_vg_without_a_live_vector_length();
    signs_pointers_through_local_cursor_and_dwarf_row();
    apply_dwarf_row_captures_signal_frame_only_at_trampoline();
}

fn apply_dwarf_row_captures_signal_frame_only_at_trampoline() {
    #[cfg(target_os = "linux")]
    let trampoline: [u32; 2] = [0xd280_1168, 0xd400_0001];
    #[cfg(target_os = "freebsd")]
    let trampoline: [u32; 4] = [0x9100_03e0, 0x9101_4000, 0xd280_3428, 0xd400_0001];
    let nops: [u32; 4] = [0xd503_201f; 4];

    // Layout mirrors Linux rt_sigframe (siginfo 128 + ucontext 464 + __reserved 4096)
    // and is large enough for FreeBSD sigframe (siginfo 80 + ucontext_t 960).
    #[repr(C, align(16))]
    struct SigFrame([u8; 128 + 464 + 4096]);
    let mut frame = SigFrame([0; 128 + 464 + 4096]);
    let frame_addr = frame.0.as_ptr() as u64;
    let return_pc = 0x2004u64;
    frame.0[..8].copy_from_slice(&return_pc.to_ne_bytes());
    #[cfg(target_os = "linux")]
    let expected_fp_base = {
        // Install a valid 528-byte FPSIMD record at offset 592 followed by zero terminator.
        frame.0[592..596].copy_from_slice(&0x4650_8001u32.to_le_bytes());
        frame.0[596..600].copy_from_slice(&528u32.to_le_bytes());
        Some(frame_addr + 592 + 16)
    };
    #[cfg(target_os = "freebsd")]
    let expected_fp_base = {
        // Set _MC_FP_VALID (1) in mc_flags at siginfo (80) + uc_mcontext (16) + gpregs (272) + fpregs (528).
        const FLAGS: usize = 80 + 16 + 34 * 8 + 528;
        frame.0[FLAGS..FLAGS + 4].copy_from_slice(&1u32.to_ne_bytes());
        Some(frame_addr + (80 + 16 + 34 * 8) as u64)
    };

    let mut row = CfiRegState::new(LR, 8, true);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    row.set_reg_rule(LR, RegRule::Offset(0)).unwrap();
    let empty = SliceMemory::new(0x400, &[]);

    // 1. At a real signal trampoline, signal_frame and fp_base are captured.
    let mut ctx = Context([0; SIZE]);
    set(&mut ctx.0, SP, frame_addr);
    set(&mut ctx.0, PC, trampoline.as_ptr() as u64);
    let mut cursor = LocalCursor::from_libunwind_context(ctx.0.as_ptr() as u64, false).unwrap();
    assert_eq!(cursor.signal_frame_address(), None);
    assert_eq!(cursor.apply_dwarf_row_with_expr(&row, &empty), Ok(true));
    assert_eq!(cursor.pc(), return_pc);
    assert_eq!(cursor.signal_frame_address(), Some(frame_addr));
    assert_eq!(cursor.signal_fpreg_base(), expected_fp_base);

    // 2. At an ordinary instruction, a signal-flagged row does NOT set signal_frame.
    set(&mut ctx.0, PC, nops.as_ptr() as u64);
    let mut non_sig = LocalCursor::from_libunwind_context(ctx.0.as_ptr() as u64, false).unwrap();
    assert_eq!(non_sig.apply_dwarf_row_with_expr(&row, &empty), Ok(true));
    assert_eq!(non_sig.pc(), return_pc);
    assert_eq!(non_sig.signal_frame_address(), None);
    assert_eq!(non_sig.signal_fpreg_base(), None);

    // 3. At a signal trampoline with a malformed record before FPSIMD, apply_dwarf_row_with_expr
    // still applies the row instead of failing with BadFrame (signal metadata is omitted).
    #[cfg(target_os = "linux")]
    {
        let mut damaged = SigFrame([0; 128 + 464 + 4096]);
        damaged.0[..8].copy_from_slice(&return_pc.to_ne_bytes());
        damaged.0[592..596].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        damaged.0[596..600].copy_from_slice(&12u32.to_le_bytes());
        damaged.0[608..612].copy_from_slice(&0x4650_8001u32.to_le_bytes());
        damaged.0[612..616].copy_from_slice(&528u32.to_le_bytes());
        set(&mut ctx.0, SP, damaged.0.as_ptr() as u64);
        set(&mut ctx.0, PC, trampoline.as_ptr() as u64);
        let mut dam_cursor =
            LocalCursor::from_libunwind_context(ctx.0.as_ptr() as u64, false).unwrap();
        assert_eq!(dam_cursor.apply_dwarf_row_with_expr(&row, &empty), Ok(true));
        assert_eq!(dam_cursor.pc(), return_pc);
        assert_eq!(dam_cursor.signal_frame_address(), None);
        assert_eq!(dam_cursor.signal_fpreg_base(), None);
        core::hint::black_box(&damaged);
    }

    core::hint::black_box((&trampoline, &nops, &frame));
}

fn restores_vg_without_a_live_vector_length() {
    // Linux arm64 sigcontext.h and FreeBSD <machine/ucontext.h>. No SVE record
    // leaves VG unknown even when the thread running the test has SVE.
    #[repr(C, align(16))]
    struct SignalContext([u8; 464 + 4096]);
    let mut context = SignalContext([0; 464 + 4096]);
    let stack = [8u64, 0x2004];
    set(&mut context.0, SP, stack.as_ptr() as u64);
    set(&mut context.0, PC, 0x1000u64);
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
    let mut context = Context([0; SIZE]);
    let return_pc = 0x2000_u64;
    let caller_sp = 0x9000_u64;
    set(&mut context.0, LR, return_pc);
    // aarch64-frameless-leaf: the scan must restore SP even if X29 is zero.
    for fp in [0_u64, 0xa000] {
        set(&mut context.0, FP, fp);
        for (index, allocated) in [0, 32, 64, 80, 64, 32, 0].into_iter().enumerate() {
            let stopped_pc = start + 4 * index as u64;
            set(&mut context.0, SP, caller_sp - allocated);
            set(&mut context.0, PC, stopped_pc);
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
        set(&mut context.0, SP, caller_sp);
        set(&mut context.0, PC, stopped_pc);
        let mut cursor =
            LocalCursor::from_libunwind_context(context.0.as_ptr() as u64, false).unwrap();
        assert_eq!(cursor.step(), Ok(true));
        assert_eq!(cursor.pc(), return_pc);
        assert_eq!(cursor.read_reg(SP), Ok(caller_sp));
    }
}

fn steps_real_pac_frame_from_context_without_a_frame_pointer() {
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

    let mut context = Context([0; SIZE]);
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
    let mut context = Context([0; SIZE]);
    set(&mut context.0, FP, fp);
    set(&mut context.0, LR, sign(0x180));
    set(&mut context.0, SP, fp);
    set(&mut context.0, PC, 0x100_u64);

    let mut cursor = LocalCursor::from_ucontext(context.0.as_ptr() as u64, false).unwrap();
    assert_eq!(cursor.step(), Ok(true));
    assert_eq!(cursor.pc(), 0x180);
    assert_eq!(cursor.step(), Ok(true));
    assert_eq!(cursor.pc(), 0x200);
    assert_eq!(cursor.read_reg(SP), Ok(fp + 16));
}

fn reads_processor_state_only_for_signal_contexts() {
    let mut context = Context([0; SIZE]);
    set(&mut context.0, PSTATE, 0xa000_0000u64);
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

fn generic_save_location_tracks_pstate_and_vectors_and_narrow_fp_slot() {
    #[repr(C, align(16))]
    struct SignalContext([u8; 4560]);
    let mut context = SignalContext([0; 4560]);
    set(&mut context.0, 31, 0x8000u64);
    set(&mut context.0, 30, 0x2004u64);
    set(&mut context.0, 32, 0x1000u64);
    set(&mut context.0, PSTATE, 0x6000_0000u64);
    #[cfg(target_os = "linux")]
    {
        // Install a valid FPSIMD record header at SIGNAL_RECORDS (offset 464), followed by
        // the zero terminator at offset 992 within the 4096-byte __reserved array.
        context.0[464..468].copy_from_slice(&0x4650_8001u32.to_le_bytes());
        context.0[468..472].copy_from_slice(&528u32.to_le_bytes());
    }
    let address = context.0.as_ptr() as u64;

    // Without has_pstate (ordinary capture), generic_save_location(PSTATE) is Null.
    let ordinary = LocalCursor::from_libunwind_context(address, false).unwrap();
    assert_eq!(
        ordinary.generic_save_location(PSTATE),
        RegisterLocation::Null
    );
    // V8 (column 72) is reported by generic_save_location instead of dropped.
    assert_eq!(
        ordinary.generic_save_location(72),
        RegisterLocation::Reg(72)
    );

    // With signal_frame = true, PSTATE starts as Reg(PSTATE).
    let sig = LocalCursor::from_libunwind_context(address, true).unwrap();
    assert_eq!(
        sig.generic_save_location(PSTATE),
        RegisterLocation::Reg(PSTATE as i32)
    );

    // Standalone from_ucontext narrows unsaved V8 to 8 bytes after a step; writing V8 must
    // preserve the upper 8 bytes of the context slot, and reading V8 zero-extends 8 bytes.
    let mut standalone = LocalCursor::from_ucontext(address, false).unwrap();
    let v8_orig = [
        0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01,
    ];
    // SAFETY: `context` stays live on the stack for the entire test.
    let wrote = unsafe { standalone.write_fpreg(72, &v8_orig) };
    assert_eq!(wrote, Ok(()));
    let mut row = CfiRegState::new(LR, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
    assert_eq!(standalone.apply_dwarf_row(&row), Ok(true));
    assert_eq!(
        standalone.read_fpreg(72).unwrap(),
        [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    // An 8-byte write replaces only the low half and leaves the upper 8 bytes intact.
    let updated = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba,
        0xbe,
    ];
    // SAFETY: `context` stays live on the stack for the entire test.
    let wrote = unsafe { standalone.write_fpreg(72, &updated) };
    assert_eq!(wrote, Ok(()));
    let full = LocalCursor::from_ucontext(address, false)
        .unwrap()
        .read_fpreg(72)
        .unwrap();
    assert_eq!(
        full,
        [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01
        ]
    );
}

#[cfg(target_os = "linux")]
fn hardware_capabilities() -> core::ffi::c_ulong {
    // Linux uapi/linux/auxvec.h.
    const AT_HWCAP: core::ffi::c_ulong = 16;
    unsafe extern "C" {
        fn getauxval(kind: core::ffi::c_ulong) -> core::ffi::c_ulong;
    }
    // SAFETY: getauxval(3) reads the process's immutable auxiliary vector.
    unsafe { getauxval(AT_HWCAP) }
}

#[cfg(target_os = "freebsd")]
fn hardware_capabilities() -> core::ffi::c_ulong {
    let mut bits: core::ffi::c_ulong = 0;
    // SAFETY: elf_aux_info(3) stores an `unsigned long` for `AT_HWCAP`, or nothing.
    unsafe {
        libc::elf_aux_info(
            libc::AT_HWCAP,
            (&raw mut bits).cast(),
            size_of_val(&bits) as core::ffi::c_int,
        )
    };
    bits
}

/// Sign `addr` directly with the calling thread's `key`.
///
/// # Safety
///
/// `AT_HWCAP` must advertise `HWCAP_PACG` for `Generic` and `HWCAP_PACA` for the
/// other keys. The instructions are undefined without them.
unsafe fn hw_sign(key: AArch64SignKey, mut addr: u64, salt: u64) -> u64 {
    match key {
        AArch64SignKey::InstructionA => {
            // SAFETY: The caller guarantees HWCAP_PACA; PACIA modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacia {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::InstructionB => {
            // SAFETY: The caller guarantees HWCAP_PACA; PACIB modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacib {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::DataA => {
            // SAFETY: The caller guarantees HWCAP_PACA; PACDA modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacda {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::DataB => {
            // SAFETY: The caller guarantees HWCAP_PACA; PACDB modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacdb {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
        AArch64SignKey::Generic => {
            // SAFETY: The caller guarantees HWCAP_PACG; PACGA modifies only `addr`.
            unsafe {
                core::arch::asm!(
                    ".arch_extension pauth",
                    "pacga {addr}, {addr}, {salt}",
                    addr = inout(reg) addr,
                    salt = in(reg) salt,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
    }
    addr
}

fn signs_pointers_through_local_cursor_and_dwarf_row() {
    // Linux arm64 uapi/asm/hwcap.h and FreeBSD arm64 <machine/elf.h>.
    const HWCAP_PACA: core::ffi::c_ulong = 1 << 30;
    const HWCAP_PACG: core::ffi::c_ulong = 1 << 31;
    let addr = 0x0000_1234_5678_9abcu64;
    let salt = 0x0000_fedc_ba98_7650u64;
    let caps = hardware_capabilities();

    for (code, key, mask) in [
        (0x00, AArch64SignKey::InstructionA, HWCAP_PACA),
        (0x01, AArch64SignKey::InstructionB, HWCAP_PACA),
        (0x02, AArch64SignKey::DataA, HWCAP_PACA),
        (0x03, AArch64SignKey::DataB, HWCAP_PACA),
        (0x04, AArch64SignKey::Generic, HWCAP_PACG),
    ] {
        let mut context = Context([0; SIZE]);
        set(&mut context.0, 20, salt);
        set(&mut context.0, 21, addr);
        set(&mut context.0, LR, 0x2004);
        set(&mut context.0, SP, 0x8000);
        set(&mut context.0, PC, 0x1000);
        let mut cursor = LocalCursor::from_ucontext(context.0.as_ptr() as u64, false).unwrap();

        // DWARF 5 §7.7.1 + AADWARF64 §4.5: DW_OP_breg20 0 (salt),
        // DW_OP_breg21 0 (addr), DW_OP_AARCH64_operation (0xea),
        // DW_SUB_OP_AARCH64_sign (0x00), key operand.
        let expr = [0x84, 0x00, 0x85, 0x00, 0xea, 0x00, code];
        let expr_mem = SliceMemory::new(0x400, &expr);
        let mut row = CfiRegState::new(LR, 8, false);
        row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
        row.set_reg_rule(
            19,
            RegRule::ValExpression {
                addr: 0x400,
                len: expr.len() as u64,
            },
        )
        .unwrap();

        if caps & mask != 0 {
            // SAFETY: `mask` is the capability `key` needs, and `caps` has it.
            let expected = unsafe { hw_sign(key, addr, salt) };
            assert_eq!(cursor.aarch64_sign(key, addr, salt), Ok(expected));
            assert_eq!(
                eval_expression(
                    &expr_mem,
                    &expr_mem,
                    &cursor,
                    8,
                    0x400,
                    expr.len() as u64,
                    None
                ),
                Ok(ExprResult::Address(expected))
            );
            assert_eq!(cursor.apply_dwarf_row_with_expr(&row, &expr_mem), Ok(true));
            assert_eq!(cursor.read_reg(19), Ok(expected));
        } else {
            assert_eq!(
                cursor.aarch64_sign(key, addr, salt),
                Err(UnwindError::BadVersion)
            );
            assert_eq!(
                eval_expression(
                    &expr_mem,
                    &expr_mem,
                    &cursor,
                    8,
                    0x400,
                    expr.len() as u64,
                    None
                ),
                Err(UnwindError::BadVersion)
            );
            assert_eq!(
                cursor.apply_dwarf_row_with_expr(&row, &expr_mem),
                Err(UnwindError::BadVersion)
            );
            assert_eq!(cursor.pc(), 0x1000);
        }
    }
}
