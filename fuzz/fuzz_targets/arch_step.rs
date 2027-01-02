// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Remote steps of each architecture over a hostile code and stack image.
//!
//! Try each method on a copy of the cursor and follow the first applicable
//! result. Check the architecture methods' errors before any translation by
//! the C ABI. A decoded row can fail while applying its register rules.
//!
//! The 16-byte header selects the architecture and the registers, then come
//! the CFA program of the only CFI row and the memory image:
//!
//! | Byte | Meaning |
//! | --- | --- |
//! | 0 | architecture, modulo 7 |
//! | 1 | `FLAG_*` bits |
//! | 2, 4, 6, 8 | PC, SP, FP and LR, as 16-bit offsets into the image |
//! | 10 | procedure start, or the Arm index table, in the same form |
//! | 12 | address where the accessor stops the walk, or 0xffff for none |
//! | 14 | length of the CFI program |
//! | 15 | entries of the Arm index table |

#![cfg_attr(not(test), no_main)]

use std::fmt::Debug;

use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};
use reunwind_dwarf::eh_frame::{CieInfo, FdeInfo};
use reunwind_dwarf::pe::DW_EH_PE_OMIT;
use reunwind_dwarf::{evaluate_cfi, CfiRegState, PointerBases, RegisterReader};
use reunwind_fuzz::Probe;
use {
    reunwind_arch_aarch64 as aarch64, reunwind_arch_arm as arm,
    reunwind_arch_loongarch64 as loongarch64, reunwind_arch_riscv as riscv,
    reunwind_arch_s390x as s390x, reunwind_arch_x86 as x86, reunwind_arch_x86_64 as x86_64,
};

const HEADER: usize = 16;
const MAX_INPUT: usize = 16384;
const MAX_STEPS: usize = 32;
/// Covers signal frames, EHABI, register saves and the 4 KiB prologue
/// scans on RV64 and LoongArch64. DWARF expressions have separate limits.
const BASE_READS: usize = 8192;
/// Each expression can read target memory on every interpreter step
/// (reunwind-dwarf/src/expr.rs). Its instruction bytes reside in `program`.
const READS_PER_EXPRESSION: usize = 8192;

/// The PC starts at zero, as after a call of a null function pointer.
const FLAG_NULL_PC: u8 = 1;
/// The procedure start is known.
const FLAG_START: u8 = 2;
/// The image ends at the top of the address space.
const FLAG_TOP: u8 = 4;
/// The image is big-endian. s390x always is.
const FLAG_BIG: u8 = 8;
/// The CFI row is of a signal frame.
const FLAG_SIGNAL_ROW: u8 = 16;
/// AArch64: the target reports an instruction PAC mask.
const FLAG_PAC: u8 = 32;
/// Arm: PC and LR have the Thumb bit.
const FLAG_THUMB: u8 = 64;

/// How a step found the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Method {
    Signal,
    Cfi,
    Ehabi,
    Fallback,
}

/// The capture, with a few registers that the input selects.
struct Registers {
    chosen: [(u64, u64); 5],
    base: u64,
    mask: u64,
}

impl RegisterReader for Registers {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        if reg > 128 {
            return Err(UnwindError::BadReg);
        }
        Ok(self
            .chosen
            .iter()
            .find(|&&(number, _)| number == reg)
            .map_or(self.base.wrapping_add(reg * 16), |&(_, value)| value)
            & self.mask)
    }
}

struct Target<'a> {
    memory: &'a Probe<'a>,
    /// The CFI program, which holds the expressions of the row.
    program: &'a SliceMemory<'a>,
    registers: Registers,
    row: Option<CfiRegState>,
    start: Option<u64>,
    table: arm::ehabi::IndexTable,
    pac_mask: u64,
}

/// A method's result: `None` when it does not apply to the frame.
type Step = Result<Option<bool>, UnwindError>;

trait Frame: Clone + Debug {
    /// The widest address of the architecture.
    const LIMIT: u64;
    /// The methods in the order that the C library tries them.
    const METHODS: &'static [Method];
    fn position(&self, target: &Target<'_>) -> (u64, u64);
    fn step(&mut self, method: Method, target: &Target<'_>) -> Step;
    /// Whether the documentation lets this method consume the link register
    /// even though it fails.
    fn consumes_link(_: Method) -> bool {
        false
    }
}

fn applied(result: Result<bool, UnwindError>) -> Step {
    match result {
        Err(UnwindError::NoInfo) => Ok(None),
        result => result.map(Some),
    }
}

macro_rules! position {
    () => {
        fn position(&self, _: &Target<'_>) -> (u64, u64) {
            (self.pc(), self.sp())
        }
    };
}

impl Frame for aarch64::Cursor {
    const LIMIT: u64 = u64::MAX;
    const METHODS: &'static [Method] = &[Method::Signal, Method::Cfi, Method::Fallback];

    fn position(&self, t: &Target<'_>) -> (u64, u64) {
        // After a signal frame, the SP is where the kernel saved it.
        let sp = self.read_reg(aarch64::SP, t.memory, &t.registers);
        (self.pc(), sp.unwrap_or(0))
    }

    fn step(&mut self, method: Method, t: &Target<'_>) -> Step {
        let (memory, registers) = (t.memory, &t.registers);
        match (method, &t.row) {
            (Method::Signal, _) => self.try_step_signal(memory),
            (Method::Cfi, Some(row)) => {
                applied(self.step_dwarf(row, t.program, memory, registers, Some(t.pac_mask)))
            }
            (Method::Fallback, _) => {
                applied(self.step_frame_pointer_masked(memory, registers, t.start, t.pac_mask))
            }
            _ => Ok(None),
        }
    }
}

impl Frame for arm::Cursor {
    const LIMIT: u64 = u32::MAX as u64;
    const METHODS: &'static [Method] =
        &[Method::Signal, Method::Cfi, Method::Ehabi, Method::Fallback];
    position!();

    fn step(&mut self, method: Method, t: &Target<'_>) -> Step {
        let (memory, registers) = (t.memory, &t.registers);
        match (method, &t.row) {
            (Method::Signal, _) => match self.try_signal_context(memory)? {
                Some(context) => {
                    let _ = context.core_registers();
                    context.try_vfp_registers(memory)?;
                    self.step_signal_context(memory, context).map(Some)
                }
                None => Ok(None),
            },
            (Method::Cfi, Some(row)) => applied(self.step_dwarf(row, t.program, memory, registers)),
            (Method::Ehabi, _) => applied(self.step_ehabi(&t.table, memory, memory, registers)),
            (Method::Fallback, _) => applied(self.step_link_register(memory, registers)),
            _ => Ok(None),
        }
    }
}

impl Frame for riscv::Cursor {
    const LIMIT: u64 = u64::MAX;
    const METHODS: &'static [Method] = &[Method::Signal, Method::Cfi, Method::Fallback];
    position!();

    fn step(&mut self, method: Method, t: &Target<'_>) -> Step {
        let (memory, registers) = (t.memory, &t.registers);
        match (method, &t.row) {
            (Method::Signal, _) => applied(self.step_signal(memory)),
            (Method::Cfi, Some(row)) => {
                applied(self.step_dwarf_remote(row, t.program, memory, registers))
            }
            (Method::Fallback, _) => applied(self.step_without_info(t.start, memory, registers)),
            _ => Ok(None),
        }
    }

    fn consumes_link(method: Method) -> bool {
        method == Method::Fallback
    }
}

impl Frame for loongarch64::Cursor {
    const LIMIT: u64 = u64::MAX;
    const METHODS: &'static [Method] = &[Method::Signal, Method::Cfi, Method::Fallback];
    position!();

    fn step(&mut self, method: Method, t: &Target<'_>) -> Step {
        let (memory, registers) = (t.memory, &t.registers);
        match (method, &t.row) {
            (Method::Signal, _) => self.try_step_linux_signal(memory),
            (Method::Cfi, Some(row)) => {
                applied(self.step_dwarf_remote(row, t.program, memory, registers))
            }
            (Method::Fallback, _) => {
                applied(self.step_without_info_public(t.start, memory, registers))
            }
            _ => Ok(None),
        }
    }
}

impl Frame for s390x::Cursor {
    const LIMIT: u64 = u64::MAX;
    const METHODS: &'static [Method] = &[Method::Signal, Method::Cfi, Method::Fallback];
    position!();

    fn step(&mut self, method: Method, t: &Target<'_>) -> Step {
        let (memory, registers) = (t.memory, &t.registers);
        match (method, &t.row) {
            (Method::Signal, _) => applied(self.step_linux_signal(memory)),
            (Method::Cfi, Some(row)) => {
                applied(self.step_dwarf_remote(row, t.program, memory, registers))
            }
            (Method::Fallback, _) => applied(self.step_null_activation(memory, registers)),
            _ => Ok(None),
        }
    }
}

impl Frame for x86::Cursor {
    const LIMIT: u64 = u32::MAX as u64;
    const METHODS: &'static [Method] = &[Method::Signal, Method::Cfi, Method::Fallback];
    position!();

    fn step(&mut self, method: Method, t: &Target<'_>) -> Step {
        let (memory, registers) = (t.memory, &t.registers);
        match (method, &t.row) {
            (Method::Signal, _) => applied(self.step_linux_signal(memory)),
            (Method::Cfi, Some(row)) => {
                applied(self.step_dwarf_remote(row, t.program, memory, registers))
            }
            (Method::Fallback, _) if self.pc() == 0 => {
                applied(self.step_null_call(memory, registers))
            }
            (Method::Fallback, _) => applied(self.step_frame_pointer(memory, registers)),
            _ => Ok(None),
        }
    }
}

/// The steps taken, and the error that ended the walk if one did.
#[derive(Debug, Default, PartialEq)]
struct Walk {
    steps: Vec<(Method, u64, u64)>,
    error: Option<UnwindError>,
}

fn walk<F: Frame>(cursor: Result<F, UnwindError>, target: &Target<'_>) -> Walk {
    let mut result = Walk::default();
    let expressions = target
        .row
        .as_ref()
        .map_or(0, |row| row.expressions().count());
    let cfi_reads = BASE_READS + expressions * READS_PER_EXPRESSION;
    let mut cursor = match cursor {
        Ok(cursor) => cursor,
        Err(error) => {
            result.error = Some(error);
            return result;
        }
    };
    while result.steps.len() < MAX_STEPS {
        let before = format!("{cursor:?}");
        let mut next = None;
        // Try every method on every frame, and go on with the first that applies.
        for &method in F::METHODS {
            let mut trial = cursor.clone();
            target.memory.take();
            let step = trial.step(method, target);
            let (stopped, reads) = target.memory.take();
            let limit = if method == Method::Cfi {
                cfi_reads
            } else {
                BASE_READS
            };
            assert!(reads <= limit, "{method:?} made {reads} reads");
            // unw_create_addr_space(3): a stop request ends the walk, whatever
            // the unwinder wanted to read.
            assert!(
                !stopped || step == Err(UnwindError::StopUnwind),
                "{method:?} ignored a stop request: {step:?}"
            );
            let (pc, sp) = trial.position(target);
            assert!(pc <= F::LIMIT && sp <= F::LIMIT, "{method:?}: {trial:?}");
            match step {
                // A caller can retry a failed step, so it keeps the frame.
                Err(_) if F::consumes_link(method) => {
                    assert_eq!(trial.position(target), cursor.position(target));
                }
                Ok(None) | Err(_) => assert_eq!(format!("{trial:?}"), before, "{method:?}"),
                Ok(Some(true)) => {
                    assert_ne!(format!("{trial:?}"), before, "{method:?} repeats the frame");
                }
                Ok(Some(false)) => {}
            }
            if next.is_none() && step != Ok(None) {
                next = Some((method, step, trial));
            }
        }
        match next {
            Some((method, Ok(Some(true)), trial)) => {
                cursor = trial;
                let (pc, sp) = cursor.position(target);
                result.steps.push((method, pc, sp));
            }
            Some((_, Err(error), _)) => {
                result.error = Some(error);
                break;
            }
            _ => break,
        }
    }
    result
}

struct Code<'a>(&'a Probe<'a>);

impl x86_64::fallback::CodeMemory for Code<'_> {
    fn byte(&self, addr: u64) -> Option<u8> {
        self.0.read_u8(addr).ok()
    }
}

/// The x86-64 cursor lives behind the C ABI. Its instruction heuristics do not.
fn x86_64_heuristics(target: &Target<'_>, pc: u64, image_len: usize) -> Walk {
    use x86_64::fallback::{
        decode_prologue, follows_call, is_lazy_plt_entry, scan_epilogue, Epilogue,
    };
    let code = Code(target.memory);
    let _ = follows_call(&code, pc);
    let _ = is_lazy_plt_entry(&code, pc);
    let mut found = match scan_epilogue(&code, pc) {
        Epilogue::Inside(frame) => Some(frame),
        _ => None,
    };
    // CALL and PLT probes plus at most 64 epilogue instructions (an
    // optional stack adjustment followed by one- or two-byte pops).
    let (_, reads) = target.memory.take();
    assert!(reads <= 256, "instruction probes made {reads} reads");
    if let Some(start) = target.start {
        found = found.or(decode_prologue(&code, start, pc));
        // The prologue can span the whole image. Each byte is read once,
        // with at most one failed read beyond the end.
        let (_, reads) = target.memory.take();
        assert!(reads <= image_len + 1, "prologue made {reads} reads");
    }
    let mut result = Walk::default();
    if let Some(frame) = found {
        for slot in frame.saved.into_iter().flatten() {
            assert!(slot < frame.ra_offset, "{frame:?}");
        }
        result.steps.push((Method::Fallback, pc, frame.ra_offset));
    }
    result
}

fn exercise(data: &[u8]) -> Option<Walk> {
    let (header, rest) = data.split_first_chunk::<HEADER>()?;
    if data.len() > MAX_INPUT {
        return None;
    }
    let (program, image) = rest.split_at_checked(header[14].into())?;
    let arch = header[0] % 7;
    let flag = |bit| header[1] & bit != 0;
    let word = |at: usize| u64::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let limit = if matches!(arch, 1 | 5) {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    let base = if flag(FLAG_TOP) && !image.is_empty() {
        limit - (image.len() as u64 - 1)
    } else {
        0x1_0000
    };
    let address = |at| base.saturating_add(word(at)).min(limit);
    let order = if arch == 4 || flag(FLAG_BIG) {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let stop = match word(12) {
        0xffff => None,
        offset => base.checked_add(offset).filter(|&addr| addr <= limit),
    };
    let memory = Probe::new(SliceMemory::with_byte_order(base, image, order), stop);
    let thumb = u64::from(arch == 1 && flag(FLAG_THUMB));
    let pc = if flag(FLAG_NULL_PC) {
        0
    } else {
        address(2) | thumb
    };
    let (sp, fp, lr) = (address(4), address(6), address(8) | thumb);
    // DWARF columns of PC, SP, FP and LR. s390x reads a capture by the public
    // number of the PSW address too, and i386 has no link register.
    let (pc_column, chosen, addr_size) = match arch {
        0 => (32, [(32, pc), (31, sp), (29, fp), (30, lr)], 8),
        1 => (14, [(15, pc), (13, sp), (11, fp), (14, lr)], 4),
        2 => (1, [(riscv::PC, pc), (2, sp), (8, fp), (1, lr)], 8),
        3 => (1, [(loongarch64::PC, pc), (3, sp), (22, fp), (1, lr)], 8),
        4 => (14, [(65, pc), (15, sp), (11, fp), (14, lr)], 8),
        _ => (8, [(8, pc), (4, sp), (5, fp), (3, lr)], 4),
    };
    let return_column = if arch == 0 { 30 } else { pc_column };
    let [a, b, c, d] = chosen;
    let registers = Registers {
        chosen: [a, b, c, d, (s390x::PC, pc)],
        base,
        mask: limit,
    };
    let code = SliceMemory::with_byte_order(0, program, order);
    let row = (!program.is_empty())
        .then(|| {
            let end = program.len() as u64;
            let fde = FdeInfo {
                fde_addr: 0,
                start_ip: 0x1000,
                end_ip: 0x2000,
                initial_location: 0x1000,
                expression_bias: 0,
                lsda: 0,
                cie: CieInfo {
                    version: 1,
                    addr_size,
                    segment_size: 0,
                    code_align_factor: 1,
                    data_align_factor: -i64::from(addr_size),
                    return_addr_reg: return_column,
                    has_z_augmentation: true,
                    is_signal_frame: flag(FLAG_SIGNAL_ROW),
                    is_b_key_frame: false,
                    fde_encoding: 0x1b,
                    lsda_encoding: DW_EH_PE_OMIT,
                    handler: 0,
                    initial_insns_start: 0,
                    initial_insns_end: end,
                },
                insns_start: end,
                insns_end: end,
            };
            evaluate_cfi(&code, &fde, 0x1fff, &PointerBases::default()).ok()
        })
        .flatten();
    let target = Target {
        memory: &memory,
        program: &code,
        registers,
        row,
        start: flag(FLAG_START).then(|| address(10)),
        table: arm::ehabi::IndexTable {
            addr: address(10),
            len: u64::from(header[15]) * 8,
        },
        pac_mask: if flag(FLAG_PAC) { 0x007f << 48 } else { 0 },
    };
    let registers = &target.registers;
    Some(match arch {
        0 => walk(aarch64::Cursor::new_remote(registers), &target),
        1 => walk(arm::Cursor::new_remote(registers), &target),
        2 => walk(riscv::Cursor::new(registers), &target),
        3 => {
            let mut cursor = loongarch64::Cursor::new(pc, sp);
            cursor.set_activation(true);
            walk(Ok(cursor), &target)
        }
        4 => walk(s390x::Cursor::new(registers), &target),
        5 => walk(x86::Cursor::new(registers), &target),
        _ => x86_64_heuristics(&target, pc, image.len()),
    })
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;
    use Method::*;

    fn steps(steps: &[(Method, u64, u64)]) -> Option<Walk> {
        Some(Walk {
            steps: steps.to_vec(),
            error: None,
        })
    }

    fn fails(error: UnwindError, steps: &[(Method, u64, u64)]) -> Option<Walk> {
        Some(Walk {
            steps: steps.to_vec(),
            error: Some(error),
        })
    }

    /// Steps that return to one address with an SP that grows by `frame`.
    fn repeats(
        method: Method,
        pc: u64,
        sp: u64,
        frame: u64,
        count: u64,
    ) -> Vec<(Method, u64, u64)> {
        (0..count)
            .map(|step| (method, pc, sp + step * frame))
            .collect()
    }

    #[test]
    fn stop_at_top_is_distinct_from_no_stop() {
        let mut input = *include_bytes!("../corpus/arch_step/aarch64-stop-at-top");
        assert_eq!(exercise(&input), fails(StopUnwind, &[]));
        input[12..14].copy_from_slice(&8u16.to_le_bytes());
        assert_eq!(exercise(&input), fails(BadFrame, &[]));
        input[12..14].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(exercise(&input), fails(BadFrame, &[]));
    }

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("x86-stop-in-signal-frame", fails(StopUnwind, &[])),
            ("s390x-stop-in-signal-frame", fails(StopUnwind, &[])),
            ("riscv-stop-in-signal-frame", fails(StopUnwind, &[])),
            ("loongarch64-stop-in-signal-frame", fails(StopUnwind, &[])),
            ("arm-stop-in-signal-frame", fails(StopUnwind, &[])),
            ("aarch64-stop-in-signal-frame", fails(StopUnwind, &[])),
            ("aarch64-stop-at-top", fails(StopUnwind, &[])),
            ("aarch64-cfa-expression-reads-unmapped", fails(Invalid, &[])),
            (
                "aarch64-cfi-loop",
                fails(
                    InvalidIp,
                    &[(Cfi, 0x10004, 0x10030), (Cfi, 0x10004, 0x10040)],
                ),
            ),
            ("aarch64-cfi-repeats-frame", fails(BadFrame, &[])),
            (
                "aarch64-frame-record-link-at-top",
                fails(
                    Invalid,
                    &[
                        (Fallback, 0x1000c, 0x10020),
                        (Fallback, 0x10010, 0x10080),
                        (Fallback, 0x10020, 0xfffffffffffffff0),
                    ],
                ),
            ),
            (
                "aarch64-frame-record-links-back",
                fails(
                    BadFrame,
                    &[(Fallback, 0x1000c, 0x10020), (Fallback, 0x10010, 0x10080)],
                ),
            ),
            (
                "aarch64-frame-record-links-to-itself",
                fails(
                    BadFrame,
                    &[(Fallback, 0x1000c, 0x10020), (Fallback, 0x10010, 0x10080)],
                ),
            ),
            (
                "aarch64-frame-record-overlaps",
                fails(
                    BadFrame,
                    &[(Fallback, 0x1000c, 0x10020), (Fallback, 0x10010, 0x10080)],
                ),
            ),
            (
                "aarch64-frame-records",
                steps(&[
                    (Fallback, 0x1000c, 0x10020),
                    (Fallback, 0x10010, 0x10080),
                    (Fallback, 0x10020, 0),
                ]),
            ),
            ("aarch64-half-a-trampoline", fails(NoInfo, &[])),
            (
                "aarch64-leaf-allocates-in-loop",
                fails(BadFrame, &[(Fallback, 0x10020, 0x10040)]),
            ),
            (
                "aarch64-leaf-with-allocation",
                fails(BadFrame, &[(Fallback, 0x10020, 0x10060)]),
            ),
            (
                "aarch64-nested-signals-then-loop",
                fails(BadFrame, &[(Signal, 0x10000, 0x104f0)]),
            ),
            (
                "aarch64-null-call",
                fails(BadFrame, &[(Fallback, 0x10010, 0x10020)]),
            ),
            ("aarch64-signal-frame-at-top", fails(BadFrame, &[])),
            ("aarch64-signal-frame-truncated", fails(Invalid, &[])),
            (
                "aarch64-signed-frame-record",
                steps(&[(Fallback, 0x1000c, 0x10020), (Fallback, 0x10010, 0)]),
            ),
            ("aarch64-stop-in-cfi-slot", fails(StopUnwind, &[])),
            ("aarch64-stop-in-trampoline", fails(StopUnwind, &[])),
            (
                "arm-ehabi-chain",
                fails(
                    StopUnwind,
                    &[(Ehabi, 0x10044, 0x10188), (Ehabi, 0x10084, 0x10190)],
                ),
            ),
            (
                "arm-ehabi-generic-personality",
                steps(&[(Ehabi, 0x10044, 0x10188)]),
            ),
            ("arm-ehabi-index-past-image", fails(Invalid, &[])),
            ("arm-ehabi-pops-sp", steps(&[(Ehabi, 0x10044, 0x101f0)])),
            ("arm-ehabi-pops-vfp", steps(&[(Ehabi, 0x10044, 0x101a8)])),
            (
                "arm-ehabi-recursion",
                fails(Invalid, &repeats(Ehabi, 0x10004, 0x10188, 8, 16)),
            ),
            ("arm-ehabi-refuse", fails(StopUnwind, &[])),
            ("arm-ehabi-reserved-header-bits", fails(BadFrame, &[])),
            ("arm-ehabi-reserved-personality", fails(BadFrame, &[])),
            ("arm-ehabi-sp-from-r11", steps(&[(Ehabi, 0x10044, 0x10198)])),
            ("arm-ehabi-spare", fails(BadFrame, &[])),
            ("arm-ehabi-start-with-bit-31", fails(BadFrame, &[])),
            ("arm-ehabi-stop-in-index", fails(StopUnwind, &[])),
            (
                "arm-ehabi-table-names-itself",
                steps(&[(Ehabi, 0x10000, 0x1018c)]),
            ),
            ("arm-ehabi-uleb-past-entry", fails(BadFrame, &[])),
            ("arm-ehabi-unsorted-index", fails(StopUnwind, &[])),
            ("arm-ehabi-vsp-wraps", fails(BadFrame, &[])),
            ("arm-ehabi-words-past-image", fails(Invalid, &[])),
            (
                "arm-nested-signals-then-loop",
                fails(BadFrame, &[(Signal, 0x10000, 0x10180)]),
            ),
            ("arm-null-call", steps(&[(Fallback, 0x10010, 0x10020)])),
            ("arm-signal-frame-at-top", fails(BadFrame, &[])),
            ("arm-thumb-ehabi", steps(&[(Ehabi, 0x10045, 0x10188)])),
            (
                "arm-thumb-realtime-signal",
                steps(&[(Signal, 0x10040, 0x10180)]),
            ),
            ("loongarch64-cfi-repeats-frame", fails(BadFrame, &[])),
            (
                "loongarch64-nested-signals-then-loop",
                fails(BadFrame, &[(Signal, 0x10000, 0x10480)]),
            ),
            (
                "loongarch64-prologue",
                steps(&[(Fallback, 0x10020, 0x10060)]),
            ),
            ("loongarch64-prologue-misaligned-return", steps(&[])),
            ("loongarch64-prologue-overwrites-save", steps(&[])),
            ("loongarch64-prologue-then-branch", steps(&[])),
            ("loongarch64-stop-in-prologue", fails(StopUnwind, &[])),
            ("riscv-cfi-odd-return-address", fails(InvalidIp, &[])),
            (
                "riscv-cfi-two-long-expressions",
                fails(Invalid, &[(Cfi, 0x10040, 0x10048)]),
            ),
            (
                "riscv-cfi-return-column-only",
                steps(&repeats(Cfi, 0x10020, 0x10050, 0x10, 32)),
            ),
            (
                "riscv-nested-signals-then-loop",
                fails(BadFrame, &[(Signal, 0x10000, 0x10480)]),
            ),
            ("riscv-prologue", steps(&[(Fallback, 0x10020, 0x10050)])),
            (
                "riscv-prologue-deallocates-too-much",
                steps(&[(Fallback, 0x10010, 0x10040)]),
            ),
            (
                "riscv-prologue-misaligned-depth",
                steps(&[(Fallback, 0x10010, 0x10040)]),
            ),
            ("riscv-prologue-odd-return-address", fails(InvalidIp, &[])),
            (
                "riscv-prologue-pc-before-start",
                steps(&[(Fallback, 0x10010, 0x10040)]),
            ),
            (
                "riscv-prologue-pc-inside-instruction",
                steps(&[(Fallback, 0x10010, 0x10040)]),
            ),
            (
                "riscv-prologue-sp-from-register",
                steps(&[(Fallback, 0x10010, 0x10040)]),
            ),
            (
                "riscv-prologue-then-zcb",
                steps(&[(Fallback, 0x10020, 0x10050)]),
            ),
            (
                "riscv-recursion-by-link-register",
                steps(&[(Fallback, 0x10020, 0x10040)]),
            ),
            ("riscv-signal-frame-truncated", fails(Invalid, &[])),
            ("riscv-stop-in-prologue", fails(StopUnwind, &[])),
            ("s390x-cfi-odd-return-address", fails(InvalidIp, &[])),
            ("s390x-legacy-signal", steps(&[(Signal, 0x10040, 0x10200)])),
            ("s390x-legacy-signal-pointer-wraps", fails(BadFrame, &[])),
            (
                "s390x-nested-signals-then-loop",
                fails(BadFrame, &[(Signal, 0x10000, 0x10480)]),
            ),
            ("s390x-null-call", steps(&[(Fallback, 0x10010, 0x10020)])),
            ("x86-64-epilogue", steps(&[(Fallback, 0x10000, 0x10)])),
            ("x86-64-epilogue-add-negative", steps(&[])),
            ("x86-64-epilogue-at-top", steps(&[])),
            ("x86-64-epilogue-leave", steps(&[])),
            ("x86-64-epilogue-pops-stack-pointer", steps(&[])),
            ("x86-64-epilogue-unterminated", steps(&[])),
            ("x86-64-prologue", steps(&[(Fallback, 0x10006, 0x28)])),
            (
                "x86-64-long-prologue",
                steps(&[(Fallback, 0x10000 + 9000, 8 * 9000)]),
            ),
            (
                "x86-64-prologue-mid-instruction",
                steps(&[(Fallback, 0x10003, 0x20)]),
            ),
            ("x86-cfi-stack-wraps", fails(Invalid, &[])),
            ("x86-frame-record-at-top", steps(&[])),
            ("x86-frame-record-below-stack", steps(&[])),
            (
                "x86-frame-record-links-back",
                steps(&[(Fallback, 0x10011, 0x10048), (Fallback, 0x10012, 0x10088)]),
            ),
            (
                "x86-frame-records",
                steps(&[(Fallback, 0x10011, 0x10048), (Fallback, 0x10012, 0x10088)]),
            ),
            (
                "x86-nested-signals-then-loop",
                fails(BadFrame, &[(Signal, 0x10000, 0x10180)]),
            ),
            (
                "x86-null-call",
                steps(&[(Fallback, 0x10012, 0x10024), (Fallback, 0x10013, 0x10048)]),
            ),
            (
                "x86-null-call-without-call",
                steps(&[(Fallback, 0x10013, 0x10048)]),
            ),
            ("x86-signal-frame-at-top", fails(BadFrame, &[])),
        ];
        reunwind_fuzz::check_seeds("arch_step", &expected, exercise);
    }
}
