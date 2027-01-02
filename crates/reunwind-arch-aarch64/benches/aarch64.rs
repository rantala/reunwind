// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Criterion benchmarks for `reunwind-arch-aarch64` frame stepping.

use core::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use reunwind_arch_aarch64::{Cursor, FP, LR, PC, SP};
use reunwind_core::{ByteOrder, MemoryAccess, UnwindError};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule, RegisterReader};

fn fail(msg: &str) -> ! {
    eprintln!("benchmark assertion failed: {msg}");
    std::process::exit(1);
}

fn check(cond: bool, msg: &str) {
    if !cond {
        fail(msg);
    }
}

struct ArrayRegs([u64; 34]);

impl RegisterReader for ArrayRegs {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        self.0.get(reg as usize).copied().ok_or(UnwindError::BadReg)
    }
}

struct ZeroMem;

impl MemoryAccess for ZeroMem {
    fn byte_order(&self) -> ByteOrder {
        ByteOrder::Little
    }

    fn read_u8(&self, _addr: u64) -> Result<u8, UnwindError> {
        Ok(0)
    }

    fn read_u16(&self, _addr: u64) -> Result<u16, UnwindError> {
        Ok(0)
    }

    fn read_u32(&self, _addr: u64) -> Result<u32, UnwindError> {
        Ok(0)
    }

    fn read_u64(&self, _addr: u64) -> Result<u64, UnwindError> {
        Ok(0x40_100)
    }

    fn read_bytes(&self, _addr: u64, out: &mut [u8]) -> Result<(), UnwindError> {
        out.fill(0);
        Ok(())
    }
}

fn typical_row() -> CfiRegState {
    let mut row = CfiRegState::new(LR, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 32,
    };
    let _ = row.set_reg_rule(FP, RegRule::Offset(-32));
    let _ = row.set_reg_rule(LR, RegRule::Offset(-24));
    let _ = row.set_reg_rule(19, RegRule::Offset(-16));
    let _ = row.set_reg_rule(20, RegRule::Offset(-8));
    row
}

fn heavy_row() -> CfiRegState {
    let mut row = CfiRegState::new(LR, 8, false);
    row.cfa = CfaRule::RegisterOffset {
        reg: SP,
        offset: 128,
    };
    for (idx, reg) in (19..=30u64).enumerate() {
        let _ = row.set_reg_rule(reg, RegRule::Offset(-((idx as i64 + 1) * 8)));
    }
    // V8..V11 (AADWARF64 §4.1: columns 72..=75).
    for (idx, reg) in (72..=75u64).enumerate() {
        let _ = row.set_reg_rule(reg, RegRule::Offset(-96 - (idx as i64 * 8)));
    }
    row
}

fn bench_cursor(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-arch-aarch64/cursor");

    let mut reg_values = [0x40_000u64; 34];
    reg_values[SP as usize] = 0x70_000;
    reg_values[FP as usize] = 0x70_020;
    reg_values[LR as usize] = 0x40_080;
    reg_values[PC as usize] = 0x40_020;
    let regs = ArrayRegs(reg_values);
    let mem = ZeroMem;

    let row4 = typical_row();
    group.bench_function("step_dwarf_typical_4_rules", |b| {
        b.iter(|| {
            let mut cursor = match Cursor::new(&regs) {
                Ok(c) => c,
                Err(_) => fail("Cursor::new failed"),
            };
            let res = cursor.step_dwarf_with(black_box(&row4), &mem, &mem, &regs, Ok);
            check(matches!(res, Ok(true)), "step_dwarf_with (4 rules) failed");
            black_box(cursor.pc())
        });
    });

    let row16 = heavy_row();
    group.bench_function("step_dwarf_heavy_16_rules", |b| {
        b.iter(|| {
            let mut cursor = match Cursor::new(&regs) {
                Ok(c) => c,
                Err(_) => fail("Cursor::new failed"),
            };
            let res = cursor.step_dwarf_with(black_box(&row16), &mem, &mem, &regs, Ok);
            check(matches!(res, Ok(true)), "step_dwarf_with (16 rules) failed");
            black_box(cursor.pc())
        });
    });

    group.finish();
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "freebsd")
))]
mod native {
    use super::*;
    use criterion::Throughput;
    use reunwind_arch_aarch64::local::{FastFrame, FastLoc};
    use reunwind_os::mem_validate::PageReadWindow;

    pub fn run(c: &mut Criterion) {
        let mut group = c.benchmark_group("reunwind-arch-aarch64/local");

        let mut row = CfiRegState::new(LR, 8, false);
        row.cfa = CfaRule::RegisterOffset {
            reg: SP,
            offset: 16,
        };
        let _ = row.set_reg_rule(FP, RegRule::Offset(-16));
        let _ = row.set_reg_rule(LR, RegRule::Offset(-8));

        group.bench_function("fast_frame_from_row_and_pack", |b| {
            b.iter(|| {
                let frame = match FastFrame::from_row(black_box(&row)) {
                    Some(f) => f,
                    None => fail("FastFrame::from_row failed"),
                };
                let packed = match frame.pack() {
                    Some(p) => p,
                    None => fail("FastFrame::pack failed"),
                };
                black_box(FastFrame::unpack(packed))
            });
        });

        let frame = match FastFrame::from_row(&row) {
            Some(f) => f,
            None => fail("FastFrame::from_row failed"),
        };
        // Build a synthetic 24-frame stack: each 16-byte frame stores (saved_fp, saved_lr).
        let mut stack = [0u64; 48];
        let base = stack.as_ptr() as u64;
        for i in 0..24 {
            let next_fp = if i == 23 {
                0
            } else {
                base + ((i + 1) as u64) * 16
            };
            let next_lr = if i == 23 {
                0
            } else {
                0x40_000 + ((i + 1) as u64) * 4
            };
            stack[i * 2] = next_fp;
            stack[i * 2 + 1] = next_lr;
        }
        let mut window = PageReadWindow::<4096>::new();

        group.throughput(Throughput::Elements(24));
        group.bench_function("fast_frame_step_24f", |b| {
            b.iter(|| {
                let mut pc = 0x40_000u64;
                let mut sp = base;
                let mut fp = Some(FastLoc::Val(base));
                let mut lr = None;
                let mut steps = 0usize;
                window.invalidate();
                while let Some(true) = frame.step(&mut pc, &mut sp, &mut fp, &mut lr, &mut window) {
                    steps += 1;
                }
                check(steps == 23, "expected 23 steps in 24-frame synthetic stack");
                black_box((pc, sp, steps))
            });
        });

        group.finish();
    }
}

fn bench_native(c: &mut Criterion) {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "freebsd")
    ))]
    native::run(c);
    #[cfg(not(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "freebsd")
    )))]
    let _ = c;
}

fn bench_config() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(1))
        .sample_size(50)
}

criterion_group! {
    name = benches;
    config = bench_config();
    targets = bench_cursor, bench_native
}
criterion_main!(benches);
