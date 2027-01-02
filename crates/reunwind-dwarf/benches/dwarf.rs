// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Criterion benchmarks for `reunwind-dwarf` hot paths.

use core::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_PCREL, DW_EH_PE_SDATA4, PointerBases};
use reunwind_dwarf::{
    CfaRule, CfiRegState, CieInfo, FdeInfo, FrameRules, RegRule, RegisterLocation, RegisterReader,
    SliceMemory, evaluate_cfi, parse_eh_frame_hdr, read_sleb128, read_uleb128,
};

fn fail(msg: &str) -> ! {
    eprintln!("benchmark assertion failed: {msg}");
    std::process::exit(1);
}

fn check(cond: bool, msg: &str) {
    if !cond {
        fail(msg);
    }
}

struct FixedRegs([u64; 17]);

impl RegisterReader for FixedRegs {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, reunwind_dwarf::UnwindError> {
        self.0
            .get(reg as usize)
            .copied()
            .ok_or(reunwind_dwarf::UnwindError::BadReg)
    }
}

fn build_row(count: usize) -> CfiRegState {
    let mut row = CfiRegState::new(16, 8, false);
    row.cfa = CfaRule::RegisterOffset { reg: 7, offset: 48 };
    let cols = [
        16u64, 6, 3, 12, 13, 14, 15, 0, 1, 2, 4, 5, 8, 9, 10, 11, 17, 18, 19, 20,
    ];
    for (idx, &col) in cols.iter().take(count).enumerate() {
        let rule = RegRule::Offset(-((idx as i64 + 1) * 8));
        check(row.set_reg_rule(col, rule).is_ok(), "set_reg_rule failed");
    }
    row
}

fn build_cfi_section() -> (Vec<u8>, FdeInfo) {
    let base = 0x10_000u64;
    // DWARF 5 §6.4.2 realistic x86-64 prologue with remember/restore state.
    let cie_insns: &[u8] = &[
        0x0c, 7, 8, // DW_CFA_def_cfa r7, 8
        0x90, 1, // DW_CFA_offset r16, -8
    ];
    let fde_insns: &[u8] = &[
        0x41, // DW_CFA_advance_loc 1
        0x0e, 16, // DW_CFA_def_cfa_offset 16
        0x86, 2,    // DW_CFA_offset r6, -16
        0x43, // DW_CFA_advance_loc 3
        0x0d, 6,    // DW_CFA_def_cfa_register r6
        0x44, // DW_CFA_advance_loc 4
        0x83, 3, // DW_CFA_offset r3, -24
        0x8c, 4, // DW_CFA_offset r12, -32
        0x8d, 5,    // DW_CFA_offset r13, -40
        0x48, // DW_CFA_advance_loc 8
        0x0a, // DW_CFA_remember_state
        0x0b, // DW_CFA_restore_state
        0x44, // DW_CFA_advance_loc 4
        0x8e, 6, // DW_CFA_offset r14, -48
        0x8f, 7, // DW_CFA_offset r15, -56
    ];
    let mut bytes = Vec::with_capacity(cie_insns.len() + fde_insns.len());
    let cie_start = base;
    bytes.extend_from_slice(cie_insns);
    let cie_end = base + bytes.len() as u64;
    let fde_start = cie_end;
    bytes.extend_from_slice(fde_insns);
    let fde_end = base + bytes.len() as u64;

    let fde = FdeInfo {
        fde_addr: base,
        start_ip: 0x40_000,
        end_ip: 0x40_080,
        initial_location: 0x40_000,
        expression_bias: 0,
        lsda: 0,
        cie: CieInfo {
            version: 1,
            addr_size: 8,
            segment_size: 0,
            code_align_factor: 1,
            data_align_factor: -8,
            return_addr_reg: 16,
            has_z_augmentation: true,
            is_signal_frame: false,
            is_b_key_frame: false,
            fde_encoding: DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
            lsda_encoding: 0xff,
            handler: 0,
            initial_insns_start: cie_start,
            initial_insns_end: cie_end,
        },
        insns_start: fde_start,
        insns_end: fde_end,
    };
    (bytes, fde)
}

fn build_eh_frame_hdr_1024() -> (Vec<u8>, u64, u64, u64) {
    // Layout starting at `base`:
    //   [0..12)          .eh_frame_hdr fixed header (version=1, ptr=pcrel sdata4, count=udata4, table=datarel sdata4)
    //   [12..12+8*N)     sorted (start_ip_rel, fde_rel) pairs relative to `hdr_addr`
    //   [eh_off..eh_end) .eh_frame with 1 CIE followed by N FDEs (20 bytes each)
    const COUNT: usize = 1024;
    const BASE: u64 = 0x200_000;
    const CODE_BASE: u64 = 0x300_000;
    let hdr_size = 12 + COUNT * 8;
    let eh_off = hdr_size;
    let cie_bytes: [u8; 20] = [
        16,
        0,
        0,
        0, // length = 16
        0,
        0,
        0,
        0, // CIE_id = 0
        1, // version = 1
        b'z',
        b'R',
        0,    // augmentation "zR\0"
        1,    // code_align = 1
        0x78, // data_align = -8 (SLEB128)
        16,   // return_addr_reg = 16 (RIP)
        1,    // aug_len = 1
        DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
        0x0c,
        7,
        8, // DW_CFA_def_cfa r7, 8
    ];
    let fde_size = 20usize;
    let total = eh_off + cie_bytes.len() + COUNT * fde_size + 4;
    let mut buf = vec![0u8; total];

    let eh_frame_addr = BASE + eh_off as u64;
    // Header
    buf[0] = 1; // version
    buf[1] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
    buf[2] = 0x03; // DW_EH_PE_UDATA4 (DWARF 5 / LSB Core 5.0 §10.5.1)
    buf[3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
    let ptr_field_addr = BASE + 4;
    let eh_rel = (eh_frame_addr as i64 - ptr_field_addr as i64) as i32;
    buf[4..8].copy_from_slice(&eh_rel.to_le_bytes());
    buf[8..12].copy_from_slice(&(COUNT as u32).to_le_bytes());

    buf[eh_off..eh_off + cie_bytes.len()].copy_from_slice(&cie_bytes);

    let fdes_off = eh_off + cie_bytes.len();
    for i in 0..COUNT {
        let fde_off = fdes_off + i * fde_size;
        let fde_addr = BASE + fde_off as u64;
        let func_start = CODE_BASE + (i as u64) * 0x40;
        let ip_rel = (func_start as i64 - BASE as i64) as i32;
        let fde_rel = (fde_addr as i64 - BASE as i64) as i32;
        let pair_off = 12 + i * 8;
        buf[pair_off..pair_off + 4].copy_from_slice(&ip_rel.to_le_bytes());
        buf[pair_off + 4..pair_off + 8].copy_from_slice(&fde_rel.to_le_bytes());

        let cie_ptr = (fde_addr + 4 - eh_frame_addr) as u32;
        let loc_rel = (func_start as i64 - (fde_addr + 8) as i64) as i32;
        buf[fde_off..fde_off + 4].copy_from_slice(&16u32.to_le_bytes());
        buf[fde_off + 4..fde_off + 8].copy_from_slice(&cie_ptr.to_le_bytes());
        buf[fde_off + 8..fde_off + 12].copy_from_slice(&loc_rel.to_le_bytes());
        buf[fde_off + 12..fde_off + 16].copy_from_slice(&0x30u32.to_le_bytes());
        buf[fde_off + 16] = 0; // aug_len = 0
        buf[fde_off + 17] = 0x0e; // DW_CFA_def_cfa_offset 16
        buf[fde_off + 18] = 16;
        buf[fde_off + 19] = 0; // DW_CFA_nop
    }

    (buf, BASE, BASE + hdr_size as u64, BASE + total as u64)
}

fn bench_cfi(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-dwarf/cfi");

    let row8 = build_row(8);
    group.bench_function("register_rules_get_8", |b| {
        b.iter(|| {
            let a = row8.reg_rule(black_box(12));
            let b = row8.reg_rule(black_box(15));
            let c = row8.reg_rule(black_box(25));
            black_box((a, b, c))
        });
    });

    let row20 = build_row(20);
    group.bench_function("register_rules_get_20", |b| {
        b.iter(|| {
            let a = row20.reg_rule(black_box(2));
            let b = row20.reg_rule(black_box(15));
            let c = row20.reg_rule(black_box(25));
            black_box((a, b, c))
        });
    });

    let insert_cols = [20u64, 4, 15, 0, 12, 8, 22, 2, 18, 6, 10, 14, 1, 3, 5, 7];
    group.bench_function("register_rules_insert_16", |b| {
        b.iter(|| {
            let mut row = CfiRegState::new(16, 8, false);
            for (idx, &col) in insert_cols.iter().enumerate() {
                let _ = row.set_reg_rule(black_box(col), RegRule::Offset(-(idx as i64 * 8)));
            }
            black_box(row)
        });
    });

    let row12 = build_row(12);
    group.bench_function("register_rules_iter_12", |b| {
        b.iter(|| {
            let mut sum = 0u64;
            for (reg, rule) in row12.reg_rules() {
                sum = sum.wrapping_add(reg);
                if let RegRule::Offset(off) = rule {
                    sum = sum.wrapping_add(off as u64);
                }
            }
            black_box(sum)
        });
    });

    let (cfi_bytes, fde) = build_cfi_section();
    let cfi_mem = SliceMemory::new(0x10_000, &cfi_bytes);
    let bases = PointerBases::new_64(None);
    group.bench_function("evaluate_cfi_typical", |b| {
        b.iter(|| {
            let res = evaluate_cfi(&cfi_mem, &fde, black_box(0x40_012), &bases);
            check(res.is_ok(), "evaluate_cfi failed");
            res
        });
    });

    group.finish();
}

fn bench_eh_frame(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-dwarf/eh_frame");
    let (hdr_bytes, hdr_addr, hdr_end, sec_end) = build_eh_frame_hdr_1024();
    let hdr_mem = SliceMemory::new(hdr_addr, &hdr_bytes);
    let hdr_bases = PointerBases::new_64(Some(hdr_addr));
    let mut probe_idx = 0u64;
    group.bench_function("parse_and_find_fde_1024", |b| {
        b.iter(|| {
            let ip = 0x300_000 + ((probe_idx & 1023) * 0x40) + 8;
            probe_idx = probe_idx.wrapping_add(37);
            let parsed = parse_eh_frame_hdr(&hdr_mem, hdr_addr, hdr_end, &hdr_bases);
            let hdr = match parsed {
                Ok(h) => h,
                Err(_) => fail("parse_eh_frame_hdr failed"),
            };
            let found = hdr.find_fde(
                &hdr_mem,
                Some((hdr_addr, sec_end)),
                &hdr_bases,
                black_box(ip),
            );
            check(found.is_ok(), "find_fde failed");
            found
        });
    });
    group.finish();
}

fn bench_frame(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-dwarf/frame");
    let frame_row = build_row(12);
    let regs = FixedRegs([0x7fff_0000_1000; 17]);
    let stack_mem = SliceMemory::new(0x7fff_0000_0000, &[0u8; 8192]);
    let locs: [RegisterLocation; 17] = core::array::from_fn(|i| RegisterLocation::Reg(i as i32));
    group.bench_function("apply_registers_x86_64", |b| {
        b.iter(|| {
            let mut next = locs;
            let rules = match FrameRules::new(&frame_row, &stack_mem, &stack_mem, &regs, &locs) {
                Ok(r) => r,
                Err(_) => fail("FrameRules::new failed"),
            };
            check(
                rules.apply_registers(&mut next).is_ok(),
                "apply_registers failed",
            );
            black_box(next)
        });
    });
    group.finish();
}

fn bench_leb128(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-dwarf/leb128");
    // Representative 1-to-5-byte ULEB128 and SLEB128 encodings (DWARF 5 §7.6).
    let leb_data: [u8; 16] = [
        0x08, // uleb 8 (1B)
        0x80, 0x01, // uleb 128 (2B)
        0xe5, 0x8e, 0x26, // uleb 624485 (3B)
        0x78, // sleb -8 (1B)
        0x80, 0x7f, // sleb -128 (2B)
        0x9b, 0xf1, 0x59, // sleb -624485 (3B)
        0xff, 0xff, 0xff, 0x07, // uleb 0x0fff_ffff (4B)
    ];
    let leb_mem = SliceMemory::new(0x5000, &leb_data);
    group.bench_function("decode_uleb_sleb", |b| {
        b.iter(|| {
            let mut addr = 0x5000u64;
            let end = Some(0x5010u64);
            let u1 = read_uleb128(&leb_mem, &mut addr, end);
            let u2 = read_uleb128(&leb_mem, &mut addr, end);
            let u3 = read_uleb128(&leb_mem, &mut addr, end);
            let s1 = read_sleb128(&leb_mem, &mut addr, end);
            let s2 = read_sleb128(&leb_mem, &mut addr, end);
            let s3 = read_sleb128(&leb_mem, &mut addr, end);
            let u4 = read_uleb128(&leb_mem, &mut addr, end);
            black_box((u1, u2, u3, s1, s2, s3, u4))
        });
    });
    group.finish();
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
    targets = bench_cfi, bench_eh_frame, bench_frame, bench_leb128
}
criterion_main!(benches);
