// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use super::*;
use crate::elf::{EM_RISCV, EM_X86_64};

#[test]
fn readelf_rows_and_register_column() {
    let mut p = ReadelfParser::new(EM_X86_64);
    let lines = [
        "Contents of the .eh_frame section:",
        "00000000 0000000000000014 00000000 CIE \"zR\" cf=1 df=-8 ra=16",
        "   LOC           CFA      ra    ",
        "0000000000000000 rsp+8    c-8   ",
        "",
        "00000018 0000000000000014 0000001c FDE cie=00000000 pc=0000000000001000..0000000000001020",
        "",
        "00000030 0000000000000024 00000034 FDE cie=00000000 pc=0000000000002000..0000000000002040",
        "   LOC           CFA      rbx   r10   ra    ",
        "0000000000002000 rsp+8    u     u     c-8   ",
        "0000000000002004 rdi+0    r3 (rbx) c+16  c-8   ",
    ];
    let mut out = Vec::new();
    for l in lines {
        out.extend(p.line(l));
    }
    out.extend(p.flush());
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].rows.len(), 1, "empty FDE takes the CIE row");
    assert_eq!(out[0].rows[0].1.regs.get(&16), Some(&NRule::Off(-8)));
    let r = &out[1].rows[1].1;
    assert_eq!(r.cfa, NCfa::RegOff(5, 0));
    assert_eq!(r.regs.get(&3), Some(&NRule::Reg(3)));
    assert_eq!(r.regs.get(&10), Some(&NRule::Off(16)));
}

#[test]
fn an_unknown_header_does_not_lose_the_previous_fde() {
    let fde = "00000018 00000014 0000001c FDE cie=00000000 pc=";
    let mut readelf = ReadelfParser::new(EM_X86_64);
    assert!(readelf.line("Contents of the .eh_frame section:").is_none());
    assert!(readelf.line(&format!("{fde}1000..1010")).is_none());
    assert_eq!(readelf.line(&format!("{fde}?")).unwrap().start, 0x1000);
    assert!(readelf.flush().is_none());
    let mut llvm = LlvmParser::new(EM_X86_64);
    assert!(llvm.line(".eh_frame contents:").is_none());
    assert!(llvm.line(&format!("{fde}1000...1010")).is_none());
    assert_eq!(llvm.line(&format!("{fde}?")).unwrap().start, 0x1000);
    assert!(llvm.flush().is_none());
}

/// A second section of the same kind has the same offsets.
#[test]
fn only_the_first_section_of_a_kind_is_compared() {
    let mut p = ReadelfParser::new(EM_X86_64);
    let mut out = Vec::new();
    for start in ["1000", "2000"] {
        for line in [
            "Contents of the .eh_frame section:",
            &format!("00000018 00000014 0000001c FDE cie=00000000 pc={start}..2010"),
        ] {
            out.extend(p.line(line));
        }
    }
    out.extend(p.flush());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].start, 0x1000);
}

/// GNU readelf 2.46 prints `.eh_frame_hdr` before `.eh_frame`. The header section must not
/// claim the `Kind::Eh` slot or prevent `.eh_frame` FDEs from being parsed.
#[test]
fn eh_frame_hdr_heading_does_not_mask_eh_frame() {
    let mut re = ReadelfParser::new(EM_X86_64);
    let mut out = Vec::new();
    for line in [
        "Contents of the .eh_frame_hdr section:",
        "  Version: 1",
        "Contents of the .eh_frame section:",
        "00000000 0000000000000014 00000000 CIE \"zR\" cf=1 df=-8 ra=16",
        "   LOC           CFA      ra    ",
        "0000000000000000 rsp+8    c-8   ",
        "00000018 0000000000000014 0000001c FDE cie=00000000 pc=0000000000001000..0000000000001020",
    ] {
        out.extend(re.line(line));
    }
    out.extend(re.flush());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, Some(Kind::Eh));
    assert_eq!(out[0].start, 0x1000);

    let mut ll = LlvmParser::new(EM_X86_64);
    let mut ll_out = Vec::new();
    for line in [
        ".eh_frame_hdr contents:",
        ".eh_frame contents:",
        "00000018 00000014 0000001c FDE cie=00000000 pc=00001000...00001020",
        "  0x1000: CFA=RSP+8: RIP=[CFA-8]",
    ] {
        ll_out.extend(ll.line(line));
    }
    ll_out.extend(ll.flush());
    assert_eq!(ll_out.len(), 1);
    assert_eq!(ll_out[0].kind, Some(Kind::Eh));
    assert_eq!(ll_out[0].start, 0x1000);
}

/// DWARF 5 §6.4.1: a row always has a CFA rule, but need not name a register.
#[test]
fn readelf_rows_with_only_a_cfa() {
    let mut p = ReadelfParser::new(EM_X86_64);
    let mut out = Vec::new();
    for line in [
        "Contents of the .eh_frame section:",
        "00000000 0000000000000010 00000000 CIE \"zR\" cf=1 df=-8 ra=16",
        "   LOC           CFA      ",
        "0000000000000000 rsp+8    ",
        "",
        "00000014 0000000000000010 00000018 FDE cie=00000000 pc=0000000000001000..0000000000001010",
        "",
        "00000028 0000000000000014 0000002c FDE cie=00000000 pc=0000000000002000..0000000000002010",
        "   LOC           CFA      ",
        "0000000000002000 rsp+8    ",
        "0000000000002004 rsp+16   ",
    ] {
        out.extend(p.line(line));
    }
    out.extend(p.flush());
    let row = |off| NRow {
        cfa: NCfa::RegOff(7, off),
        regs: BTreeMap::new(),
    };
    assert_eq!(out[0].rows, [(0x1000, row(8))]);
    assert_eq!(out[1].rows, [(0x2000, row(8)), (0x2004, row(16))]);
}

/// DWARF 5 §6.4.2.3: an undefined register differs from one with a saved value.
#[test]
fn readelf_undefined_registers_are_compared() {
    let row = |cfa, regs: &[(u64, NRule)]| NRow {
        cfa: NCfa::RegOff(7, cfa),
        regs: regs.iter().copied().collect(),
    };
    let same = |mut rust: NRow, mut oracle: NRow| {
        normalize_for_readelf(&mut rust, &mut oracle);
        rust == oracle
    };
    let undefined = &[(3, NRule::Undef)][..];
    let saved = &[(3, NRule::Off(-16))][..];
    assert!(same(row(8, undefined), row(8, undefined)));
    // readelf prints `u` before the first rule.
    assert!(same(row(8, &[]), row(8, undefined)));
    assert!(!same(row(8, undefined), row(8, &[])));
    assert!(!same(row(8, undefined), row(8, saved)));
    assert!(!same(row(8, saved), row(8, undefined)));
    // Offsets are cut to an int only where readelf did so.
    assert!(same(row(0x1_0000_0008, &[]), row(8, &[])));
    assert!(!same(row(8, &[]), row(0x1_0000_0008, &[])));
}

/// AADWARF64 §4.1: RA_SIGN_STATE is column 34, and its values from 3 are reserved.
#[test]
fn llvm_signing_states() {
    for (text, expected) in [("0", None), ("1", Some(1)), ("2", Some(1)), ("3", Some(3))] {
        let (row, ..) = parse_llvm_row(183, &format!("CFA=WSP+16: RA_SIGN_STATE={text}"));
        assert_eq!(row.regs.get(&34).copied(), expected.map(NRule::Const));
    }
}

#[test]
fn llvm_rows_with_expressions() {
    let mut p = LlvmParser::new(EM_X86_64);
    let lines = [
        ".eh_frame contents:",
        "00000030 00000024 00000034 FDE cie=00000000 pc=00004020...000046b0",
        "  0x4020: CFA=RSP+16: RIP=[CFA-8]",
        "  0x4030: CFA=DW_OP_breg7 RSP+8, DW_OP_breg16 RIP+0, DW_OP_plus: RBX=[CFA], RSI=RBX, RAX=[DW_OP_breg7 RSP+8, DW_OP_deref], RDX=DW_OP_lit0, DW_OP_lit1, RIP=undefined",
    ];
    let mut out = Vec::new();
    for l in lines {
        out.extend(p.line(l));
    }
    out.extend(p.flush());
    let rows = &out[0].rows;
    assert_eq!(rows[0].1.cfa, NCfa::RegOff(7, 16));
    let r = &rows[1].1;
    assert_eq!(r.cfa, NCfa::Expr);
    assert_eq!(r.regs.get(&3), Some(&NRule::Off(0)));
    assert_eq!(r.regs.get(&4), Some(&NRule::Reg(3)));
    assert_eq!(r.regs.get(&0), Some(&NRule::Expr));
    assert_eq!(r.regs.get(&1), Some(&NRule::ValExpr));
    assert_eq!(r.regs.get(&16), Some(&NRule::Undef));
    assert!(out[0].unmapped.is_empty() && out[0].unparsed.is_empty());
}

#[test]
fn readelf_riscv_two_ra_columns_are_in_register_order() {
    let mut p = ReadelfParser::new(EM_RISCV);
    for line in [
        "Contents of the .eh_frame section:",
        "00000000 0000000000000010 00000000 CIE \"zR\" cf=1 df=-8 ra=5",
        "00000014 0000000000000018 00000018 FDE cie=00000000 pc=0000000000001000..0000000000001002",
        "   LOC           CFA      ra    gp    ra    t1",
        "0000000000001000 sp+0     c-8   c-24  c-16  c-32",
    ] {
        assert!(p.line(line).is_none());
    }
    let fde = p.flush().unwrap();
    let row = &fde.rows[0].1;
    assert_eq!(row.regs.get(&1), Some(&NRule::Off(-8)));
    assert_eq!(row.regs.get(&5), Some(&NRule::Off(-16)));
}

#[test]
fn readelf_riscv_single_ra_keeps_one_assignment_for_the_fde() {
    let row = |reg, off| NRow {
        cfa: NCfa::RegOff(2, 16),
        regs: BTreeMap::from([(reg, NRule::Off(off))]),
    };
    let mut p = ReadelfParser::new(EM_RISCV);
    for line in [
        "Contents of the .eh_frame section:",
        "00000000 0000000000000010 00000000 CIE \"zR\" cf=1 df=-8 ra=5",
        "00000014 0000000000000018 00000018 FDE cie=00000000 pc=0000000000001000..0000000000001004",
        "   LOC           CFA      ra",
        "0000000000001000 sp+16    c-8",
        "0000000000001002 sp+16    c-16",
    ] {
        assert!(p.line(line).is_none());
    }
    let fde = p.flush().unwrap();
    let alt = fde.readelf_alt_ra.unwrap();
    assert_eq!(alt, 5);
    let points = [0x1000, 0x1002];
    let mut rows = fde.rows;
    let x1_rows = [(0x1000, row(1, -8)), (0x1002, row(1, -16))];
    assert_eq!(rows, x1_rows);
    let mixed_rows = [(0x1000, row(5, -8)), (0x1002, row(1, -16))];
    resolve_readelf_ra(alt, &points, &mixed_rows, &mut rows);
    assert_eq!(rows, x1_rows);
    let x5_rows = [(0x1000, row(5, -8)), (0x1002, row(5, -16))];
    resolve_readelf_ra(alt, &points, &x5_rows, &mut rows);
    assert_eq!(rows, x5_rows);
}

#[test]
fn large_fdes_bound_collected_rows_on_both_sides() {
    use reunwind_core::ByteOrder;
    use reunwind_dwarf::{CieInfo, FdeInfo, PointerBases};

    // Parser caps both readelf and llvm-dwarfdump rows at MAX_ORACLE_ROWS.
    let mut re = ReadelfParser::new(EM_X86_64);
    re.line("Contents of the .eh_frame section:");
    re.line("00000018 00000020 0000001c FDE cie=00000000 pc=00001000..00010000");
    re.line("   LOC           CFA      ra");
    for i in 0..=(MAX_ORACLE_ROWS + 10) {
        let line = format!("{:016x} rsp+8    c-8", 0x1000 + i);
        re.line(&line);
    }
    let fde = re.flush().unwrap();
    assert!(fde.rows_truncated);
    assert_eq!(fde.rows.len(), MAX_ORACLE_ROWS);

    let mut ll = LlvmParser::new(EM_X86_64);
    ll.line(".eh_frame contents:");
    ll.line("00000018 00000020 0000001c FDE cie=00000000 pc=00001000...00010000");
    for i in 0..=(MAX_ORACLE_ROWS + 10) {
        let line = format!("  0x{:x}: CFA=RSP+8: RIP=[CFA-8]", 0x1000 + i);
        ll.line(&line);
    }
    let fde = ll.flush().unwrap();
    assert!(fde.rows_truncated);
    assert_eq!(fde.rows.len(), MAX_ORACLE_ROWS);

    // rust_rows stops evaluating past MAX_ORACLE_ROWS and flags truncation.
    let mut insns = vec![0x0c, 7, 8]; // DW_CFA_def_cfa rsp, 8
    insns.resize(insns.len() + MAX_ORACLE_ROWS + 11, 0x41); // DW_CFA_advance_loc 1
    let mut img = Image::new(ByteOrder::Little);
    img.add(0x8000, insns.clone());
    let f = FdeRec {
        kind: Kind::Eh,
        off: 0x18,
        info: FdeInfo {
            fde_addr: 0x8000,
            start_ip: 0x1000,
            end_ip: 0x1000 + (MAX_ORACLE_ROWS as u64) + 100,
            initial_location: 0x1000,
            expression_bias: 0,
            lsda: 0,
            insns_start: 0x8000,
            insns_end: 0x8000 + insns.len() as u64,
            cie: CieInfo {
                version: 1,
                addr_size: 8,
                segment_size: 0,
                code_align_factor: 1,
                data_align_factor: -8,
                return_addr_reg: 16,
                has_z_augmentation: false,
                is_signal_frame: false,
                is_b_key_frame: false,
                fde_encoding: 0,
                lsda_encoding: 0xff,
                handler: 0,
                initial_insns_start: 0x8000,
                initial_insns_end: 0x8000,
            },
        },
        live: true,
    };
    let (rows, truncated) = rust_rows(&f, &img, &PointerBases::default()).unwrap();
    assert!(truncated);
    assert_eq!(rows.len(), MAX_ORACLE_ROWS);
}

#[test]
fn readelf_cie_unmapped_names_propagate_to_empty_fde() {
    let mut p = ReadelfParser::new(EM_X86_64);
    for line in [
        "Contents of the .eh_frame section:",
        "00000000 00000014 00000000 CIE \"zR\" cf=1 df=-8 ra=16",
        "   LOC           CFA      ra",
        "0000000000000000 bogus+8  c-8",
        "00000018 00000010 0000001c FDE cie=00000000 pc=00001000..00001010",
    ] {
        assert!(p.line(line).is_none());
    }
    let fde = p.flush().unwrap();
    assert_eq!(fde.unmapped, vec!["bogus".to_string()]);
}

#[test]
#[cfg_attr(miri, ignore = "spawns external sh process")]
fn run_streaming_timeout_kills_process_group_including_grandchildren() {
    use std::time::Instant;

    let started = Instant::now();
    let args = vec![
        OsString::from("-c"),
        OsString::from("sleep 30 & echo ready; sleep 30"),
    ];
    let mut lines = Vec::new();
    let res = run_streaming("sh", &args, 1, |line| lines.push(line.to_owned()));
    let elapsed = started.elapsed();
    let err = res.expect_err("expected timeout");
    assert!(
        err.contains("timed out after 1s"),
        "unexpected error: {err}"
    );
    assert!(
        elapsed.as_secs() < 5,
        "grandchild kept pipes open past timeout: {elapsed:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "spawns external sh process")]
fn run_streaming_reports_nonzero_exit_and_oversized_line() {
    let args = vec![OsString::from("-c"), OsString::from("echo ok; exit 7")];
    let mut lines = Vec::new();
    let res = run_streaming("sh", &args, 5, |line| lines.push(line.to_owned())).unwrap();
    assert!(!res.0);
    assert_eq!(lines, vec!["ok\n"]);

    // Exceeding the 1 MiB logical line cap fails instead of silently truncating.
    let args = vec![
        OsString::from("-c"),
        OsString::from("head -c 1100000 /dev/zero | tr '\\0' 'a'; printf '\\ntail\\n'"),
    ];
    let mut seen = Vec::new();
    let err = run_streaming("sh", &args, 5, |line| seen.push(line.to_owned())).unwrap_err();
    assert!(err.contains("exceeded"), "unexpected error: {err}");
    assert_eq!(seen, vec!["tail\n"]);
}
