// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Independent walkers over `.eh_frame` / `.debug_frame` records and CFA programs, used to
//! inventory what producers emit and to cross-check reunwind's own parsers.

use std::collections::{BTreeMap, BTreeSet};

use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory};
use reunwind_dwarf::{CfaRule, CfiRegState, RegRule};

/// Which call frame section a record lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Eh,
    Debug,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Eh => "eh_frame",
            Kind::Debug => "debug_frame",
        }
    }
}

/// Header of one record found by walking a section (DWARF 5 §6.4.1, §7.4; LSB Core 5.0
/// §10.6.1).
#[derive(Clone, Debug)]
pub enum RawRecord {
    Cie {
        off: u64,
        end: u64,
        dwarf64: bool,
    },
    Fde {
        off: u64,
        end: u64,
        dwarf64: bool,
        cie_ptr: u64,
    },
}

/// Result of walking the record headers of a section.
#[derive(Debug, Default)]
pub struct Walk {
    pub records: Vec<RawRecord>,
    /// Offset of the zero terminator, if any.
    pub terminator: Option<u64>,
    /// Bytes after the terminator: (count, number of non-zero bytes).
    pub after_terminator: (u64, u64),
    /// Zero-length entries skipped in `.debug_frame`.
    pub zero_entries: u64,
    /// Problems that stopped the walk: (offset, description).
    pub stop: Option<(u64, String)>,
}

/// Initial length escape for 64-bit DWARF (DWARF 5 §7.4).
const DWARF64_ESCAPE: u32 = 0xffff_ffff;
/// Lowest reserved initial length value (DWARF 5 §7.2.2).
const RESERVED_LENGTH: u32 = 0xffff_fff0;

/// Walk the record headers of a call frame section held in `sec`.
pub fn walk_records(sec: &[u8], kind: Kind, endian: ByteOrder) -> Walk {
    let mem = SliceMemory::with_byte_order(0, sec, endian);
    let mut w = Walk::default();
    let len = sec.len() as u64;
    let mut cur = 0u64;
    while cur < len {
        if len - cur < 4 {
            w.stop = Some((cur, format!("{} trailing bytes", len - cur)));
            break;
        }
        let Ok(len32) = mem.read_u32(cur) else { break };
        if len32 == 0 {
            if kind == Kind::Eh {
                w.terminator = Some(cur);
                let rest = sec.get(usize::try_from(cur + 4).unwrap_or(usize::MAX)..);
                let rest = rest.unwrap_or(&[]);
                w.after_terminator = (
                    rest.len() as u64,
                    rest.iter().filter(|&&b| b != 0).count() as u64,
                );
                break;
            }
            w.zero_entries += 1;
            cur += 4;
            continue;
        }
        let (body_len, hdr, dwarf64) = if len32 == DWARF64_ESCAPE {
            let Ok(l) = mem.read_u64(cur + 4) else {
                w.stop = Some((cur, "truncated 64-bit length".into()));
                break;
            };
            (l, 12u64, true)
        } else if len32 >= RESERVED_LENGTH {
            w.stop = Some((cur, format!("reserved initial length {len32:#x}")));
            break;
        } else {
            (u64::from(len32), 4u64, false)
        };
        let Some(end) = cur
            .checked_add(hdr)
            .and_then(|v| v.checked_add(body_len))
            .filter(|&e| e <= len)
        else {
            w.stop = Some((
                cur,
                format!("record length {body_len:#x} overruns section end {len:#x}"),
            ));
            break;
        };
        let id_off = cur + hdr;
        // LSB Core 5.0 §§10.6.1.1–2, DWARF 5 §6.4.1.
        let wide_id = kind == Kind::Debug && dwarf64;
        let id = if wide_id {
            mem.read_u64(id_off).ok()
        } else {
            mem.read_u32(id_off).ok().map(u64::from)
        };
        let Some(id) = id.filter(|_| id_off + if wide_id { 8 } else { 4 } <= end) else {
            w.stop = Some((cur, "record too short for CIE id".into()));
            break;
        };
        let is_cie = match kind {
            Kind::Eh => id == 0,
            Kind::Debug => {
                if dwarf64 {
                    id == u64::MAX
                } else {
                    id == u64::from(u32::MAX)
                }
            }
        };
        w.records.push(if is_cie {
            RawRecord::Cie {
                off: cur,
                end,
                dwarf64,
            }
        } else {
            RawRecord::Fde {
                off: cur,
                end,
                dwarf64,
                cie_ptr: id,
            }
        });
        cur = end;
    }
    w
}

/// CIE fields decoded independently of reunwind (DWARF 5 §6.4.1, LSB Core 5.0 §10.6.1.1).
#[derive(Clone, Debug, Default)]
pub struct CieHdr {
    pub version: u8,
    pub augmentation: String,
    pub addr_size: Option<u8>,
    pub segment_size: Option<u8>,
    pub code_align: u64,
    pub data_align: i64,
    pub ra: u64,
    pub fde_enc: Option<u8>,
    pub lsda_enc: Option<u8>,
    pub pers_enc: Option<u8>,
    /// Offset (within the section) of the personality pointer field.
    pub pers_off: Option<u64>,
    pub signal: bool,
    pub bkey: bool,
    pub mte_tagged: bool,
    /// Signed with PAuth_LR ('N', AADWARF64 §4.3).
    pub pauth_lr: bool,
    /// Augmentation characters this decoder does not know.
    pub unknown_aug: String,
    /// Section offset of the first initial instruction.
    pub insns_off: u64,
}

/// Read an unsigned LEB128 value (DWARF 5 §7.6).
pub fn uleb(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *b.get(*pos)?;
        *pos += 1;
        // The tenth byte can hold only the highest bit of a u64 (DWARF 5 §7.6).
        if shift == 63 && byte > 1 {
            return None;
        }
        v |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
}

/// Read a signed LEB128 value (DWARF 5 §7.6).
pub fn sleb(b: &[u8], pos: &mut usize) -> Option<i64> {
    let mut v = 0i64;
    let mut shift = 0u32;
    loop {
        let byte = *b.get(*pos)?;
        *pos += 1;
        // The tenth byte must sign-extend the highest bit of an i64 (DWARF 5 §7.6).
        if shift == 63 && byte != 0 && byte != 0x7f {
            return None;
        }
        v |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                v |= -1i64 << shift;
            }
            return Some(v);
        }
    }
}

/// Size of an encoded pointer with format nibble `enc & 0x0f`, or `None` for LEB128 forms
/// (LSB Core 5.0 §10.5, Table 10-5).
pub fn enc_size(enc: u8, addr_size: u8) -> Option<usize> {
    match enc & 0x0f {
        0x00 => Some(usize::from(addr_size)),
        0x02 | 0x0a => Some(2),
        0x03 | 0x0b => Some(4),
        0x04 | 0x0c => Some(8),
        _ => None,
    }
}

fn skip_encoded(b: &[u8], pos: &mut usize, enc: u8, addr_size: u8, sec_off: u64) -> Option<()> {
    // DW_EH_PE_omit (0xff) carries no operand (LSB Core 5.0 §10.5).
    if enc == 0xff {
        return Some(());
    }
    // Reserved application nibbles 0x60 and 0x70 (LSB Core 5.0 §10.5, Table 10-6).
    if matches!(enc & 0x70, 0x60 | 0x70) {
        return None;
    }
    // DW_EH_PE_aligned aligns the field to the address size (LSB Core 5.0 §10.5).
    if enc & 0x70 == 0x50 {
        let a = u64::from(addr_size);
        if a == 0 {
            return None;
        }
        let abs = sec_off.checked_add(*pos as u64)?;
        *pos += usize::try_from((a - abs % a) % a).ok()?;
    }
    match enc_size(enc, addr_size) {
        Some(n) => {
            b.get(*pos..*pos + n)?;
            *pos += n;
        }
        None => match enc & 0x0f {
            0x01 => {
                uleb(b, pos)?;
            }
            0x09 => {
                sleb(b, pos)?;
            }
            _ => return None,
        },
    }
    Some(())
}

/// Decode the CIE at section offset `off` (record bytes `sec[off..end]`).
pub fn decode_cie(
    sec: &[u8],
    off: u64,
    end: u64,
    dwarf64: bool,
    kind: Kind,
    default_addr_size: u8,
) -> Result<CieHdr, String> {
    let rec = sec
        .get(usize::try_from(off).map_err(|_| "offset")?..usize::try_from(end).map_err(|_| "end")?)
        .ok_or("record out of section")?;
    // LSB Core 5.0 §10.6.1.1, DWARF 5 §6.4.1.
    let mut pos: usize = match (dwarf64, kind) {
        (false, _) => 4 + 4,
        (true, Kind::Eh) => 12 + 4,
        (true, Kind::Debug) => 12 + 8,
    };
    let mut h = CieHdr {
        version: *rec.get(pos).ok_or("truncated version")?,
        ..CieHdr::default()
    };
    pos += 1;
    let aug_end = rec
        .get(pos..)
        .and_then(|r| r.iter().position(|&c| c == 0))
        .ok_or("unterminated augmentation")?;
    h.augmentation = String::from_utf8_lossy(&rec[pos..pos + aug_end]).into_owned();
    pos += aug_end + 1;
    let aug = h.augmentation.clone();
    // The pointer comes before a version 4 address_size, so its size is the target's.
    if aug.starts_with("eh") {
        pos += usize::from(default_addr_size);
    }
    let mut addr_size = default_addr_size;
    if h.version >= 4 {
        let a = *rec.get(pos).ok_or("truncated address_size")?;
        // DWARF 5 §7.4: address_size is the target pointer size, 4 or 8 on every
        // supported target; 0 would divide by zero in aligned skipping.
        if a != 4 && a != 8 {
            return Err("bad address_size".into());
        }
        let s = *rec.get(pos + 1).ok_or("truncated segment_selector_size")?;
        h.addr_size = Some(a);
        h.segment_size = Some(s);
        addr_size = a;
        pos += 2;
    }
    h.code_align = uleb(rec, &mut pos).ok_or("truncated code_alignment_factor")?;
    h.data_align = sleb(rec, &mut pos).ok_or("truncated data_alignment_factor")?;
    h.ra = if h.version == 1 {
        let r = *rec.get(pos).ok_or("truncated return_address_register")?;
        pos += 1;
        u64::from(r)
    } else {
        uleb(rec, &mut pos).ok_or("truncated return_address_register")?
    };
    if let Some(rest) = aug.strip_prefix('z') {
        let alen = uleb(rec, &mut pos).ok_or("truncated augmentation length")?;
        let data_end = pos
            .checked_add(usize::try_from(alen).map_err(|_| "augmentation length")?)
            .filter(|&e| e <= rec.len())
            .ok_or("augmentation data overruns CIE")?;
        let mut p = pos;
        let mut known = true;
        for c in rest.chars() {
            match c {
                'R' if known => {
                    h.fde_enc = Some(*rec.get(p).ok_or("truncated R")?);
                    p += 1;
                }
                'L' if known => {
                    h.lsda_enc = Some(*rec.get(p).ok_or("truncated L")?);
                    p += 1;
                }
                'P' if known => {
                    let enc = *rec.get(p).ok_or("truncated P")?;
                    p += 1;
                    h.pers_enc = Some(enc);
                    h.pers_off = Some(off + p as u64);
                    skip_encoded(rec, &mut p, enc, addr_size, off).ok_or("bad P pointer")?;
                }
                'S' if known => h.signal = true,
                'B' if known => h.bkey = true,
                'G' if known => h.mte_tagged = true,
                'N' if known => h.pauth_lr = true,
                other => {
                    known = false;
                    h.unknown_aug.push(other);
                }
            }
            if p > data_end {
                return Err("augmentation fields overrun augmentation data".into());
            }
        }
        pos = data_end;
    } else {
        for c in aug.trim_start_matches("eh").chars() {
            match c {
                'S' => h.signal = true,
                'B' => h.bkey = true,
                'G' => h.mte_tagged = true,
                'N' => h.pauth_lr = true,
                other => h.unknown_aug.push(other),
            }
        }
    }
    h.insns_off = off + pos as u64;
    Ok(h)
}

// CFA opcode values (DWARF 5 §7.24, Table 7.29; GNU, AArch64, and LLVM extensions).
const OPS: [(u8, &str); 31] = [
    (0x00, "nop"),
    (0x01, "set_loc"),
    (0x02, "advance_loc1"),
    (0x03, "advance_loc2"),
    (0x04, "advance_loc4"),
    (0x05, "offset_extended"),
    (0x06, "restore_extended"),
    (0x07, "undefined"),
    (0x08, "same_value"),
    (0x09, "register"),
    (0x0a, "remember_state"),
    (0x0b, "restore_state"),
    (0x0c, "def_cfa"),
    (0x0d, "def_cfa_register"),
    (0x0e, "def_cfa_offset"),
    (0x0f, "def_cfa_expression"),
    (0x10, "expression"),
    (0x11, "offset_extended_sf"),
    (0x12, "def_cfa_sf"),
    (0x13, "def_cfa_offset_sf"),
    (0x14, "val_offset"),
    (0x15, "val_offset_sf"),
    (0x16, "val_expression"),
    // DW_CFA_MIPS_advance_loc8 (GNU).
    (0x1d, "MIPS_advance_loc8"),
    // DW_CFA_AARCH64_set_ra_state (AADWARF64 §4.4, 2025Q4).
    (0x2b, "AARCH64_set_ra_state"),
    // DW_CFA_AARCH64_negate_ra_state_with_pc (AADWARF64 §4.4, 2024Q3).
    (0x2c, "AARCH64_negate_ra_state_with_pc"),
    // DW_CFA_GNU_window_save on SPARC / DW_CFA_AARCH64_negate_ra_state (AADWARF64 §4.4).
    (0x2d, "GNU_window_save|AARCH64_negate_ra_state"),
    // DW_CFA_GNU_args_size and DW_CFA_GNU_negative_offset_extended (LSB Core 5.0 §10.5.2).
    (0x2e, "GNU_args_size"),
    (0x2f, "GNU_negative_offset_extended"),
    // DW_CFA_LLVM_def_aspace_cfa / _sf (LLVM AMDGPU extension).
    (0x30, "LLVM_def_aspace_cfa"),
    (0x31, "LLVM_def_aspace_cfa_sf"),
];

pub fn op_name(op: u8) -> &'static str {
    match op & 0xc0 {
        0x40 => "advance_loc",
        0x80 => "offset",
        0xc0 => "restore",
        _ => OPS
            .iter()
            .find(|(v, _)| *v == op)
            .map_or("unknown", |(_, n)| n),
    }
}

/// What the opcode walker found in one CFA program.
#[derive(Clone, Debug, Default)]
pub struct OpStats {
    pub ops: BTreeMap<&'static str, u64>,
    pub unknown: Option<(u8, u64)>,
    pub truncated: Option<(u8, u64)>,
    pub max_depth: usize,
    pub restore_underflow: Option<u64>,
    pub depth_at_end: usize,
    pub past_end: Option<(u64, u64)>,
    pub loc_backwards: Option<u64>,
    pub regs_high: BTreeSet<u64>,
    pub cfa_offset_without_reg: Option<u64>,
    pub cfa_offset_out_of_range: Option<(u64, u8, u64)>,
    pub cfa_offset_after_expr: Option<u64>,
    pub cfa_register_without_rule: Option<u64>,
    pub cfa_register_after_expr: Option<u64>,
    pub cie_advances: bool,
    pub cie_state_ops: bool,
    pub set_loc_unsupported: Option<u8>,
}

/// Parameters for walking one CFA program.
#[derive(Clone, Copy, Debug)]
pub struct ProgCtx {
    pub endian: ByteOrder,
    pub is_cie: bool,
    pub code_align: u64,
    pub fde_enc: u8,
    pub addr_size: u8,
    pub segment_size: u8,
    pub start_loc: u64,
    pub end_loc: u64,
    /// Whether a CFA register rule is in force at program start (from the CIE).
    pub cfa_reg_defined: bool,
    /// Section address of the first program byte (for PC-relative `DW_CFA_set_loc`).
    pub prog_addr: u64,
}

// Rows saved deeper than this are not tracked. Producers stay below 8.
// Use a smaller cap under Miri so the deep-nesting test exercises the same overflow path quickly.
const MAX_SAVED: usize = if cfg!(miri) { 32 } else { 1 << 12 };

/// Walk a CFA program, decoding operands per DWARF 5 §6.4.2 and §7.24.
pub fn walk_ops(prog: &[u8], ctx: &ProgCtx) -> OpStats {
    let mut st = OpStats::default();
    let mut pos = 0usize;
    let mut loc = ctx.start_loc;
    let mut depth = 0usize;
    let mut cfa_reg = ctx.cfa_reg_defined;
    let mut cfa_expr = false;
    // CFA rule kinds saved by DW_CFA_remember_state (DWARF 5 §6.4.2.4).
    let mut saved: Vec<(bool, bool)> = Vec::new();
    let note_reg = |st: &mut OpStats, r: u64| {
        // Retain the audit's inventory of columns above the original dense register map.
        if r >= 40 {
            st.regs_high.insert(r);
        }
    };
    while pos < prog.len() {
        let at = ctx.prog_addr + pos as u64;
        let op = prog[pos];
        pos += 1;
        let name = op_name(op);
        if !matches!(name, "nop" | "advance_loc" | "offset" | "restore") {
            *st.ops.entry(name).or_default() += 1;
        }
        let mut advance = |st: &mut OpStats, delta: u64| {
            if ctx.is_cie {
                st.cie_advances = true;
                return;
            }
            let step = delta.saturating_mul(ctx.code_align);
            loc = loc.saturating_add(step);
            if loc > ctx.end_loc && st.past_end.is_none() {
                st.past_end = Some((at, loc));
            }
        };
        macro_rules! need {
            ($e:expr) => {
                match $e {
                    Some(v) => v,
                    None => {
                        st.truncated = Some((op, at));
                        break;
                    }
                }
            };
        }
        match op & 0xc0 {
            0x40 => advance(&mut st, u64::from(op & 0x3f)),
            0x80 => {
                note_reg(&mut st, u64::from(op & 0x3f));
                need!(uleb(prog, &mut pos));
            }
            0xc0 => {
                note_reg(&mut st, u64::from(op & 0x3f));
                if ctx.is_cie {
                    st.cie_state_ops = true;
                }
            }
            _ => match op {
                0x00 => {}
                0x01 => {
                    let seg = usize::from(ctx.segment_size);
                    if seg != 0 {
                        need!(prog.get(pos..pos + seg));
                        pos += seg;
                    }
                    let appl = ctx.fde_enc & 0xf0;
                    if !matches!(appl, 0x00 | 0x10) {
                        st.set_loc_unsupported = Some(ctx.fde_enc);
                        break;
                    }
                    let field_pos = pos;
                    let raw = match ctx.fde_enc & 0x0f {
                        0x01 => need!(uleb(prog, &mut pos)),
                        0x09 => need!(sleb(prog, &mut pos)) as u64,
                        _ => {
                            let Some(size) =
                                enc_size(ctx.fde_enc, ctx.addr_size).filter(|&s| s > 0)
                            else {
                                st.set_loc_unsupported = Some(ctx.fde_enc);
                                break;
                            };
                            let bytes = need!(prog.get(pos..pos + size));
                            let mut val = need!(ctx.endian.unsigned(bytes));
                            if ctx.fde_enc & 0x08 != 0 && size < 8 {
                                let shift = 64 - 8 * size as u32;
                                val = (((val << shift) as i64) >> shift) as u64;
                            }
                            pos += size;
                            val
                        }
                    };
                    let new = if appl == 0x10 {
                        (ctx.prog_addr + field_pos as u64).wrapping_add(raw)
                    } else {
                        raw
                    };
                    let new = if ctx.addr_size == 4 {
                        new & u64::from(u32::MAX)
                    } else {
                        new
                    };
                    if ctx.is_cie {
                        st.cie_advances = true;
                    } else {
                        if new < loc {
                            st.loc_backwards.get_or_insert(at);
                        }
                        loc = new;
                        if loc > ctx.end_loc && st.past_end.is_none() {
                            st.past_end = Some((at, loc));
                        }
                    }
                }
                0x02 => {
                    let d = need!(prog.get(pos));
                    pos += 1;
                    advance(&mut st, u64::from(*d));
                }
                0x03 => {
                    let delta = need!(ctx.endian.u16(prog, pos));
                    pos += 2;
                    advance(&mut st, u64::from(delta));
                }
                0x04 => {
                    let delta = need!(ctx.endian.u32(prog, pos));
                    pos += 4;
                    advance(&mut st, u64::from(delta));
                }
                0x1d => {
                    let delta = need!(ctx.endian.u64(prog, pos));
                    pos += 8;
                    advance(&mut st, delta);
                }
                0x05 | 0x14 | 0x2f => {
                    let r = need!(uleb(prog, &mut pos));
                    note_reg(&mut st, r);
                    need!(uleb(prog, &mut pos));
                }
                0x11 | 0x15 => {
                    let r = need!(uleb(prog, &mut pos));
                    note_reg(&mut st, r);
                    need!(sleb(prog, &mut pos));
                }
                0x06..=0x08 => {
                    let r = need!(uleb(prog, &mut pos));
                    note_reg(&mut st, r);
                    if op == 0x06 && ctx.is_cie {
                        st.cie_state_ops = true;
                    }
                }
                0x09 => {
                    let r = need!(uleb(prog, &mut pos));
                    note_reg(&mut st, r);
                    let r2 = need!(uleb(prog, &mut pos));
                    note_reg(&mut st, r2);
                }
                0x0a => {
                    if depth < MAX_SAVED {
                        saved.push((cfa_reg, cfa_expr));
                    }
                    depth += 1;
                    st.max_depth = st.max_depth.max(depth);
                    if ctx.is_cie {
                        st.cie_state_ops = true;
                    }
                }
                0x0b => {
                    if depth == 0 {
                        st.restore_underflow.get_or_insert(at);
                    } else {
                        depth -= 1;
                    }
                    if depth < MAX_SAVED
                        && let Some((r, e)) = saved.pop()
                    {
                        cfa_reg = r;
                        cfa_expr = e;
                    }
                    if ctx.is_cie {
                        st.cie_state_ops = true;
                    }
                }
                0x0c | 0x0e => {
                    // DWARF 5 §6.4.2.2. Both instructions give the offset
                    // as an unsigned, unfactored ULEB128 operand.
                    if op == 0x0c {
                        need!(uleb(prog, &mut pos));
                    }
                    let offset = need!(uleb(prog, &mut pos));
                    if i64::try_from(offset).is_err() {
                        st.cfa_offset_out_of_range.get_or_insert((at, op, offset));
                    }
                    if op == 0x0e {
                        if cfa_expr {
                            st.cfa_offset_after_expr.get_or_insert(at);
                        } else if !cfa_reg {
                            st.cfa_offset_without_reg.get_or_insert(at);
                        }
                        continue;
                    }
                    cfa_reg = true;
                    cfa_expr = false;
                }
                0x12 => {
                    need!(uleb(prog, &mut pos));
                    need!(sleb(prog, &mut pos));
                    cfa_reg = true;
                    cfa_expr = false;
                }
                0x0d => {
                    need!(uleb(prog, &mut pos));
                    // DW_CFA_def_cfa_register keeps the old offset, so DWARF 5 §6.4.2.2 wants
                    // a register rule in force; GCC 9 RISC-V CIEs and libgcrypt use it without
                    // one, and unwinders take the last offset given (zero if none).
                    if cfa_expr {
                        st.cfa_register_after_expr.get_or_insert(at);
                    } else if !cfa_reg {
                        st.cfa_register_without_rule.get_or_insert(at);
                    }
                    cfa_reg = true;
                    cfa_expr = false;
                }
                0x13 => {
                    need!(sleb(prog, &mut pos));
                    if cfa_expr {
                        st.cfa_offset_after_expr.get_or_insert(at);
                    } else if !cfa_reg {
                        st.cfa_offset_without_reg.get_or_insert(at);
                    }
                }
                0x0f => {
                    let l = need!(uleb(prog, &mut pos));
                    pos = need!(usize::try_from(l).ok().and_then(|l| pos.checked_add(l)));
                    need!((pos <= prog.len()).then_some(()));
                    cfa_reg = false;
                    cfa_expr = true;
                }
                0x10 | 0x16 => {
                    let r = need!(uleb(prog, &mut pos));
                    note_reg(&mut st, r);
                    let l = need!(uleb(prog, &mut pos));
                    pos = need!(usize::try_from(l).ok().and_then(|l| pos.checked_add(l)));
                    need!((pos <= prog.len()).then_some(()));
                }
                0x2b => {
                    need!(uleb(prog, &mut pos));
                    need!(sleb(prog, &mut pos));
                }
                0x2c | 0x2d => {}
                0x2e => {
                    need!(uleb(prog, &mut pos));
                }
                0x30 => {
                    need!(uleb(prog, &mut pos));
                    need!(uleb(prog, &mut pos));
                    need!(uleb(prog, &mut pos));
                    cfa_reg = true;
                    cfa_expr = false;
                }
                0x31 => {
                    need!(uleb(prog, &mut pos));
                    need!(sleb(prog, &mut pos));
                    need!(uleb(prog, &mut pos));
                    cfa_reg = true;
                    cfa_expr = false;
                }
                _ => {
                    st.unknown = Some((op, at));
                    break;
                }
            },
        }
    }
    st.depth_at_end = depth;
    st
}

/// CFA rule normalized for comparison between unwinders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NCfa {
    Undef,
    RegOff(u64, i64),
    Expr,
}

/// Register rule normalized for comparison between unwinders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NRule {
    Undef,
    Same,
    Off(i64),
    ValOff(i64),
    Reg(u64),
    Expr,
    ValExpr,
    /// A constant, such as the AArch64 `RA_SIGN_STATE` pseudo-register (AADWARF64 §4.1).
    Const(i64),
    /// A value the oracle printed that has no reunwind counterpart.
    Other,
}

impl NRule {
    pub fn kind(self) -> &'static str {
        match self {
            NRule::Undef => "undefined",
            NRule::Same => "same",
            NRule::Off(_) => "offset",
            NRule::ValOff(_) => "val_offset",
            NRule::Reg(_) => "register",
            NRule::Expr => "expression",
            NRule::ValExpr => "val_expression",
            NRule::Const(_) => "constant",
            NRule::Other => "other",
        }
    }
}

/// One row of the CFI table, without the registers that have no rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NRow {
    pub cfa: NCfa,
    pub regs: BTreeMap<u64, NRule>,
}

impl NRow {
    pub fn from_state(s: &CfiRegState) -> Self {
        let cfa = match s.cfa {
            CfaRule::Undefined => NCfa::Undef,
            CfaRule::RegisterOffset { reg, offset } => NCfa::RegOff(reg, offset),
            CfaRule::Expression { .. } => NCfa::Expr,
        };
        let mut regs = BTreeMap::new();
        for (reg, rule) in s.reg_rules() {
            let n = match rule {
                RegRule::Default => continue,
                RegRule::Undefined => NRule::Undef,
                RegRule::SameValue => NRule::Same,
                RegRule::Offset(o) => NRule::Off(o),
                RegRule::ValOffset(o) => NRule::ValOff(o),
                RegRule::Register(r) => NRule::Reg(r),
                RegRule::Expression { .. } => NRule::Expr,
                RegRule::ValExpression { .. } => NRule::ValExpr,
            };
            regs.insert(reg, n);
        }
        // The signing opcodes set RA_SIGN_STATE, DWARF register 34 on AArch64
        // (AADWARF64 §4.1, §4.4); llvm-dwarfdump shows it as a constant row entry.
        // LLVM 23 prints 1 after negate_ra_state_with_pc, where the current ABI
        // assigns 2, so compare only whether the address is signed.
        if s.ra_sign_state.is_signed() {
            regs.insert(34, NRule::Const(1));
        }
        NRow { cfa, regs }
    }

    /// Whether a DWARF expression gives the CFA or a register.
    pub fn has_expression(&self) -> bool {
        self.cfa == NCfa::Expr
            || self
                .regs
                .values()
                .any(|rule| matches!(rule, NRule::Expr | NRule::ValExpr))
    }

    pub fn describe(&self) -> String {
        let mut s = match self.cfa {
            NCfa::Undef => "CFA=undef".to_string(),
            NCfa::RegOff(r, o) => format!("CFA=r{r}{o:+}"),
            NCfa::Expr => "CFA=expr".to_string(),
        };
        for (r, rule) in &self.regs {
            s.push_str(&match rule {
                NRule::Off(o) => format!(" r{r}=c{o:+}"),
                NRule::ValOff(o) => format!(" r{r}=v{o:+}"),
                NRule::Reg(x) => format!(" r{r}=r{x}"),
                other => format!(" r{r}={}", other.kind()),
            });
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walker_flags_imbalance_and_past_end() {
        // remember, advance_loc 4, restore, restore (underflow), advance_loc1 200 (past end)
        let prog = [0x0a, 0x44, 0x0b, 0x0b, 0x02, 200, 0x2e, 0x10];
        let st = walk_ops(
            &prog,
            &ProgCtx {
                endian: ByteOrder::Little,
                is_cie: false,
                code_align: 1,
                fde_enc: 0x1b,
                addr_size: 8,
                segment_size: 0,
                start_loc: 0x1000,
                end_loc: 0x1010,
                cfa_reg_defined: true,
                prog_addr: 0x5000,
            },
        );
        assert_eq!(st.max_depth, 1);
        assert_eq!(st.restore_underflow, Some(0x5003));
        assert_eq!(st.past_end, Some((0x5004, 0x1000 + 4 + 200)));
        assert_eq!(st.ops.get("GNU_args_size"), Some(&1));
        assert!(st.truncated.is_none());
    }

    #[test]
    fn deep_remember_state_keeps_the_outer_rows() {
        // DWARF 5 §6.4.2.4: save an expression rule, nest deeply and return to it.
        let extra = if cfg!(miri) { MAX_SAVED + 8 } else { 5000 };
        let mut prog = vec![0x0f, 0, 0x0a, 0x0c, 7, 8];
        prog.resize(prog.len() + extra, 0x0a);
        prog.resize(prog.len() + extra + 1, 0x0b);
        prog.extend([0x0e, 16]);
        let ctx = ProgCtx {
            endian: ByteOrder::Little,
            is_cie: false,
            code_align: 1,
            fde_enc: 0x1b,
            addr_size: 8,
            segment_size: 0,
            start_loc: 0x1000,
            end_loc: 0x1010,
            cfa_reg_defined: true,
            prog_addr: 0,
        };
        let st = walk_ops(&prog, &ctx);
        assert_eq!((st.max_depth, st.depth_at_end), (extra + 1, 0));
        assert_eq!(st.restore_underflow, None);
        assert_eq!(st.cfa_offset_after_expr, Some(prog.len() as u64 - 2));
    }

    #[test]
    fn big_endian_location_operands_advance_to_the_expected_pc() {
        // DWARF 5 §6.4.2.1: set_loc (PC-relative sdata4), advance_loc2,
        // advance_loc4 and advance_loc1.
        let prog = [
            0x01, 0xff, 0xff, 0xf0, 0x07, // 0x2001 - 0xff9 = 0x1008
            0x03, 0, 2, 0x04, 0, 0, 0, 4, 0x02, 3,
        ];
        let ctx = ProgCtx {
            endian: ByteOrder::Big,
            is_cie: false,
            code_align: 1,
            fde_enc: 0x1b,
            addr_size: 8,
            segment_size: 0,
            start_loc: 0x1000,
            end_loc: 0x1010,
            cfa_reg_defined: true,
            prog_addr: 0x2000,
        };
        let stats = walk_ops(&prog, &ctx);
        assert_eq!(stats.past_end, Some((0x200d, 0x1011)));
        assert_eq!(stats.loc_backwards, None);
    }

    #[test]
    fn decode_zplr_cie() {
        // length 0x1c, id 0, v1, "zPLR", caf 1, daf -8, ra 16, auglen 7,
        // P enc 0x9b + sdata4, L 0x1b, R 0x1b, insns: def_cfa r7+8
        let mut rec = vec![0x1c, 0, 0, 0, 0, 0, 0, 0, 1];
        rec.extend_from_slice(b"zPLR\0");
        rec.extend_from_slice(&[1, 0x78, 16, 7, 0x9b, 1, 2, 3, 4, 0x1b, 0x1b, 0x0c, 7, 8]);
        while rec.len() < 0x20 {
            rec.push(0);
        }
        let h = decode_cie(&rec, 0, 0x20, false, Kind::Eh, 8).unwrap();
        assert_eq!(h.augmentation, "zPLR");
        assert_eq!(h.data_align, -8);
        assert_eq!(h.pers_enc, Some(0x9b));
        assert_eq!(h.lsda_enc, Some(0x1b));
        assert_eq!(h.fde_enc, Some(0x1b));
        assert_eq!(h.insns_off, 25);
        assert_eq!(
            walk_records(&rec, Kind::Eh, ByteOrder::Little)
                .records
                .len(),
            1
        );
    }

    #[test]
    fn augmentation_letters_after_an_unknown_one_have_no_meaning() {
        for (aug, signal, pauth_lr, unknown) in [
            (&b"zRSN"[..], true, true, ""),
            (b"zR?S", false, false, "?S"),
            (b"zRNX", false, true, "X"),
        ] {
            // version 1, code factor 4, data factor -8, RA 30, one augmentation data byte
            let mut rec = vec![0x14, 0, 0, 0, 0, 0, 0, 0, 1];
            rec.extend_from_slice(aug);
            rec.extend_from_slice(&[0, 4, 0x78, 30, 1, 0x1b]);
            rec.resize(0x18, 0);
            let h = decode_cie(&rec, 0, 0x18, false, Kind::Eh, 8).unwrap();
            assert_eq!((h.signal, h.pauth_lr), (signal, pauth_lr), "{aug:?}");
            assert_eq!(h.unknown_aug, unknown);
        }
    }

    #[test]
    fn leb128_rejects_overlong_encodings() {
        // Eleven continuation bytes: wider than 64 bits, must not wrap to a value.
        let overlong = [0xffu8; 11];
        let mut pos = 0;
        assert!(uleb(&overlong, &mut pos).is_none());
        let mut pos = 0;
        assert!(sleb(&overlong, &mut pos).is_none());
        // A maximal 10-byte u64 encoding still decodes.
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let mut pos = 0;
        assert_eq!(uleb(&max, &mut pos), Some(u64::MAX));
        let mut overflow = [0x80; 10];
        overflow[9] = 2;
        assert_eq!(uleb(&overflow, &mut 0), None);
        assert_eq!(sleb(&overflow, &mut 0), None);
        overflow[9] = 0x7f;
        assert_eq!(sleb(&overflow, &mut 0), Some(i64::MIN));
    }

    #[test]
    fn skip_encoded_rejects_zero_addr_size() {
        // DW_EH_PE_aligned (0x50) with absptr format and addr_size 0 must not divide by 0.
        let mut pos = 0;
        assert!(skip_encoded(&[0u8; 16], &mut pos, 0x50, 0, 0).is_none());
    }

    #[test]
    fn skip_encoded_accepts_omitted_pointer_without_consuming_bytes() {
        let mut pos = 1;
        assert_eq!(skip_encoded(&[0xaa, 0xbb], &mut pos, 0xff, 8, 0), Some(()));
        assert_eq!(pos, 1);

        // "zP" CIE with personality encoding DW_EH_PE_omit (0xff) and no operand bytes.
        let mut rec = vec![
            0x14, 0, 0, 0, // length = 20
            0, 0, 0, 0, // CIE ID = 0 (.eh_frame)
            1, // version
            b'z', b'P', 0,    // augmentation
            1,    // code_align_factor
            0x78, // data_align_factor = -8
            16,   // return_addr_reg
            1,    // aug_data_len = 1 (just the 0xff encoding byte)
            0xff, // DW_EH_PE_omit personality encoding
        ];
        rec.resize(0x18, 0);
        let hdr = decode_cie(&rec, 0, 0x18, false, Kind::Eh, 8).unwrap();
        assert_eq!(hdr.pers_enc, Some(0xff));
    }

    #[test]
    fn decode_cie_rejects_zero_address_size() {
        // Version-4 CIE with address_size 0 (DWARF 5 §7.4 requires 4 or 8).
        let mut rec = vec![0u8; 0x20];
        rec[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        rec[8] = 4; // version
        rec[9] = 0; // augmentation "" terminator
        rec[10] = 0; // address_size (corrupt)
        rec[11] = 0; // segment_selector_size
        assert!(decode_cie(&rec, 0, 0x20, false, Kind::Eh, 8).is_err());
    }

    #[test]
    fn skip_encoded_rejects_reserved_application_nibbles() {
        for enc in [0x63u8, 0x73, 0xe3, 0xf3] {
            let mut pos = 0;
            assert!(
                skip_encoded(&[0u8; 16], &mut pos, enc, 8, 0).is_none(),
                "enc={enc:#x}"
            );
        }
    }

    #[test]
    fn set_loc_skips_segment_selector_and_masks_32_bit_addresses() {
        // segment_size = 2 (selector 0xaa, 0xbb), followed by 32-bit PC-relative sdata4 offset
        // from prog_addr + 3 = 0xffff_fff3 + 0x20 = 0x1_0000_0013 -> masked to 0x13.
        let prog = [0x01, 0xaa, 0xbb, 0x20, 0x00, 0x00, 0x00];
        let stats = walk_ops(
            &prog,
            &ProgCtx {
                endian: ByteOrder::Little,
                is_cie: false,
                code_align: 1,
                fde_enc: 0x1b,
                addr_size: 4,
                segment_size: 2,
                start_loc: 0x10,
                end_loc: 0x12,
                cfa_reg_defined: true,
                prog_addr: 0xffff_fff0,
            },
        );
        assert!(stats.truncated.is_none());
        assert_eq!(stats.past_end, Some((0xffff_fff0, 0x13)));
    }

    #[test]
    fn set_loc_supports_leb128_and_rejects_indirect() {
        let base_ctx = |fde_enc, start_loc, end_loc, prog_addr| ProgCtx {
            endian: ByteOrder::Little,
            is_cie: false,
            code_align: 1,
            fde_enc,
            addr_size: 8,
            segment_size: 0,
            start_loc,
            end_loc,
            cfa_reg_defined: true,
            prog_addr,
        };

        // DW_EH_PE_uleb128 (0x01): set_loc 0x120; def_cfa_offset 16.
        let prog_u = [0x01, 0xa0, 0x02, 0x0e, 0x10];
        let st_u = walk_ops(&prog_u, &base_ctx(0x01, 0x100, 0x110, 0x1000));
        assert_eq!(st_u.set_loc_unsupported, None);
        assert_eq!(st_u.truncated, None);
        assert_eq!(st_u.ops.get("def_cfa_offset"), Some(&1));
        assert_eq!(st_u.past_end, Some((0x1000, 0x120)));

        // DW_EH_PE_sleb128 (0x09): set_loc 0x10; def_cfa_offset 16 (backwards from 0x100).
        let prog_s = [0x01, 0x10, 0x0e, 0x10];
        let st_s = walk_ops(&prog_s, &base_ctx(0x09, 0x100, 0x200, 0x1000));
        assert_eq!(st_s.set_loc_unsupported, None);
        assert_eq!(st_s.truncated, None);
        assert_eq!(st_s.ops.get("def_cfa_offset"), Some(&1));
        assert_eq!(st_s.loc_backwards, Some(0x1000));

        // DW_EH_PE_pcrel | DW_EH_PE_sleb128 (0x19): field_pos = 1, prog_addr = 0x1000,
        // offset = -0x10 (0x70) -> new = 0x1001 - 0x10 = 0x0ff1 (backwards from 0x1000).
        let prog_ps = [0x01, 0x70, 0x0e, 0x10];
        let st_ps = walk_ops(&prog_ps, &base_ctx(0x19, 0x1000, 0x1100, 0x1000));
        assert_eq!(st_ps.set_loc_unsupported, None);
        assert_eq!(st_ps.truncated, None);
        assert_eq!(st_ps.ops.get("def_cfa_offset"), Some(&1));
        assert_eq!(st_ps.loc_backwards, Some(0x1000));

        // Truncated LEB128 operand reports truncated rather than set_loc_unsupported.
        let st_trunc = walk_ops(&[0x01, 0x80], &base_ctx(0x01, 0x100, 0x200, 0x1000));
        assert_eq!(st_trunc.set_loc_unsupported, None);
        assert_eq!(st_trunc.truncated, Some((0x01, 0x1000)));

        // Indirect encoding (0x80) is unsupported.
        let st_ind = walk_ops(&[0x01, 0x10], &base_ctx(0x80, 0x100, 0x200, 0x1000));
        assert_eq!(st_ind.set_loc_unsupported, Some(0x80));
    }
}
