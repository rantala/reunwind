// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Differential check of reunwind's CFI row tables against `readelf
//! --debug-dump=frames-interp` (GNU binutils) and `llvm-dwarfdump --eh-frame` (LLVM).
//!
//! Both tools are run as separate processes and their output is parsed as a stream, one
//! FDE at a time, so memory stays bounded on large libraries.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reunwind_dwarf::{PointerBases, evaluate_cfi_ranges};

use crate::analyze::{CfiSection, Ctx, FdeRec, Opts};
use crate::cfi::{Kind, NCfa, NRow, NRule};
use crate::elf::{EM_RISCV, Elf};
use crate::image::Image;
use crate::regs::reg_number;

// RISC-V psABI, Integer Register Convention and DWARF Register Numbers.
// The usual link register is x1, DWARF column 1.
const RISCV_RA: u64 = 1;
/// Maximum CFI rows collected for one FDE on either side of an oracle comparison.
// Keep the row-cap test fast under Miri while exercising the same truncation paths.
const MAX_ORACLE_ROWS: usize = if cfg!(miri) { 32 } else { 4096 };
/// Maximum unmapped/unparsed diagnostics collected per FDE.
const MAX_ORACLE_NOTES: usize = 64;

/// One FDE as printed by an oracle.
#[derive(Debug, Default)]
pub struct OFde {
    pub kind: Option<Kind>,
    pub off: u64,
    pub cie_off: u64,
    pub start: u64,
    pub end: u64,
    pub rows: Vec<(u64, NRow)>,
    /// True if the oracle printed more than `MAX_ORACLE_ROWS` rows for this FDE.
    pub rows_truncated: bool,
    /// Alternate meaning of an ambiguous RISC-V `ra` header, stored provisionally as x1.
    readelf_alt_ra: Option<u64>,
    /// Register names the parser could not map to a DWARF number.
    pub unmapped: Vec<String>,
    /// Values the parser could not interpret.
    pub unparsed: Vec<String>,
}

/// Parsed state of a readelf CIE, used for FDEs that print no rows of their own.
#[derive(Clone, Debug, Default)]
struct OCie {
    ra: Option<u64>,
    row: Option<NRow>,
    readelf_alt_ra: Option<u64>,
    unmapped: Vec<String>,
    unparsed: Vec<String>,
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

fn signed(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('+') {
        r.parse().ok()
    } else {
        s.parse().ok()
    }
}

/// Split `NAME+N`, `NAME-N`, or `NAME` into the name and offset.
fn split_reg_offset(s: &str) -> (&str, i64) {
    if let Some(i) = s.rfind(['+', '-'])
        && i > 0
        && let Some(v) = signed(&s[i..])
    {
        return (&s[..i], v);
    }
    (s, 0)
}

fn readelf_column_numbers(
    machine: u16,
    ra: Option<u64>,
    names: &[&str],
) -> (Vec<Option<u64>>, Option<u64>) {
    let mut regs: Vec<_> = names
        .iter()
        .map(|&name| {
            if name == "ra" {
                ra
            } else {
                reg_number(machine, name)
            }
        })
        .collect();
    // GNU readelf writes `ra` for the CIE return column and also for RISC-V x1.
    // Its headers list columns in register order. Use neighbors when both labels would fit.
    let Some(alt) = ra.filter(|&r| machine == EM_RISCV && r != RISCV_RA) else {
        return (regs, None);
    };
    let mut aliases = names.iter().enumerate().filter(|&(_, name)| *name == "ra");
    let Some((first, _)) = aliases.next() else {
        return (regs, None);
    };
    if let Some((second, _)) = aliases.next() {
        regs[first] = Some(RISCV_RA.min(alt));
        regs[second] = Some(RISCV_RA.max(alt));
        return (regs, None);
    }
    let before = regs[..first].iter().flatten().next_back();
    let after = regs[first + 1..].iter().flatten().next();
    let fits = |r| before.is_none_or(|&b| b < r) && after.is_none_or(|&a| r < a);
    if fits(RISCV_RA) {
        let ambiguous = fits(alt).then_some(alt);
        regs[first] = Some(RISCV_RA);
        (regs, ambiguous)
    } else {
        (regs, None)
    }
}

/// Parse `OFFSET LENGTH ID FDE cie=OFFSET pc=START..END`, where `range` separates the
/// addresses.
fn fde_header(kind: Kind, f: &[&str], range: &str) -> Option<OFde> {
    let field = |name| f.iter().find_map(|w| w.strip_prefix(name));
    let (start, end) = field("pc=")?.split_once(range)?;
    Some(OFde {
        kind: Some(kind),
        off: hex(f.first()?)?,
        cie_off: hex(field("cie=")?)?,
        start: hex(start)?,
        end: hex(end)?,
        ..OFde::default()
    })
}

/// Kind of a call frame section from the section name in a dump heading. Repeated sections
/// use the same offsets, and the audit reads only the first one.
fn section_kind(name: &str, seen: &mut Vec<Kind>) -> Option<Kind> {
    let kind = match name {
        ".debug_frame" | ".zdebug_frame" => Kind::Debug,
        ".eh_frame" => Kind::Eh,
        _ => return None,
    };
    if seen.contains(&kind) {
        return None;
    }
    seen.push(kind);
    Some(kind)
}

/// Streaming parser for `readelf -wN --debug-dump=frames-interp`.
pub struct ReadelfParser {
    machine: u16,
    kind: Option<Kind>,
    /// Kinds of the sections printed so far.
    seen: Vec<Kind>,
    cies: HashMap<(Kind, u64), OCie>,
    cur: Option<OFde>,
    cur_cie: Option<(Kind, u64)>,
    /// A table header was printed. It names no columns when only the CFA has a rule.
    in_table: bool,
    columns: Vec<(String, Option<u64>)>,
}

impl ReadelfParser {
    pub fn new(machine: u16) -> Self {
        ReadelfParser {
            machine,
            kind: None,
            seen: Vec::new(),
            cies: HashMap::new(),
            cur: None,
            cur_cie: None,
            in_table: false,
            columns: Vec::new(),
        }
    }

    /// Feed one line; returns a completed FDE when one ends.
    pub fn line(&mut self, line: &str) -> Option<OFde> {
        let t = line.trim_end();
        if let Some(rest) = t.strip_prefix("Contents of the ") {
            let done = self.flush();
            self.in_table = false;
            self.cur_cie = None;
            let name = rest.split_whitespace().next().unwrap_or("");
            self.kind = section_kind(name, &mut self.seen);
            return done;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.get(1) == Some(&"ZERO") && f.get(2) == Some(&"terminator") {
            self.in_table = false;
            self.cur_cie = None;
            return self.flush();
        }
        if f.len() >= 4 && (f[3] == "CIE" || f[3] == "FDE") && hex(f[0]).is_some() {
            // The finished FDE counts even if this header has an unknown form.
            let done = self.flush();
            self.in_table = false;
            self.cur_cie = None;
            let (Some(kind), Some(off)) = (self.kind, hex(f[0])) else {
                return done;
            };
            if f[3] == "CIE" {
                let ra = f
                    .iter()
                    .find_map(|w| w.strip_prefix("ra="))
                    .and_then(|v| v.parse().ok());
                self.cies.insert(
                    (kind, off),
                    OCie {
                        ra,
                        ..OCie::default()
                    },
                );
                self.cur_cie = Some((kind, off));
            } else {
                self.cur = fde_header(kind, &f, "..");
            }
            return done;
        }
        if f.first() == Some(&"LOC") && f.get(1) == Some(&"CFA") {
            let cie = match (&self.cur, self.cur_cie, self.kind) {
                (Some(fde), _, Some(kind)) => Some((kind, fde.cie_off)),
                (None, key, _) => key,
                _ => None,
            };
            let ra = cie.and_then(|key| self.cies.get(&key)).and_then(|c| c.ra);
            let (regs, readelf_alt_ra) = readelf_column_numbers(self.machine, ra, &f[2..]);
            self.columns = f[2..].iter().map(|s| s.to_string()).zip(regs).collect();
            self.in_table = true;
            if let Some(fde) = &mut self.cur {
                fde.readelf_alt_ra = readelf_alt_ra;
            } else if let Some(c) = cie.and_then(|key| self.cies.get_mut(&key)) {
                c.readelf_alt_ra = readelf_alt_ra;
            }
            return None;
        }
        if f.len() >= 2 && self.in_table && hex(f[0]).is_some() && f[0].len() >= 8 {
            self.row(&f);
        }
        None
    }

    fn row(&mut self, f: &[&str]) {
        let Some(loc) = hex(f[0]) else { return };
        let mut unmapped = Vec::new();
        let mut unparsed = Vec::new();
        let cfa = match f[1] {
            "exp" => NCfa::Expr,
            c => {
                let (name, off) = split_reg_offset(c);
                match reg_number(self.machine, name) {
                    // readelf prints the offset through an `int` conversion.
                    Some(r) => NCfa::RegOff(r, off),
                    None => {
                        unmapped.push(name.to_string());
                        NCfa::Undef
                    }
                }
            }
        };
        // Values may be "r3 (rbx)" (two tokens) for DW_CFA_register.
        let mut vals: Vec<String> = Vec::new();
        for tok in &f[2..] {
            if tok.starts_with('(') && tok.ends_with(')') {
                if let Some(last) = vals.last_mut() {
                    last.push(' ');
                    last.push_str(tok);
                }
            } else {
                vals.push((*tok).to_string());
            }
        }
        let mut regs = BTreeMap::new();
        for ((col, reg), v) in self.columns.iter().zip(vals.iter()) {
            let Some(reg) = *reg else {
                unmapped.push(col.clone());
                continue;
            };
            let rule = match v.as_str() {
                "u" => NRule::Undef,
                "s" => NRule::Same,
                "exp" => NRule::Expr,
                "vexp" => NRule::ValExpr,
                other => {
                    if let Some(o) = other.strip_prefix('c').and_then(signed) {
                        NRule::Off(o)
                    } else if let Some(o) = other.strip_prefix('v').and_then(signed) {
                        NRule::ValOff(o)
                    } else {
                        // `r<N>` is the column itself here, and a name may follow it.
                        let column = other.split_whitespace().next().unwrap_or(other);
                        match column.strip_prefix('r').and_then(|n| n.parse().ok()) {
                            Some(r) => NRule::Reg(r),
                            None => {
                                unparsed.push(other.to_string());
                                NRule::Other
                            }
                        }
                    }
                }
            };
            regs.insert(reg, rule);
        }
        let row = NRow { cfa, regs };
        if let Some(fde) = &mut self.cur {
            if fde.rows.len() < MAX_ORACLE_ROWS {
                fde.rows.push((loc, row));
            } else {
                fde.rows_truncated = true;
            }
            let room = MAX_ORACLE_NOTES.saturating_sub(fde.unmapped.len());
            fde.unmapped.extend(unmapped.into_iter().take(room));
            let room = MAX_ORACLE_NOTES.saturating_sub(fde.unparsed.len());
            fde.unparsed.extend(unparsed.into_iter().take(room));
        } else if let Some(key) = self.cur_cie
            && let Some(c) = self.cies.get_mut(&key)
            && c.row.is_none()
        {
            c.row = Some(row);
            c.unmapped = unmapped.into_iter().take(MAX_ORACLE_NOTES).collect();
            c.unparsed = unparsed.into_iter().take(MAX_ORACLE_NOTES).collect();
        }
    }

    /// Finish the FDE in progress, if any.
    pub fn flush(&mut self) -> Option<OFde> {
        let mut fde = self.cur.take()?;
        if fde.rows.is_empty() {
            // readelf prints no table for an FDE without row-changing instructions; the
            // CIE's initial row then applies from the start of the FDE.
            let kind = fde.kind?;
            if let Some(cie) = self.cies.get(&(kind, fde.cie_off))
                && let Some(row) = cie.row.clone()
            {
                fde.rows.push((fde.start, row));
                fde.readelf_alt_ra = cie.readelf_alt_ra;
                let room = MAX_ORACLE_NOTES.saturating_sub(fde.unmapped.len());
                fde.unmapped.extend(cie.unmapped.iter().take(room).cloned());
                let room = MAX_ORACLE_NOTES.saturating_sub(fde.unparsed.len());
                fde.unparsed.extend(cie.unparsed.iter().take(room).cloned());
            }
        }
        Some(fde)
    }
}

/// Streaming parser for `llvm-dwarfdump --eh-frame --debug-frame`.
pub struct LlvmParser {
    machine: u16,
    kind: Option<Kind>,
    /// Kinds of the sections printed so far.
    seen: Vec<Kind>,
    cur: Option<OFde>,
}

impl LlvmParser {
    pub fn new(machine: u16) -> Self {
        LlvmParser {
            machine,
            kind: None,
            seen: Vec::new(),
            cur: None,
        }
    }

    pub fn line(&mut self, line: &str) -> Option<OFde> {
        let t = line.trim_end();
        if let Some(name) = t.strip_suffix(" contents:")
            && name.starts_with('.')
        {
            let done = self.flush();
            self.kind = section_kind(name, &mut self.seen);
            return done;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() >= 4 && (f[3] == "CIE" || f[3] == "FDE") && hex(f[0]).is_some() {
            let done = self.flush();
            if f[3] == "FDE" {
                self.cur = self.kind.and_then(|kind| fde_header(kind, &f, "..."));
            }
            return done;
        }
        if let Some(rest) = t.strip_prefix("  0x")
            && let Some(fde) = &mut self.cur
            && let Some((loc, body)) = rest.split_once(": ")
            && let Some(loc) = hex(loc)
        {
            if fde.rows.len() >= MAX_ORACLE_ROWS {
                fde.rows_truncated = true;
                return None;
            }
            let (row, unmapped, unparsed) = parse_llvm_row(self.machine, body);
            fde.rows.push((loc, row));
            let room = MAX_ORACLE_NOTES.saturating_sub(fde.unmapped.len());
            fde.unmapped.extend(unmapped.into_iter().take(room));
            let room = MAX_ORACLE_NOTES.saturating_sub(fde.unparsed.len());
            fde.unparsed.extend(unparsed.into_iter().take(room));
        }
        None
    }

    pub fn flush(&mut self) -> Option<OFde> {
        self.cur.take()
    }
}

/// Parse `CFA=RSP+8: RIP=[CFA-8], RBP=[CFA-16]`.
fn parse_llvm_row(machine: u16, body: &str) -> (NRow, Vec<String>, Vec<String>) {
    let mut unmapped = Vec::new();
    let mut unparsed = Vec::new();
    let (cfa_s, regs_s) = match body.split_once(": ") {
        Some((c, r)) => (c, r),
        None => (body, ""),
    };
    let cfa_s = cfa_s.strip_prefix("CFA=").unwrap_or(cfa_s);
    let cfa = if cfa_s.starts_with("DW_OP") || cfa_s.starts_with("[DW_OP") {
        NCfa::Expr
    } else if cfa_s == "undefined" || cfa_s == "unspecified" {
        NCfa::Undef
    } else {
        let (name, off) = split_reg_offset(cfa_s);
        match reg_number(machine, name) {
            Some(r) => NCfa::RegOff(r, off),
            None => {
                unmapped.push(name.to_string());
                NCfa::Undef
            }
        }
    };
    // Register entries are ", "-separated, but expressions contain ", " too: a new entry
    // starts only where a piece looks like `NAME=`.
    let mut items: Vec<String> = Vec::new();
    for piece in regs_s.split(", ") {
        let starts_entry = piece.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        match items.last_mut() {
            Some(last) if !starts_entry => {
                last.push_str(", ");
                last.push_str(piece);
            }
            _ if !piece.is_empty() => items.push(piece.to_string()),
            _ => {}
        }
    }
    let mut regs = BTreeMap::new();
    for item in items {
        let Some((name, val)) = item.split_once('=') else {
            continue;
        };
        let Some(reg) = reg_number(machine, name) else {
            unmapped.push(name.to_string());
            continue;
        };
        let rule = if let Ok(v) = val.parse::<i64>() {
            // A constant value; RA_SIGN_STATE=0 is the initial state reunwind leaves out.
            if v == 0 && reg == 34 {
                continue;
            }
            // States 1 and 2 both mean signed (see NRow::from_state). The others are reserved.
            NRule::Const(if (reg, v) == (34, 2) { 1 } else { v })
        } else if val == "undefined" {
            NRule::Undef
        } else if val == "same" {
            NRule::Same
        } else if val == "unspecified" {
            continue;
        } else if let Some(inner) = val.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
            if inner.starts_with("DW_OP") {
                NRule::Expr
            } else if let Some(o) = inner.strip_prefix("CFA") {
                if o.is_empty() {
                    NRule::Off(0)
                } else {
                    match signed(o) {
                        Some(v) => NRule::Off(v),
                        None => {
                            unparsed.push(val.to_string());
                            NRule::Other
                        }
                    }
                }
            } else {
                unparsed.push(val.to_string());
                NRule::Other
            }
        } else if val.starts_with("DW_OP") {
            NRule::ValExpr
        } else if let Some(o) = val.strip_prefix("CFA") {
            if o.is_empty() {
                NRule::ValOff(0)
            } else {
                match signed(o) {
                    Some(v) => NRule::ValOff(v),
                    None => {
                        unparsed.push(val.to_string());
                        NRule::Other
                    }
                }
            }
        } else {
            let (rname, off) = split_reg_offset(val);
            match reg_number(machine, rname) {
                Some(r) if off == 0 => NRule::Reg(r),
                _ => {
                    unparsed.push(val.to_string());
                    NRule::Other
                }
            }
        };
        regs.insert(reg, rule);
    }
    (NRow { cfa, regs }, unmapped, unparsed)
}

/// Row table reunwind computes for an FDE, limited to the FDE's address range and capped at
/// `MAX_ORACLE_ROWS`. Returns `(rows, truncated)`.
fn rust_rows(
    f: &FdeRec,
    img: &Image,
    bases: &PointerBases,
) -> Result<(Vec<(u64, NRow)>, bool), String> {
    let mut rows: Vec<(u64, NRow)> = Vec::new();
    let mut truncated = false;
    let (lo, hi) = (f.info.start_ip, f.info.end_ip);
    evaluate_cfi_ranges(img, &f.info, bases, |s, _e, st| {
        if s >= lo && s < hi {
            if rows.len() >= MAX_ORACLE_ROWS {
                truncated = true;
                return 1;
            }
            rows.push((s, NRow::from_state(st)));
        }
        0
    })
    .map_err(|e| format!("{e:?}"))?;
    Ok((rows, truncated))
}

fn row_at(rows: &[(u64, NRow)], at: u64) -> Option<&NRow> {
    let i = rows.partition_point(|(l, _)| *l <= at);
    rows.get(i.checked_sub(1)?).map(|(_, r)| r)
}

/// Run every configured oracle on `path` and compare its rows with reunwind's.
pub fn compare_all(
    ctx: &mut Ctx,
    path: &Path,
    elf: &Elf,
    img: &Image,
    debug_img: &Image,
    sections: &[CfiSection],
    opts: &Opts,
) {
    let mut by_off: HashMap<(Kind, u64), (&FdeRec, &Image, &PointerBases)> = HashMap::new();
    for s in sections {
        let im = if s.kind == Kind::Debug {
            debug_img
        } else {
            img
        };
        for f in &s.fdes {
            by_off.insert((s.kind, f.off), (f, im, &s.bases));
        }
    }
    let mut runs: Vec<(String, Vec<OsString>, bool)> = Vec::new();
    if let Some(r) = &opts.readelf {
        runs.push((
            r.clone(),
            vec![
                OsString::from("-wN"),
                OsString::from("--debug-dump=frames-interp"),
                OsString::from("--"),
                path.as_os_str().to_os_string(),
            ],
            true,
        ));
    }
    for l in &opts.llvm {
        runs.push((
            l.clone(),
            vec![
                OsString::from("--eh-frame"),
                OsString::from("--debug-frame"),
                OsString::from("--"),
                path.as_os_str().to_os_string(),
            ],
            false,
        ));
    }
    for (bin, args, is_readelf) in runs {
        let name = Path::new(&bin)
            .file_name()
            .map_or_else(|| bin.clone(), |n| n.to_string_lossy().into_owned());
        // The header can be recognized even when no rows can be compared.
        // Count each section offset once, including repeated oracle output.
        let mut seen: HashMap<(Kind, u64), bool> = HashMap::new();
        let mut kinds_printed: HashSet<Kind> = HashSet::new();
        let mut last_seen = None;
        let mut re = ReadelfParser::new(elf.machine);
        let mut ll = LlvmParser::new(elf.machine);
        let mut on_fde = |ctx: &mut Ctx, o: OFde| {
            let Some(kind) = o.kind else { return };
            kinds_printed.insert(kind);
            let compared = seen.entry((kind, o.off)).or_default();
            last_seen = Some((kind, o.off));
            let rust = by_off.get(&(kind, o.off)).copied();
            *compared |= compare_fde(ctx, &name, o, rust, is_readelf);
        };
        let status = run_streaming(&bin, &args, opts.oracle_timeout, |line| {
            let done = if is_readelf {
                re.line(line)
            } else {
                ll.line(line)
            };
            if let Some(o) = done {
                on_fde(ctx, o);
            }
        });
        // An FDE cut off by the timeout or a nonzero exit may have only some of its rows.
        let complete = matches!(status, Ok((true, _)));
        let last = if is_readelf { re.flush() } else { ll.flush() };
        if let Some(o) = last.filter(|_| complete) {
            on_fde(ctx, o);
        }
        match status {
            Ok((true, _)) => {}
            Ok((false, err)) => {
                ctx.count(format!("oracle:{name}:nonzero-exit"), 1);
                if !err.is_empty() {
                    ctx.count(format!("oracle:{name}:stderr:{}", first_words(&err)), 1);
                }
            }
            Err(e) => {
                ctx.error(format!("{name}: {e}"));
                ctx.count(format!("oracle:{name}:incomplete"), 1);
            }
        }
        // Without this, output in an unknown form would look like a clean comparison.
        for kind in [Kind::Eh, Kind::Debug] {
            if complete && !kinds_printed.contains(&kind) && by_off.keys().any(|key| key.0 == kind)
            {
                ctx.error(format!("{name}: no FDE recognized for {}", kind.name()));
            }
        }
        for ((kind, off), (f, _, _)) in &by_off {
            // Without the end of the output, only look before the last FDE printed.
            let expected = kinds_printed.contains(kind)
                && (complete || last_seen.is_none_or(|(k, last)| k != *kind || *off < last));
            if expected && !seen.contains_key(&(*kind, *off)) {
                ctx.diff(
                    &name,
                    "fde-missing-in-oracle-output",
                    *kind,
                    *off,
                    f.info.start_ip,
                    format!("[{:#x},{:#x})", f.info.start_ip, f.info.end_ip),
                );
            }
        }
        ctx.count(format!("oracle:{name}:fdes-recognized"), seen.len() as u64);
        ctx.count(
            format!("oracle:{name}:fdes-compared"),
            seen.values().filter(|&&compared| compared).count() as u64,
        );
    }
}

fn first_words(s: &str) -> String {
    let line = s.lines().next().unwrap_or("");
    // Drop addresses and paths so similar messages aggregate.
    line.split_whitespace()
        .filter(|w| !w.contains('/') && !w.starts_with("0x") && w.parse::<u64>().is_err())
        .take(8)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Return whether both decoders supplied in-range rows for comparison.
/// The counter includes differing rows and comparisons of expression kinds.
fn compare_fde(
    ctx: &mut Ctx,
    oracle: &str,
    mut o: OFde,
    rust: Option<(&FdeRec, &Image, &PointerBases)>,
    readelf: bool,
) -> bool {
    let kind = o.kind.unwrap_or(Kind::Eh);
    let Some((f, img, bases)) = rust else {
        ctx.diff(
            oracle,
            "fde-not-parsed-by-rust",
            kind,
            o.off,
            o.start,
            format!("oracle pc [{:#x},{:#x})", o.start, o.end),
        );
        return false;
    };
    if let Some(n) = o.unmapped.first() {
        ctx.diff(
            oracle,
            &format!("oracle-unmapped-register-name:{n}"),
            kind,
            o.off,
            o.start,
            String::new(),
        );
        return false;
    }
    if (o.start, o.end) != (f.info.start_ip, f.info.end_ip) {
        // llvm-dwarfdump prints 32-bit pc values truncated to the address size.
        ctx.diff(
            oracle,
            "pc-range",
            kind,
            o.off,
            o.start,
            format!(
                "oracle [{:#x},{:#x}) rust [{:#x},{:#x})",
                o.start, o.end, f.info.start_ip, f.info.end_ip
            ),
        );
        return false;
    }
    if o.rows_truncated {
        ctx.count(format!("oracle:{oracle}:fde-rows-truncated"), 1);
        ctx.count(format!("oracle:{oracle}:incomplete"), 1);
        return false;
    }
    let (rrows, rust_truncated) = match rust_rows(f, img, bases) {
        Ok(r) => r,
        Err(e) => {
            ctx.diff(
                oracle,
                &format!("rust-eval-error:{e}"),
                kind,
                o.off,
                o.start,
                format!("oracle printed {} rows", o.rows.len()),
            );
            return false;
        }
    };
    if rust_truncated {
        ctx.count(format!("oracle:{oracle}:fde-rows-truncated"), 1);
        ctx.count(format!("oracle:{oracle}:incomplete"), 1);
        return false;
    }
    if o.rows.is_empty() {
        ctx.count(format!("oracle:{oracle}:fde-without-rows"), 1);
        return false;
    }
    let (lo, hi) = (f.info.start_ip, f.info.end_ip);
    let orig_len = o.rows.len();
    o.rows.retain(|(l, _)| *l >= lo && *l < hi);
    let mut orows = o.rows;
    if orows.len() < orig_len {
        ctx.count(format!("oracle:{oracle}:rows-outside-fde"), 1);
    }
    let mut points: Vec<u64> = rrows
        .iter()
        .map(|(l, _)| *l)
        .chain(orows.iter().map(|(l, _)| *l))
        .chain(std::iter::once(lo))
        .collect();
    points.sort_unstable();
    points.dedup();
    if let Some(alt) = o.readelf_alt_ra {
        ctx.count(format!("oracle:{oracle}:ambiguous-return-column"), 1);
        resolve_readelf_ra(alt, &points, &rrows, &mut orows);
    }
    if rrows.iter().any(|(_, row)| row.has_expression()) {
        // Only the kind of rule is compared, not the operations.
        ctx.count(
            format!("oracle:{oracle}:fdes-with-uncompared-expressions"),
            1,
        );
    }
    for p in points {
        let (mut a, mut b) = (row_at(&rrows, p), row_at(&orows, p));
        let normalized;
        if readelf && let (Some(rust), Some(oracle)) = (a, b) {
            let (mut rust, mut oracle) = (rust.clone(), oracle.clone());
            normalize_for_readelf(&mut rust, &mut oracle);
            normalized = (rust, oracle);
            (a, b) = (Some(&normalized.0), Some(&normalized.1));
        }
        if a == b {
            continue;
        }
        let class = classify(a, b);
        ctx.diff(
            oracle,
            &class,
            kind,
            o.off,
            p,
            format!(
                "rust {} | oracle {}",
                a.map_or_else(|| "<no row>".into(), |r| r.describe()),
                b.map_or_else(|| "<no row>".into(), |r| r.describe())
            ),
        );
        break;
    }
    if !o.unparsed.is_empty() {
        ctx.count(format!("oracle:{oracle}:unparsed-values"), 1);
    }
    !rrows.is_empty() && !orows.is_empty()
}

/// Remove differences that come from how readelf prints a row.
fn normalize_for_readelf(rust: &mut NRow, oracle: &mut NRow) {
    // readelf has no column for the AArch64 signing state.
    rust.regs.retain(|_, rule| !matches!(rule, NRule::Const(_)));
    // It prints `u` for an undefined register and also for one whose first rule comes later
    // in the FDE.
    oracle
        .regs
        .retain(|reg, rule| *rule != NRule::Undef || rust.regs.contains_key(reg));
    // It prints the CFA offset through an `int` conversion.
    if let (NCfa::RegOff(_, a), NCfa::RegOff(_, b)) = (&mut rust.cfa, &oracle.cfa)
        && i64::from(*a as i32) == *b
    {
        *a = *b;
    }
}

fn resolve_readelf_ra(alt: u64, points: &[u64], rust: &[(u64, NRow)], oracle: &mut [(u64, NRow)]) {
    // A lone `ra` can refer to either register. Accept the alternate assignment only when
    // the same mapping works across the entire FDE and the other register has no printed rule.
    let reg_at = |row: Option<&NRow>, reg| row.and_then(|r| r.regs.get(&reg).copied());
    if points.iter().all(|&p| {
        let a = row_at(rust, p);
        let b = reg_at(row_at(oracle, p), RISCV_RA);
        let rule = reg_at(a, alt);
        // `u` also stands for a register without a rule at this address.
        reg_at(a, RISCV_RA).is_none() && (rule == b || (rule, b) == (None, Some(NRule::Undef)))
    }) {
        for (_, row) in oracle {
            if let Some(rule) = row.regs.remove(&RISCV_RA) {
                row.regs.insert(alt, rule);
            }
        }
    }
}

fn classify(a: Option<&NRow>, b: Option<&NRow>) -> String {
    let (Some(a), Some(b)) = (a, b) else {
        return format!(
            "row-missing-in-{}",
            if a.is_none() { "rust" } else { "oracle" }
        );
    };
    if a.cfa != b.cfa {
        let k = |c: &NCfa| match c {
            NCfa::Undef => "undef",
            NCfa::RegOff(..) => "reg+off",
            NCfa::Expr => "expr",
        };
        return match (a.cfa, b.cfa) {
            (NCfa::RegOff(r1, _), NCfa::RegOff(r2, _)) if r1 != r2 => "cfa-register".into(),
            (NCfa::RegOff(..), NCfa::RegOff(..)) => "cfa-offset".into(),
            _ => format!("cfa:{}-vs-{}", k(&a.cfa), k(&b.cfa)),
        };
    }
    for reg in a.regs.keys().chain(b.regs.keys()) {
        let (x, y) = (a.regs.get(reg), b.regs.get(reg));
        if x != y {
            return format!(
                "reg:{}-vs-{}",
                x.map_or("none", |r| r.kind()),
                y.map_or("none", |r| r.kind())
            );
        }
    }
    "row".into()
}

/// Run `bin args`, feeding each stdout line to `on_line`. Returns whether the process
/// exited successfully and the start of its stderr.
fn run_streaming(
    bin: &str,
    args: &[OsString],
    timeout: u64,
    mut on_line: impl FnMut(&str),
) -> Result<(bool, String), String> {
    // Spawn `bin` directly instead of via `timeout(1)`: uutils `timeout` rejects non-UTF-8
    // path arguments even after `--`. Place it in its own process group so timeout kills
    // descendants that inherited stdout/stderr pipes too.
    let mut child = Command::new(bin)
        .args(args)
        // The parsers match English headings (POSIX.1-2017 XBD §8.2).
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("spawn {bin}: {e}"))?;
    let pid = child.id();

    struct WatchState {
        reaped: bool,
        timed_out: bool,
        kill_error: Option<String>,
    }
    let state = Arc::new(Mutex::new(WatchState {
        reaped: false,
        timed_out: false,
        kill_error: None,
    }));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let watch_state = Arc::clone(&state);
    let watchdog = std::thread::spawn(move || {
        if matches!(
            done_rx.recv_timeout(Duration::from_secs(timeout)),
            Err(RecvTimeoutError::Timeout)
        ) {
            // Coordinate with reaping under the same mutex so we never signal a
            // PID after `try_wait` has reaped the child.
            let mut guard = watch_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.reaped {
                return;
            }
            guard.timed_out = true;
            let pgid = format!("-{pid}");
            let kill_group = Command::new("kill").args(["-9", "--", &pgid]).status();
            let kill_pid = Command::new("kill")
                .args(["-9", "--", &pid.to_string()])
                .status();
            if let (Err(e1), Err(e2)) = (kill_group, kill_pid) {
                guard.kill_error = Some(format!("kill -{pid}: {e1}; kill {pid}: {e2}"));
            }
        }
    });
    let stderr = child.stderr.take();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = stderr {
            // Keep only the first 4096 bytes but drain the rest, so a spewing
            // oracle cannot OOM the worker or block on a full pipe.
            let mut kept: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match e.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if kept.len() < 4096 {
                            let take = (4096 - kept.len()).min(n);
                            kept.extend_from_slice(&chunk[..take]);
                        }
                    }
                }
            }
            s = String::from_utf8_lossy(&kept).into_owned();
        }
        s
    });
    let mut truncated_line = false;
    let mut read_err = None;
    const MAX_ORACLE_LINE: usize = 1 << 20;
    if let Some(out) = child.stdout.take() {
        let mut r = BufReader::with_capacity(1 << 16, out);
        // Accumulate one logical line at a time, capped at 1 MiB, so a spewing
        // oracle cannot exhaust worker memory with a single giant line.
        let mut logical: Vec<u8> = Vec::new();
        let mut discarding_line = false;
        loop {
            let mut chunk = Vec::new();
            let mut limited = r.by_ref().take(64 * 1024);
            match limited.read_until(b'\n', &mut chunk) {
                Ok(0) => break,
                Err(e) => {
                    read_err = Some(e);
                    break;
                }
                Ok(_) => {
                    let ends_line = chunk.ends_with(b"\n");
                    if !discarding_line {
                        let room = MAX_ORACLE_LINE.saturating_sub(logical.len());
                        if chunk.len() > room {
                            truncated_line = true;
                            discarding_line = true;
                            logical.clear();
                        } else {
                            logical.extend_from_slice(&chunk);
                        }
                    }
                    if ends_line {
                        if !discarding_line {
                            on_line(&String::from_utf8_lossy(&logical));
                            logical.clear();
                        }
                        discarding_line = false;
                    }
                }
            }
        }
        if !discarding_line && !logical.is_empty() {
            on_line(&String::from_utf8_lossy(&logical));
        }
    }
    let err = err_thread.join().unwrap_or_default();
    // Reap via non-blocking `try_wait` under `state` so the watchdog can neither
    // signal a recycled PID nor set `timed_out` after the child is reaped.
    let status = loop {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match child.try_wait() {
            Ok(Some(status)) => {
                guard.reaped = true;
                break status;
            }
            Ok(None) => {
                drop(guard);
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                guard.reaped = true;
                drop(guard);
                let _ = done_tx.send(());
                let _ = watchdog.join();
                return Err(format!("wait {bin}: {e}"));
            }
        }
    };
    let _ = done_tx.send(());
    let _ = watchdog.join();
    let guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.timed_out {
        if let Some(ref kill_err) = guard.kill_error {
            return Err(format!("{bin} timed out after {timeout}s ({kill_err})"));
        }
        return Err(format!("{bin} timed out after {timeout}s"));
    }
    if let Some(sig) = status.signal() {
        return Err(format!("{bin} killed by signal {sig}"));
    }
    if let Some(e) = read_err {
        return Err(format!("read {bin} stdout: {e}"));
    }
    if truncated_line {
        return Err(format!(
            "{bin} stdout line exceeded {MAX_ORACLE_LINE} bytes"
        ));
    }
    Ok((status.success(), err))
}

#[cfg(test)]
mod tests;
