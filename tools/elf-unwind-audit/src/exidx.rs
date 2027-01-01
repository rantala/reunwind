// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! ARM EHABI `.ARM.exidx` / `.ARM.extab` checks (EHABI32 "Index table entries", "The
//! Arm-defined compact model", "The generic model").

use std::collections::BTreeMap;

use reunwind_core::MemoryAccess;

use crate::analyze::{CfiSection, Ctx, Syms};
use crate::elf::{self, Elf};
use crate::image::Image;

/// `EXIDX_CANTUNWIND` (EHABI32, "Index table entries").
const EXIDX_CANTUNWIND: u32 = 0x1;

/// Decode a prel31 place-relative offset at `place` (EHABI32 "Relocations"; AAELF32
/// `R_ARM_PREL31`): bits 0-30 hold a signed offset.
fn prel31(place: u64, word: u32) -> u64 {
    let off = ((word << 1) as i32 >> 1) as i64;
    (place as i64).wrapping_add(off) as u64 & 0xffff_ffff
}

fn compact_kind(word: u32) -> String {
    match (word >> 24) & 0x0f {
        0 => "pr0(su16)".into(),
        1 => "pr1(lu16)".into(),
        2 => "pr2(lu32)".into(),
        n => format!("reserved-index-{n}"),
    }
}

/// Words that follow the first word of a compact `.ARM.extab` entry (EHABI32, "The
/// Arm-defined compact model"). Personality routines 1 and 2 give the number in bits 16-23.
fn additional_words(word: u32) -> u8 {
    match (word >> 24) & 0x0f {
        1 | 2 => (word >> 16) as u8,
        _ => 0,
    }
}

pub fn audit_exidx(
    ctx: &mut Ctx,
    elf: &Elf,
    img: &Image,
    debug_img: &Image,
    exec: &[(u64, u64)],
    syms: &Syms,
    cfi_sections: &[CfiSection],
) {
    let exidx_sec = elf
        .sections
        .iter()
        .find(|s| s.sh_type == elf::SHT_ARM_EXIDX || s.name == ".ARM.exidx");
    let pt = elf.phdrs.iter().find(|p| p.p_type == elf::PT_ARM_EXIDX);
    let (addr, size) = match (exidx_sec, pt) {
        (Some(s), Some(p)) => {
            if p.vaddr != s.addr || p.memsz != s.size {
                ctx.anom(
                    "pt-arm-exidx-mismatch",
                    p.vaddr,
                    format!(
                        "PT_ARM_EXIDX {:#x}+{:#x} vs .ARM.exidx {:#x}+{:#x}",
                        p.vaddr, p.memsz, s.addr, s.size
                    ),
                    &[],
                );
            }
            (s.addr, s.size)
        }
        (Some(s), None) => {
            if elf.e_type == elf::ET_EXEC || elf.e_type == elf::ET_DYN {
                ctx.anom(
                    "arm-exidx-without-pt-arm-exidx",
                    s.addr,
                    ".ARM.exidx section but no PT_ARM_EXIDX",
                    &[],
                );
            }
            (s.addr, s.size)
        }
        (None, Some(p)) => (p.vaddr, p.memsz),
        (None, None) => {
            if cfi_sections.is_empty() {
                ctx.count("arm:no-unwind-tables", 1);
            }
            return;
        }
    };
    if size % 8 != 0 {
        ctx.anom(
            "arm-exidx-size-not-multiple-of-8",
            addr,
            format!("size {size:#x}"),
            &[],
        );
    }
    // Keep section boundaries even when the linker places tables back to back.
    let mut extabs: Vec<_> = elf.sections.iter().filter(|s| s.is_arm_extab()).collect();
    extabs.sort_unstable_by_key(|s| s.addr);
    // Discard contained sections. The predecessor will then have the
    // furthest end of any single table starting at or before the entry.
    let mut furthest = None;
    extabs.retain(|s| {
        let end = s.addr_end();
        if furthest.is_some_and(|prev| end <= prev) {
            return false;
        }
        furthest = Some(end);
        true
    });
    let n = size / 8;
    ctx.count("n:exidx", n);
    let mut prev: Option<u64> = None;
    // Pre-size only by entries the image can actually supply; a corrupt section
    // header must not drive a huge allocation before the first read.
    let readable = img.slice(addr, size).map_or(0, |s| s.len() as u64 / 8);
    let mut fns: Vec<(u64, bool)> =
        Vec::with_capacity(usize::try_from(readable.min(n)).unwrap_or(0));
    let mut entries: Vec<(u64, u64)> = Vec::with_capacity(fns.capacity());
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    for i in 0..n {
        let Some(e) = i.checked_mul(8).and_then(|off| addr.checked_add(off)) else {
            ctx.anom("arm-exidx-unreadable", addr, "", &[]);
            return;
        };
        let Some(e4) = e.checked_add(4) else {
            ctx.anom("arm-exidx-unreadable", e, "", &[]);
            return;
        };
        let (Ok(w0), Ok(w1)) = (img.read_u32(e), img.read_u32(e4)) else {
            ctx.anom("arm-exidx-unreadable", e, "", &[]);
            return;
        };
        if w0 & 0x8000_0000 != 0 {
            ctx.anom(
                "arm-exidx-fn-word-bit31-set",
                e,
                format!("entry {i}: {w0:#010x}"),
                &[],
            );
        }
        let cant = w1 == EXIDX_CANTUNWIND;
        let fn_word = prel31(e, w0);
        if fn_word & 1 != 0 {
            ctx.count("arm:exidx-fn-address-odd(thumb-bit)", 1);
        }
        // Compare code addresses. Bit 0 only selects the instruction set.
        let f = fn_word & !1;
        // Linkers end the table with a CANTUNWIND entry for the end of the code.
        let sentinel = cant && i + 1 == n && exec.iter().any(|&(_, end)| f == end);
        if sentinel {
            ctx.count("arm:exidx-terminal-sentinel", 1);
        } else if !exec.iter().any(|&(s, en)| f >= s && f < en) {
            ctx.anom(
                "arm-exidx-fn-outside-exec",
                e,
                format!("entry {i}: fn {f:#x}"),
                &[],
            );
        }
        if let Some(p) = prev {
            if f < p {
                ctx.anom(
                    "arm-exidx-unsorted",
                    e,
                    format!("entry {i}: fn {f:#x} < previous {p:#x}"),
                    &[],
                );
            } else if f == p {
                ctx.anom(
                    "arm-exidx-duplicate-fn",
                    e,
                    format!("entry {i}: fn {f:#x}"),
                    &[],
                );
            }
        }
        prev = Some(f);
        fns.push((f, cant));
        entries.push((e, f));
        let kind = if cant {
            "cantunwind".to_string()
        } else if w1 & 0x8000_0000 != 0 {
            let k = compact_kind(w1);
            if !k.starts_with("pr0") {
                ctx.anom(
                    "arm-exidx-inline-entry-not-pr0",
                    e,
                    format!("entry {i}: {w1:#010x} ({k})"),
                    &[],
                );
            }
            format!("inline:{k}")
        } else {
            let t = prel31(e + 4, w1);
            let end = extabs.partition_point(|s| s.addr <= t);
            let extab = extabs[..end].last().filter(|s| t < s.addr_end());
            match extab {
                None if !extabs.is_empty() => ctx.anom(
                    "arm-exidx-extab-pointer-outside-extab",
                    e,
                    format!("entry {i}: -> {t:#x}"),
                    &[],
                ),
                None if !elf.sections.is_empty() => ctx.anom(
                    "arm-exidx-extab-pointer-without-extab",
                    e,
                    format!("entry {i}: -> {t:#x}"),
                    &[],
                ),
                _ => {}
            }
            match img.read_u32(t) {
                Ok(h) if h & 0x8000_0000 != 0 => {
                    let words = u64::from(additional_words(h));
                    // Offset of the last word. Addresses are 32 bits, so this cannot overflow.
                    let last = t + 4 * words;
                    if extab.is_some_and(|x| last + 4 > x.addr_end())
                        || img.slice(t, last + 4 - t).is_none()
                    {
                        ctx.anom(
                            "arm-extab-entry-truncated",
                            e,
                            format!("entry {i}: {h:#010x} at {t:#x} has {words} more words"),
                            &[],
                        );
                    }
                    format!("extab:compact:{}", compact_kind(h))
                }
                Ok(h) => {
                    let pr = prel31(t, h);
                    let name = syms
                        .name_at(pr)
                        .or_else(|| syms.name_at(pr | 1))
                        .map_or_else(|| plt_or_unknown(elf, pr), str::to_string);
                    format!("extab:generic:{name}")
                }
                Err(_) => {
                    ctx.anom(
                        "arm-extab-entry-unreadable",
                        e,
                        format!("entry {i}: -> {t:#x}"),
                        &[],
                    );
                    "extab:unreadable".into()
                }
            }
        };
        *kinds.entry(kind).or_default() += 1;
    }
    for (k, v) in kinds {
        ctx.count(format!("arm:exidx:{k}"), v);
    }
    crate::ehabi::audit_execution(ctx, img, debug_img, &entries, cfi_sections);
    // Every function should start an entry of its own: a function without one is described
    // by the preceding entry, which is only right if the linker merged identical entries.
    let starts: BTreeMap<u64, bool> = fns.iter().copied().collect();
    let mut funcs = 0u64;
    for s in syms
        .list
        .iter()
        .filter(|s| s.st_type == elf::STT_FUNC && s.size > 0 && s.section_index.is_some())
    {
        let a = s.value & !1;
        if !exec.iter().any(|&(x, y)| a >= x && a < y) {
            continue;
        }
        funcs += 1;
        // Code before the first entry has no unwind information; the linker ends the range
        // of an entry at code without exidx by inserting an EXIDX_CANTUNWIND entry.
        match starts.range(..=a).next_back() {
            None => ctx.count("arm:funcs-before-first-exidx-entry", 1),
            Some((&f, &cant)) => {
                if cant {
                    ctx.count("arm:funcs-in-cantunwind-region", 1);
                } else {
                    ctx.count("arm:funcs-with-unwind-entry", 1);
                }
                if f != a {
                    ctx.count("arm:func-start-without-own-exidx-entry", 1);
                }
            }
        }
    }
    ctx.count("arm:funcs-checked", funcs);
}

fn plt_or_unknown(elf: &Elf, addr: u64) -> String {
    elf.sections
        .iter()
        .find(|s| s.is_alloc() && addr >= s.addr && addr < s.addr_end())
        .map_or_else(|| "unknown".to_string(), |s| format!("in-{}", s.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prel31_sign_extends_bit_30() {
        assert_eq!(prel31(0x1000, 0x10), 0x1010);
        assert_eq!(prel31(0x1000, 0x7fff_fff0), 0x0ff0);
        // Bit 31 is ignored.
        assert_eq!(prel31(0x1000, 0x8000_0010), 0x1010);
    }
}
