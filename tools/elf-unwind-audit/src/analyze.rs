// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Per-file audit: inventory, structure, CFA programs, coverage, and differential checks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use reunwind_core::{ByteOrder, MemoryAccess};
use reunwind_dwarf::{
    CfiRegState, DebugFrameSection, EhFrameHdr, FdeInfo, PointerBases, TableFormat, evaluate_cfi,
    evaluate_cfi_ranges, parse_cie, parse_eh_frame_hdr, parse_fde, read_encoded_pointer,
    read_encoded_scalar, search_remote_fde, search_unwind_table_sized,
};

use crate::cfi::{self, Kind, NRow, ProgCtx, RawRecord};
use crate::elf::{self, Elf, Section};
use crate::image::Image;
use crate::oracle;
use crate::report::{Rec, hex_bytes, hex_digits};

/// Options shared by all files of a scan.
#[derive(Clone, Debug, Default)]
pub struct Opts {
    /// Root of the file system being scanned (for `/usr/lib/debug` lookups).
    pub root: Option<PathBuf>,
    /// `readelf` binary for the differential check, if any.
    pub readelf: Option<String>,
    /// `llvm-dwarfdump` binaries for the differential check.
    pub llvm: Vec<String>,
    /// Seconds before an oracle process is killed.
    pub oracle_timeout: u64,
    /// Skip the differential check for files larger than this many bytes.
    pub oracle_max_size: u64,
}

/// Detailed anomaly records kept per class and file; the rest are only counted.
const DETAILS_PER_CLASS: u32 = 6;

/// Collects records for one file.
pub struct Ctx {
    pub out: Vec<Rec>,
    counts: BTreeMap<String, u64>,
    seen: HashMap<String, u32>,
}

impl Ctx {
    fn new() -> Self {
        Ctx {
            out: Vec::new(),
            counts: BTreeMap::new(),
            seen: HashMap::new(),
        }
    }

    pub fn anom(&mut self, class: &str, addr: u64, detail: impl Into<String>, bytes: &[u8]) {
        self.count(format!("anom:{class}"), 1);
        let n = self.seen.entry(class.to_string()).or_default();
        *n += 1;
        if *n <= DETAILS_PER_CLASS {
            self.out.push(Rec::Anom {
                class: class.to_string(),
                addr,
                detail: detail.into(),
                bytes: hex_bytes(bytes, 32),
            });
        }
    }

    pub fn diff(
        &mut self,
        oracle: &str,
        class: &str,
        kind: Kind,
        fde_off: u64,
        loc: u64,
        detail: String,
    ) {
        self.count(format!("diff:{oracle}:{class}"), 1);
        let key = format!("diff:{oracle}:{class}");
        let n = self.seen.entry(key).or_default();
        *n += 1;
        if *n <= DETAILS_PER_CLASS {
            self.out.push(Rec::Diff {
                oracle: oracle.to_string(),
                class: class.to_string(),
                section: kind.name().to_string(),
                fde_off,
                loc,
                detail,
            });
        }
    }

    pub fn count(&mut self, key: impl Into<String>, n: u64) {
        let slot = self.counts.entry(key.into()).or_default();
        *slot = slot.saturating_add(n);
    }

    pub fn error(&mut self, msg: impl Into<String>) {
        self.out.push(Rec::Error { msg: msg.into() });
    }

    fn finish(mut self) -> Vec<Rec> {
        for (key, value) in std::mem::take(&mut self.counts) {
            self.out.push(Rec::Count { key, value });
        }
        self.out
    }
}

/// A parsed FDE and where it came from.
#[derive(Clone, Debug)]
pub struct FdeRec {
    pub kind: Kind,
    /// Offset of the FDE within its section.
    pub off: u64,
    pub info: FdeInfo,
    /// Inside executable code and not a discarded-code tombstone.
    pub live: bool,
}

/// Everything about one call frame section needed by later checks.
pub struct CfiSection {
    pub kind: Kind,
    pub addr: u64,
    pub fdes: Vec<FdeRec>,
    pub bases: PointerBases,
}

/// Read, parse, and audit one file, returning all records.
pub fn analyze_file(path: &Path, opts: &Opts) -> Vec<Rec> {
    let mut ctx = Ctx::new();
    match Elf::open(path) {
        Ok(elf) => audit_elf(&mut ctx, path, &elf, opts),
        Err(e) => ctx.error(e),
    }
    ctx.finish()
}

fn etype_name(t: u16) -> String {
    match t {
        elf::ET_REL => "REL".into(),
        elf::ET_EXEC => "EXEC".into(),
        elf::ET_DYN => "DYN".into(),
        elf::ET_CORE => "CORE".into(),
        o => format!("{o:#x}"),
    }
}

fn audit_elf(ctx: &mut Ctx, path: &Path, elf: &Elf, opts: &Opts) {
    let mut note_problems = Vec::new();
    let build_id = elf.build_id_reporting(&mut note_problems);
    let mut features: Vec<String> = Vec::new();
    for p in &elf.header_problems {
        ctx.anom("elf-header-problem", 0, p.clone(), &[]);
    }
    for p in note_problems {
        ctx.anom("elf-note-problem", 0, p, &[]);
    }

    // ---- Inventory --------------------------------------------------------------------
    let mut feature = |f: &str| features.push(f.to_string());
    if elf.sections.is_empty() {
        feature("no-section-headers");
    }
    let eh_secs: Vec<&Section> = elf.sections_named(".eh_frame").collect();
    if eh_secs.len() > 1 {
        ctx.anom(
            "multiple-eh-frame-sections",
            0,
            format!("{} .eh_frame sections", eh_secs.len()),
            &[],
        );
    }
    for s in &eh_secs {
        feature(if s.has_file_data() {
            "eh_frame"
        } else {
            "eh_frame(nobits)"
        });
        if s.has_file_data() && !s.is_alloc() && elf.e_type != elf::ET_REL {
            ctx.anom("eh-frame-not-alloc", s.addr, "SHF_ALLOC clear", &[]);
        }
    }
    let hdr_sec = elf.section(".eh_frame_hdr");
    if let Some(s) = hdr_sec {
        feature(if s.has_file_data() {
            "eh_frame_hdr"
        } else {
            "eh_frame_hdr(nobits)"
        });
    }
    let mut debug_frame_secs: Vec<&Section> = Vec::new();
    for s in &elf.sections {
        match s.name.as_str() {
            ".debug_frame" | ".zdebug_frame" => {
                let compressed = s.flags & elf::SHF_COMPRESSED != 0;
                let f = match (s.name.as_str(), compressed, s.has_file_data()) {
                    (_, _, false) => "debug_frame(nobits)".to_string(),
                    (".zdebug_frame", _, _) => "zdebug_frame".to_string(),
                    (_, true, _) => {
                        let t = elf
                            .section_data(s)
                            .and_then(|d| elf.endian.u32(&d, 0))
                            .unwrap_or(0);
                        format!("debug_frame(shf_compressed:{t})")
                    }
                    _ => "debug_frame".to_string(),
                };
                feature(&f);
                if s.has_file_data() {
                    debug_frame_secs.push(s);
                }
            }
            ".gnu_debugdata" => feature("gnu_debugdata"),
            ".sframe" => feature("sframe"),
            ".ARM.exidx" => feature("arm_exidx"),
            _ if s.is_arm_extab() => feature("arm_extab"),
            ".gnu_debuglink" => feature("gnu_debuglink"),
            ".gnu_debugaltlink" => feature("gnu_debugaltlink"),
            ".symtab" => feature("symtab"),
            ".eh_frame_entry" => feature("eh_frame_entry"),
            _ => {}
        }
        if s.name.starts_with(".ARM.exidx.") {
            ctx.count("arm:exidx-subsection-in-linked-image", 1);
        }
    }
    let pt_eh: Vec<&elf::Phdr> = elf
        .phdrs
        .iter()
        .filter(|p| p.p_type == elf::PT_GNU_EH_FRAME)
        .collect();
    if !pt_eh.is_empty() {
        feature("pt_gnu_eh_frame");
    }
    if let Some(b) = &build_id {
        feature(&format!("build_id:{}", b.len()));
    }
    for p in elf
        .section(".comment")
        .and_then(|s| elf.section_data(s))
        .map(|d| producers(&d))
        .unwrap_or_default()
    {
        ctx.count(format!("producer:{p}"), 1);
    }
    let file_rec = Rec::File {
        machine: elf::machine_name(elf.machine, elf.is64),
        class: if elf.is64 { 64 } else { 32 },
        endian: if elf.endian == ByteOrder::Little {
            'L'
        } else {
            'B'
        },
        etype: etype_name(elf.e_type),
        build_id: build_id
            .as_ref()
            .map_or_else(|| "-".into(), |b| hex_digits(b)),
        features: features.join(","),
    };
    // The File record goes first so the supervisor can attribute later records.
    ctx.out.insert(0, file_rec);

    // PT_GNU_EH_FRAME must describe exactly the .eh_frame_hdr section (LSB Core 5.0 §11.2).
    match (pt_eh.first(), hdr_sec) {
        (Some(p), Some(s)) => {
            if p.vaddr != s.addr || p.memsz != s.size || (s.has_file_data() && p.offset != s.offset)
            {
                ctx.anom(
                    "pt-gnu-eh-frame-mismatch",
                    p.vaddr,
                    format!(
                        "PT_GNU_EH_FRAME vaddr {:#x} memsz {:#x} off {:#x} vs .eh_frame_hdr addr {:#x} size {:#x} off {:#x}",
                        p.vaddr, p.memsz, p.offset, s.addr, s.size, s.offset
                    ),
                    &[],
                );
            }
        }
        (Some(p), None) if !elf.sections.is_empty() => {
            ctx.anom(
                "pt-gnu-eh-frame-without-section",
                p.vaddr,
                "PT_GNU_EH_FRAME but no .eh_frame_hdr section",
                &[],
            );
        }
        (None, Some(s)) if s.has_file_data() && elf.e_type != elf::ET_REL => {
            ctx.anom(
                "eh-frame-hdr-without-pt-gnu-eh-frame",
                s.addr,
                ".eh_frame_hdr section but no PT_GNU_EH_FRAME",
                &[],
            );
        }
        _ => {}
    }
    if pt_eh.len() > 1 {
        ctx.anom("multiple-pt-gnu-eh-frame", 0, "", &[]);
    }

    debuginfo_checks(ctx, path, elf, build_id.as_deref(), opts);

    if elf.endian == ByteOrder::Big && !(elf.is64 && elf.machine == elf::EM_S390) {
        ctx.count("skip:big-endian", 1);
        return;
    }
    if elf.e_type == elf::ET_REL || elf.e_type == elf::ET_CORE {
        ctx.count(format!("skip:{}", etype_name(elf.e_type)), 1);
        return;
    }

    // ---- Unwind tables ----------------------------------------------------------------
    // A separate debug file (objcopy --only-keep-debug) keeps the section and program
    // headers but no loadable contents: only its .debug_frame can be audited.
    let debug_only = elf
        .sections
        .iter()
        .any(|s| s.is_exec() && !s.has_file_data())
        && !elf
            .sections
            .iter()
            .any(|s| s.is_exec() && s.has_file_data());
    if debug_only {
        ctx.count("debug-only-file", 1);
    }
    let img = if debug_only {
        Image::new(elf.endian)
    } else {
        build_image(ctx, elf)
    };
    let exec = exec_ranges(elf);
    let syms = symbols(ctx, elf);
    let mut sections: Vec<CfiSection> = Vec::new();

    // A separate debug file keeps PT_GNU_EH_FRAME but not the .eh_frame_hdr contents.
    let hdr_addr = match hdr_sec {
        _ if debug_only => None,
        Some(s) if s.has_file_data() => Some(s.addr),
        Some(_) => None,
        None => pt_eh.first().map(|p| p.vaddr),
    };
    let hdr_size = hdr_sec
        .map(|s| s.size)
        .or_else(|| pt_eh.first().map(|p| p.filesz))
        .unwrap_or(0);
    if let Some(p) = pt_eh.first()
        && !debug_only
        && p.filesz != p.memsz
    {
        ctx.anom(
            "pt-gnu-eh-frame-filesz-not-memsz",
            p.vaddr,
            format!("filesz {:#x} memsz {:#x}", p.filesz, p.memsz),
            &[],
        );
    }
    let bases = PointerBases {
        addr_size: elf.addr_size(),
        text_base: None,
        data_base: hdr_addr,
        func_base: None,
    };

    let mut eh_extent: Option<(u64, u64)> = eh_secs
        .iter()
        .find(|s| s.has_file_data() && s.size > 0)
        .map(|s| (s.addr, s.size));
    if eh_extent.is_none()
        && elf.sections.is_empty()
        && let Some(h) = hdr_addr
    {
        // Without section headers, find .eh_frame through eh_frame_ptr and bound it by the
        // end of its PT_LOAD segment (LSB Core 5.0 §10.6.2).
        eh_extent = eh_frame_from_hdr(&img, h, hdr_size, &bases).and_then(|start| {
            let seg = elf.load_segment_for(start)?;
            let end = seg.vaddr.checked_add(seg.filesz)?;
            Some((start, end.checked_sub(start)?))
        });
        if eh_extent.is_some() {
            ctx.count("sectionless:eh_frame-located-via-hdr", 1);
        }
    }
    if let Some((addr, size)) = eh_extent {
        match img.slice(addr, size) {
            Some(bytes) => {
                let index = hdr_addr
                    .filter(|_| elf.machine == elf::EM_LOONGARCH && elf.is64)
                    .and_then(|h| {
                        parse_eh_frame_hdr(&img, h, h.checked_add(hdr_size)?, &bases).ok()
                    });
                let s = audit_cfi_section(
                    ctx,
                    elf,
                    &img,
                    Kind::Eh,
                    addr,
                    bytes,
                    bases,
                    None,
                    index,
                    &exec,
                    &syms,
                );
                sections.push(s);
            }
            None => ctx.anom(
                "eh-frame-not-in-load-segment",
                addr,
                "cannot read .eh_frame through PT_LOAD",
                &[],
            ),
        }
    }

    let mut debug_img = Image::new(elf.endian);
    if let Some(s) = debug_frame_secs.first() {
        if debug_frame_secs.len() > 1 {
            ctx.anom("multiple-debug-frame-sections", 0, "", &[]);
        }
        match elf
            .section_data(s)
            .ok_or_else(|| "unreadable".to_string())
            .and_then(|raw| elf::decompress_section(elf, s, raw))
        {
            Ok((bytes, how)) => {
                ctx.count(format!("debug_frame:compression:{how}"), 1);
                let size = bytes.len() as u64;
                // Place `.debug_frame` at its own section address (0 for normal non-SHF_ALLOC
                // sections) so PC-relative FDE encodings resolve against the real base.
                let debug_base = s.addr;
                debug_img.add(debug_base, bytes);
                let bytes = debug_img.slice(debug_base, size).unwrap_or(&[]);
                let dbg = DebugFrameSection {
                    start: debug_base,
                    len: size,
                };
                let dbases = PointerBases {
                    addr_size: elf.addr_size(),
                    text_base: None,
                    data_base: None,
                    func_base: None,
                };
                let cs = audit_cfi_section(
                    ctx,
                    elf,
                    &debug_img,
                    Kind::Debug,
                    debug_base,
                    bytes,
                    dbases,
                    Some(dbg),
                    None,
                    &exec,
                    &syms,
                );
                sections.push(cs);
            }
            Err(e) => ctx.anom("debug-frame-decompress-failed", 0, e, &[]),
        }
    }

    if let Some(h) = hdr_addr {
        let eh = sections.iter().find(|s| s.kind == Kind::Eh);
        audit_eh_frame_hdr(ctx, &img, h, hdr_size, eh, &bases, &exec);
    }

    if elf.machine == elf::EM_ARM && !debug_only {
        crate::exidx::audit_exidx(ctx, elf, &img, &debug_img, &exec, &syms, &sections);
    }

    coverage_checks(ctx, elf, &syms, &sections);

    // ---- Differential check -----------------------------------------------------------
    if (opts.readelf.is_none() && opts.llvm.is_empty())
        || sections.iter().all(|s| s.fdes.is_empty())
    {
        // Nothing to compare.
    } else if elf.sections.is_empty() {
        ctx.count("oracle:skipped-no-section-headers", 1);
    } else if elf.file_size > opts.oracle_max_size {
        ctx.count("oracle:skipped-large-file", 1);
    } else {
        oracle::compare_all(ctx, path, elf, &img, &debug_img, &sections, opts);
    }
}

/// The distinct producer strings in a `.comment` section.
fn producers(data: &[u8]) -> BTreeSet<String> {
    data.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).trim().to_string())
        .collect()
}

/// Build the loaded image: every `PT_LOAD` segment's file contents, except that executable
/// sections are left as untouched zero pages. As with metadata-only readers,
/// instruction-dependent SVE epilogue recovery is unavailable for those sections.
/// Segments that cannot be loaded are left out and reported.
fn build_image(ctx: &mut Ctx, elf: &Elf) -> Image {
    let mut img = Image::new(elf.endian);
    for p in elf.phdrs.iter().filter(|p| p.p_type == elf::PT_LOAD) {
        if p.filesz == 0 {
            continue;
        }
        let mut skipped = |why: &str| {
            let detail = format!("{why}: offset {:#x} filesz {:#x}", p.offset, p.filesz);
            ctx.anom("load-segment-skipped", p.vaddr, detail, &[]);
        };
        if p.offset
            .checked_add(p.filesz)
            .is_none_or(|end| end > elf.file_size)
        {
            skipped("past the end of the file");
            continue;
        }
        let len = match usize::try_from(p.filesz) {
            Ok(len) if len <= 1 << 31 => len,
            _ => {
                skipped("too large");
                continue;
            }
        };
        let mut buf = vec![0u8; len];
        // File ranges of the segment that hold executable sections.
        let mut holes: Vec<(u64, u64)> = elf
            .sections
            .iter()
            .filter(|s| s.is_exec() && s.has_file_data() && s.size > 0)
            .filter_map(|s| {
                let start = s.offset.max(p.offset);
                let end = s
                    .offset
                    .saturating_add(s.size)
                    .min(p.offset.saturating_add(p.filesz));
                (start < end).then_some((start, end))
            })
            .collect();
        holes.sort_unstable();
        let mut cur = p.offset;
        let seg_end = p.offset.saturating_add(p.filesz);
        let mut ok = true;
        let read_range = |from: u64, to: u64, buf: &mut Vec<u8>| {
            if from >= to {
                return true;
            }
            let (Some(data), Ok(at)) =
                (elf.read(from, to - from), usize::try_from(from - p.offset))
            else {
                return false;
            };
            if let Some(dst) = buf.get_mut(at..at + data.len()) {
                dst.copy_from_slice(&data);
                true
            } else {
                false
            }
        };
        for (hs, he) in holes {
            if hs > cur {
                ok &= read_range(cur, hs, &mut buf);
            }
            cur = cur.max(he);
        }
        ok &= read_range(cur, seg_end, &mut buf);
        if !ok {
            skipped("unreadable");
        } else if !img.add(p.vaddr, buf) {
            skipped("overlaps another segment or the end of the address space");
        }
    }
    if elf.phdrs.is_empty() {
        for s in elf
            .sections
            .iter()
            .filter(|s| s.is_alloc() && !s.is_exec() && s.has_file_data())
        {
            if let Some(d) = elf.section_data(s) {
                img.add(s.addr, d);
            }
        }
    }
    img
}

/// Address ranges of executable code: `PF_X` `PT_LOAD` segments, or executable sections
/// when the file has no program headers.
fn exec_ranges(elf: &Elf) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = elf
        .phdrs
        .iter()
        .filter(|p| p.p_type == elf::PT_LOAD && p.flags & elf::PF_X != 0)
        .map(|p| (p.vaddr, p.vaddr.saturating_add(p.memsz)))
        .collect();
    if v.is_empty() {
        v = elf
            .sections
            .iter()
            .filter(|s| s.is_exec() && s.is_alloc())
            .map(|s| (s.addr, s.addr_end()))
            .collect();
    }
    v.sort_unstable();
    v
}

/// Function and other code symbols, preferring `.symtab` over `.dynsym`.
pub struct Syms {
    pub list: Vec<elf::Sym>,
    pub from_symtab: bool,
    by_addr: BTreeMap<u64, Vec<usize>>,
}

impl Syms {
    pub fn name_at(&self, addr: u64) -> Option<&str> {
        self.by_addr
            .get(&addr)
            .and_then(|v| v.first())
            .and_then(|&i| self.list.get(i))
            .map(|s| s.name.as_str())
    }
}

/// Effective code address of a symbol: AAELF32 §5.5.3 tags Thumb function
/// symbols in bit 0 of `st_value`, while code ranges and FDEs use even addresses.
fn sym_addr(machine: u16, s: &elf::Sym) -> u64 {
    if machine == elf::EM_ARM && matches!(s.st_type, elf::STT_FUNC | elf::STT_GNU_IFUNC) {
        s.value & !1
    } else {
        s.value
    }
}

/// Arm ELF mapping symbols `$a`, `$t`, `$d` (and `$a.*`/`$t.*`/`$d.*`, AAELF32 §5.5.5).
fn is_arm_mapping_symbol(s: &elf::Sym) -> bool {
    if s.st_type != elf::STT_NOTYPE {
        return false;
    }
    let b = s.name.as_bytes();
    matches!(b.first(), Some(b'$'))
        && matches!(b.get(1), Some(b'a' | b't' | b'd'))
        && matches!(b.get(2), None | Some(b'.'))
}

fn symbols(ctx: &mut Ctx, elf: &Elf) -> Syms {
    let mut problems = Vec::new();
    let mut read = |sh_type| {
        let section = elf.sections.iter().find(|s| s.sh_type == sh_type)?;
        elf.symbols(section, &mut problems)
    };
    let (list, from_symtab) = match read(elf::SHT_SYMTAB) {
        Some(list) => (list, true),
        None => (read(elf::SHT_DYNSYM).unwrap_or_default(), false),
    };
    for p in problems {
        ctx.anom("elf-symbol-table-problem", 0, p, &[]);
    }
    let mut by_addr: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (i, s) in list.iter().enumerate() {
        if s.section_index.is_some()
            && !s.name.is_empty()
            && !(elf.machine == elf::EM_ARM && is_arm_mapping_symbol(s))
        {
            by_addr.entry(sym_addr(elf.machine, s)).or_default().push(i);
        }
    }
    Syms {
        list,
        from_symtab,
        by_addr,
    }
}

/// `eh_frame_ptr` from the `size` bytes of `.eh_frame_hdr` at `hdr`.
fn eh_frame_from_hdr(img: &Image, hdr: u64, size: u64, bases: &PointerBases) -> Option<u64> {
    let end = hdr.checked_add(size)?;
    let mut cur = hdr.checked_add(4).filter(|&fields| fields <= end)?;
    let enc = img.read_u8(hdr + 1).ok()?;
    read_encoded_pointer(img, &mut cur, Some(end), enc, bases).ok()?
}

/// Audit one `.eh_frame` or `.debug_frame` section held in `bytes` at address `addr` of
/// `img`, returning its parsed FDEs.
#[allow(clippy::too_many_arguments)]
fn audit_cfi_section(
    ctx: &mut Ctx,
    elf: &Elf,
    img: &Image,
    kind: Kind,
    addr: u64,
    bytes: &[u8],
    bases: PointerBases,
    debug: Option<DebugFrameSection>,
    index: Option<EhFrameHdr>,
    exec: &[(u64, u64)],
    syms: &Syms,
) -> CfiSection {
    let kn = kind.name();
    let walk = cfi::walk_records(bytes, kind, elf.endian);
    let rec_bytes = |off: u64| {
        let o = usize::try_from(off).unwrap_or(usize::MAX);
        bytes.get(o..).unwrap_or(&[])
    };
    if let Some((off, why)) = &walk.stop {
        ctx.anom(
            &format!("{kn}-walk-stopped"),
            addr + off,
            why.clone(),
            rec_bytes(*off),
        );
    }
    match (kind, walk.terminator) {
        (Kind::Eh, None) if walk.stop.is_none() => {
            ctx.count("eh_frame:no-terminator", 1);
        }
        (Kind::Eh, Some(t)) => {
            let (n, nonzero) = walk.after_terminator;
            if nonzero > 0 && elf.sections.is_empty() {
                // Without section headers .eh_frame was bounded by its segment's end, so the
                // following sections (.gcc_except_table, ...) are expected after it.
                ctx.count("sectionless:data-after-eh-frame-terminator", 1);
            } else if nonzero > 0 {
                ctx.anom(
                    "eh-frame-data-after-terminator",
                    addr + t,
                    format!("{n} bytes after terminator, {nonzero} non-zero"),
                    rec_bytes(t + 4),
                );
            } else if n > 0 {
                ctx.count("eh_frame:zero-padding-after-terminator", 1);
            }
        }
        _ => {}
    }
    if walk.zero_entries > 0 {
        ctx.count(format!("{kn}:zero-length-entries"), walk.zero_entries);
    }

    let addr_size = elf.addr_size();
    let cie_offs: HashSet<u64> = walk
        .records
        .iter()
        .filter_map(|r| match *r {
            RawRecord::Cie { off, .. } => Some(off),
            RawRecord::Fde { .. } => None,
        })
        .collect();
    let mut cie_hdrs: BTreeMap<u64, cfi::CieHdr> = BTreeMap::new();
    let mut fdes: Vec<FdeRec> = Vec::new();
    let mut n_fde = 0u64;
    let align = if kind == Kind::Eh {
        4
    } else {
        u64::from(addr_size)
    };
    for r in &walk.records {
        let (off, end, dwarf64) = match r {
            RawRecord::Cie { off, end, dwarf64 }
            | RawRecord::Fde {
                off, end, dwarf64, ..
            } => (*off, *end, *dwarf64),
        };
        if dwarf64 {
            ctx.count(format!("{kn}:dwarf64-records"), 1);
        }
        if (end - off) % align != 0 {
            ctx.count(format!("{kn}:record-size-not-multiple-of-{align}"), 1);
        }
        match r {
            RawRecord::Cie { .. } => {
                ctx.count("n:cie", 1);
                audit_cie(
                    ctx,
                    img,
                    kind,
                    addr,
                    bytes,
                    off,
                    end,
                    dwarf64,
                    &bases,
                    syms,
                    &mut cie_hdrs,
                );
            }
            RawRecord::Fde { cie_ptr, .. } => {
                n_fde += 1;
                let cie_off = match kind {
                    Kind::Eh => (off + if dwarf64 { 12 } else { 4 }).checked_sub(*cie_ptr),
                    Kind::Debug => Some(*cie_ptr),
                };
                if cie_off.is_none_or(|c| !cie_hdrs.contains_key(&c)) {
                    let cie = cie_off.filter(|c| cie_offs.contains(c));
                    match cie {
                        // DWARF 5 §6.4.1: a .debug_frame CIE can be anywhere in the section.
                        Some(c) if c > off => {
                            ctx.count(format!("{kn}:fde-cie-pointer-forward"), 1);
                        }
                        // The CIE itself was already reported.
                        Some(_) => ctx.count(format!("{kn}:fde-with-undecodable-cie"), 1),
                        None => ctx.anom(
                            "fde-cie-pointer-not-a-cie",
                            addr + off,
                            format!("{kn} FDE CIE pointer {cie_ptr:#x} -> {cie_off:?}"),
                            rec_bytes(off),
                        ),
                    }
                }
                match parse_fde(img, addr + off, debug, &bases) {
                    Ok(mut info) => {
                        // DEVIATION(loongarch64-implicit-pcrel, LSB 5.0 §10.6.1.2): Probe
                        // the possible relative start. Only the indexed decoder can
                        // confirm it, and it must select this very record. The field
                        // follows the initial length and four-byte CIE pointer.
                        if let Some(header) = &index
                            && info.cie.fde_encoding == reunwind_dwarf::pe::DW_EH_PE_ABSPTR
                            && let Some(pc) = info
                                .fde_addr
                                .checked_add(if dwarf64 { 16 } else { 8 })
                                .and_then(|place| {
                                    place.checked_add_signed(info.initial_location as i64)
                                })
                            && let Ok(found) = header.find_fde(img, None, &bases, pc)
                            && found.fde_addr == info.fde_addr
                            && found.start_ip == pc
                            && found.start_ip != info.start_ip
                        {
                            info = found;
                            ctx.count("hdr:implicit-pcrel", 1);
                        }
                        let live =
                            audit_fde(ctx, elf, img, kind, addr, off, &info, &bases, exec, syms);
                        fdes.push(FdeRec {
                            kind,
                            off,
                            info,
                            live,
                        });
                    }
                    Err(e) => ctx.anom(
                        &format!("{kn}-fde-parse-error:{e:?}"),
                        addr + off,
                        format!("reunwind parse_fde failed at section offset {off:#x}"),
                        rec_bytes(off),
                    ),
                }
            }
        }
    }
    ctx.count(
        format!("n:fde:{}", if kind == Kind::Eh { "eh" } else { "debug" }),
        n_fde,
    );

    // Overlapping and duplicate FDE ranges among the parsed, non-empty, non-discarded FDEs.
    let mut ranges: Vec<(u64, u64, u64)> = fdes
        .iter()
        .filter(|f| f.info.end_ip > f.info.start_ip && f.live)
        .map(|f| (f.info.start_ip, f.info.end_ip, f.off))
        .collect();
    ranges.sort_unstable();
    let mut max_end: Option<(u64, u64, u64)> = None;
    for &(s, e, off) in &ranges {
        if let Some((ps, pe, poff)) = max_end
            && s < pe
        {
            let class = if s == ps && e == pe {
                format!("{kn}-fde-duplicate-range")
            } else {
                format!("{kn}-fde-overlap")
            };
            ctx.anom(
                &class,
                s,
                format!("FDE@{off:#x} [{s:#x},{e:#x}) overlaps FDE@{poff:#x} [{ps:#x},{pe:#x})"),
                &[],
            );
        }
        if max_end.is_none_or(|(_, pe, _)| e > pe) {
            max_end = Some((s, e, off));
        }
    }

    CfiSection {
        kind,
        addr,
        fdes,
        bases,
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_cie(
    ctx: &mut Ctx,
    img: &Image,
    kind: Kind,
    addr: u64,
    bytes: &[u8],
    off: u64,
    end: u64,
    dwarf64: bool,
    bases: &PointerBases,
    syms: &Syms,
    cie_hdrs: &mut BTreeMap<u64, cfi::CieHdr>,
) {
    let kn = kind.name();
    let rec = bytes
        .get(usize::try_from(off).unwrap_or(usize::MAX)..)
        .unwrap_or(&[]);
    let mine = cfi::decode_cie(bytes, off, end, dwarf64, kind, bases.addr_size);
    let rust = parse_cie(img, addr + off, kind == Kind::Debug, bases);
    let h = match mine {
        Ok(h) => h,
        Err(e) => {
            ctx.anom(&format!("{kn}-cie-undecodable"), addr + off, e, rec);
            if let Ok(r) = rust {
                ctx.anom(
                    "cie-decoder-disagree",
                    addr + off,
                    format!("own decoder failed, reunwind parsed {r:?}"),
                    rec,
                );
            }
            return;
        }
    };
    ctx.count(format!("{kn}:cie:version:{}", h.version), 1);
    ctx.count(format!("{kn}:cie:aug:\"{}\"", h.augmentation), 1);
    ctx.count(format!("{kn}:cie:ra:{}", h.ra), 1);
    ctx.count(format!("{kn}:cie:caf:{}", h.code_align), 1);
    ctx.count(format!("{kn}:cie:daf:{}", h.data_align), 1);
    if let Some(e) = h.fde_enc {
        ctx.count(format!("{kn}:cie:enc:R:{e:#04x}"), 1);
    }
    if let Some(e) = h.lsda_enc {
        ctx.count(format!("{kn}:cie:enc:L:{e:#04x}"), 1);
    }
    if let Some(e) = h.pers_enc {
        ctx.count(format!("{kn}:cie:enc:P:{e:#04x}"), 1);
    }
    if h.signal {
        ctx.count(format!("{kn}:cie:signal-frame-S"), 1);
    }
    if h.bkey {
        ctx.count(format!("{kn}:cie:pac-bkey-B"), 1);
    }
    if h.mte_tagged {
        ctx.count(format!("{kn}:cie:mte-G"), 1);
    }
    if h.pauth_lr {
        ctx.count(format!("{kn}:cie:pauth-lr-N"), 1);
    }
    if let (Some(a), Some(s)) = (h.addr_size, h.segment_size) {
        ctx.count(format!("{kn}:cie:addr_size:{a}:seg:{s}"), 1);
    }
    if !h.unknown_aug.is_empty() {
        ctx.anom(
            "cie-unknown-augmentation",
            addr + off,
            format!("augmentation \"{}\"", h.augmentation),
            rec,
        );
    }
    match (kind, h.version) {
        (Kind::Eh, 1 | 3) | (Kind::Debug, 1 | 3 | 4) => {}
        (k, v) => ctx.anom(
            &format!("{}-cie-version-{v}", k.name()),
            addr + off,
            "CIE version outside DWARF 5 §6.4.1 / LSB Core 5.0 §10.6.1.1",
            rec,
        ),
    }
    if let Some(e) = h.fde_enc
        && (e & 0x70 > 0x50 || matches!(e & 0x0f, 0x05..=0x08 | 0x0d..=0x0f))
        && e != 0xff
    {
        ctx.anom(
            "cie-invalid-fde-encoding",
            addr + off,
            format!("{e:#x}"),
            rec,
        );
    }
    if let Some(e) = h.fde_enc
        && e & 0x80 != 0
        && e != 0xff
    {
        ctx.anom(
            "cie-indirect-fde-encoding",
            addr + off,
            format!("{e:#x}"),
            rec,
        );
    }

    // Personality routine (LSB Core 5.0 §10.6.1.1 'P').
    if let (Some(enc), Some(poff)) = (h.pers_enc, h.pers_off) {
        let mut cur = addr + poff;
        let mut b = *bases;
        if let Some(a) = h.addr_size {
            b.addr_size = a;
        }
        let name = if enc == 0xff {
            "omitted".to_string()
        } else {
            let direct = read_encoded_pointer(img, &mut cur, None, enc & 0x7f, &b);
            match direct {
                Ok(Some(slot)) if enc & 0x80 != 0 => match syms.name_at(slot) {
                    Some(n) => n.strip_prefix("DW.ref.").unwrap_or(n).to_string(),
                    None => "indirect(no symbol at slot)".to_string(),
                },
                Ok(Some(target)) => syms
                    .name_at(target)
                    .map_or_else(|| "direct(no symbol)".to_string(), str::to_string),
                Ok(None) => "omitted".to_string(),
                Err(e) => format!("undecodable({e:?})"),
            }
        };
        ctx.count(format!("personality:{name}"), 1);
    }

    // Cross-check reunwind's CIE parser against the independent decoder.
    match rust {
        Ok(r) => {
            let mut diffs = Vec::new();
            if r.version != h.version {
                diffs.push("version");
            }
            if r.code_align_factor != h.code_align {
                diffs.push("code_align");
            }
            if r.data_align_factor != h.data_align {
                diffs.push("data_align");
            }
            if r.return_addr_reg != h.ra {
                diffs.push("ra");
            }
            if r.fde_encoding != h.fde_enc.unwrap_or(0) {
                diffs.push("fde_encoding");
            }
            if r.lsda_encoding != h.lsda_enc.unwrap_or(0xff) {
                diffs.push("lsda_encoding");
            }
            if r.is_signal_frame != h.signal {
                diffs.push("signal");
            }
            if r.initial_insns_start != addr + h.insns_off {
                diffs.push("initial_insns_start");
            }
            if r.initial_insns_end != addr + end {
                diffs.push("initial_insns_end");
            }
            if !diffs.is_empty() {
                ctx.anom(
                    &format!("cie-decoder-disagree:{}", diffs.join("+")),
                    addr + off,
                    format!("aug \"{}\" own {h:?} rust {r:?}", h.augmentation),
                    rec,
                );
            }
            // Walk the initial instructions once per CIE.
            let start = r.initial_insns_start;
            let len = r.initial_insns_end.saturating_sub(start);
            if let Some(prog) = img.slice(start, len) {
                let st = cfi::walk_ops(
                    prog,
                    &ProgCtx {
                        endian: img.byte_order(),
                        is_cie: true,
                        code_align: r.code_align_factor,
                        fde_enc: r.fde_encoding,
                        addr_size: r.addr_size,
                        segment_size: r.segment_size,
                        start_loc: 0,
                        end_loc: 0,
                        cfa_reg_defined: false,
                        prog_addr: start,
                    },
                );
                report_ops(ctx, kind, addr + off, &st, prog, true);
            }
        }
        Err(e) => ctx.anom(
            &format!("{kn}-cie-parse-error:{e:?}"),
            addr + off,
            format!(
                "reunwind parse_cie failed; aug \"{}\" v{}",
                h.augmentation, h.version
            ),
            rec,
        ),
    }
    cie_hdrs.insert(off, h);
}

fn report_ops(ctx: &mut Ctx, kind: Kind, at: u64, st: &cfi::OpStats, prog: &[u8], cie: bool) {
    let kn = kind.name();
    let what = if cie { "cie" } else { "fde" };
    for (name, n) in &st.ops {
        ctx.count(format!("{kn}:op:{name}"), *n);
    }
    if let Some((op, a)) = st.unknown {
        ctx.anom(
            &format!("cfa-unknown-opcode:{op:#04x}"),
            a,
            format!("{kn} {what} at {at:#x}"),
            prog,
        );
    }
    if let Some((op, a)) = st.truncated {
        ctx.anom(
            &format!("cfa-truncated-operand:{}", cfi::op_name(op)),
            a,
            format!("{kn} {what} at {at:#x}"),
            prog,
        );
    }
    if let Some(a) = st.restore_underflow {
        ctx.anom(
            "cfa-restore-state-underflow",
            a,
            format!("{kn} {what} at {at:#x}"),
            prog,
        );
    }
    if st.depth_at_end > 0 {
        ctx.count(format!("{kn}:remember-state-unbalanced-at-end"), 1);
    }
    if st.max_depth > 8 {
        ctx.anom(
            "cfa-remember-depth>8",
            at,
            format!("{kn} {what} depth {}", st.max_depth),
            prog,
        );
    }
    if st.max_depth > 1 {
        ctx.count(format!("{kn}:remember-state-nested"), 1);
    }
    if let Some((a, loc)) = st.past_end {
        ctx.anom(
            "cfa-advance-past-fde-end",
            a,
            format!("{kn} fde at {at:#x}: location {loc:#x}"),
            prog,
        );
    }
    if let Some(a) = st.loc_backwards {
        ctx.anom(
            "cfa-set-loc-backwards",
            a,
            format!("{kn} {what} at {at:#x}"),
            prog,
        );
    }
    for r in &st.regs_high {
        ctx.count(format!("{kn}:reg>=40:{r}"), 1);
    }
    if let Some((a, op, offset)) = st.cfa_offset_out_of_range {
        ctx.anom(
            "cfa-offset-out-of-range",
            a,
            format!(
                "{kn} {what} at {at:#x}: DW_CFA_{} {offset:#x} exceeds i64::MAX",
                cfi::op_name(op)
            ),
            prog,
        );
    }
    if let Some(a) = st.cfa_offset_without_reg {
        ctx.anom(
            "cfa-offset-without-register-rule",
            a,
            format!("{kn} {what} at {at:#x}"),
            prog,
        );
    }
    for (class, hit) in [
        (
            "cfa-register-without-cfa-rule",
            st.cfa_register_without_rule,
        ),
        (
            "cfa-register-after-cfa-expression",
            st.cfa_register_after_expr,
        ),
    ] {
        if let Some(a) = hit {
            ctx.anom(class, a, format!("{kn} {what} at {at:#x}"), prog);
        }
    }
    if let Some(a) = st.cfa_offset_after_expr {
        ctx.anom(
            "cfa-offset-while-cfa-is-expression",
            a,
            format!("{kn} {what} at {at:#x}"),
            prog,
        );
    }
    if st.cie_advances {
        ctx.anom(
            "cie-initial-instructions-advance",
            at,
            format!("{kn} CIE initial instructions move the location"),
            prog,
        );
    }
    if st.cie_state_ops {
        ctx.count(format!("{kn}:cie-uses-restore-or-remember"), 1);
    }
    if let Some(e) = st.set_loc_unsupported {
        ctx.anom(
            "cfa-set-loc-encoding",
            at,
            format!("DW_CFA_set_loc with FDE encoding {e:#x}"),
            prog,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_fde(
    ctx: &mut Ctx,
    elf: &Elf,
    img: &Image,
    kind: Kind,
    addr: u64,
    off: u64,
    f: &FdeInfo,
    bases: &PointerBases,
    exec: &[(u64, u64)],
    syms: &Syms,
) -> bool {
    let kn = kind.name();
    let fde_addr = addr.saturating_add(off);
    let raw = img
        .slice(fde_addr, 32.min(f.insns_end.saturating_sub(fde_addr)))
        .unwrap_or(&[]);
    let mask = if elf.is64 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    if f.end_ip == f.start_ip {
        ctx.anom(
            &format!("{kn}-fde-zero-length"),
            f.start_ip,
            format!("FDE@{off:#x}"),
            raw,
        );
    } else if f.end_ip < f.start_ip {
        ctx.anom(
            &format!("{kn}-fde-range-wraps"),
            f.start_ip,
            format!("FDE@{off:#x} end {:#x}", f.end_ip),
            raw,
        );
    }
    if !elf.is64 && (f.start_ip > mask || f.end_ip > mask + 1) {
        ctx.anom(
            &format!("{kn}-fde-beyond-32-bit"),
            f.start_ip,
            format!("FDE@{off:#x} [{:#x},{:#x})", f.start_ip, f.end_ip),
            raw,
        );
    }
    // Linkers rewrite .debug_frame FDEs of discarded code to a tombstone address: 0 (GNU
    // ld, gold) or -1 / -2 (lld). Address 0 can lie inside an executable PT_LOAD that
    // starts at 0, so compare with the lowest executable section as well.
    let text_low = elf
        .sections
        .iter()
        .filter(|s| s.is_exec() && s.is_alloc() && s.size > 0)
        .map(|s| s.addr)
        .min();
    let tombstone = kind == Kind::Debug
        && (f.start_ip == 0
            || f.start_ip & mask >= mask - 1
            || text_low.is_some_and(|t| f.start_ip < t));
    let start_ok = in_exec(exec, f.start_ip) && !tombstone;
    if !start_ok {
        let low = text_low.or(exec.first().map(|r| r.0)).unwrap_or(0);
        let class = if kind == Kind::Debug && (f.start_ip == 0 || f.start_ip & mask >= mask - 1) {
            "debug_frame-fde-tombstone".to_string()
        } else if kind == Kind::Debug && f.start_ip < low {
            "debug_frame-fde-below-text(discarded?)".to_string()
        } else {
            format!("{kn}-fde-outside-exec-segment")
        };
        if class.contains("tombstone") || class.contains("discarded") {
            ctx.count(format!("{kn}:{class}"), 1);
        } else {
            ctx.anom(
                &class,
                f.start_ip,
                format!("FDE@{off:#x} [{:#x},{:#x})", f.start_ip, f.end_ip),
                raw,
            );
        }
        return false;
    }
    if f.end_ip > f.start_ip && !exec.iter().any(|&(s, e)| f.start_ip >= s && f.end_ip <= e) {
        ctx.anom(
            &format!("{kn}-fde-crosses-exec-segment-end"),
            f.start_ip,
            format!("FDE@{off:#x} [{:#x},{:#x})", f.start_ip, f.end_ip),
            raw,
        );
    }
    if f.lsda != 0 {
        let sec = elf
            .sections
            .iter()
            .find(|s| s.is_alloc() && f.lsda >= s.addr && f.lsda < s.addr_end())
            .map_or("<none>", |s| s.name.as_str());
        ctx.count(format!("lsda-section:{sec}"), 1);
    }
    if f.cie.is_signal_frame {
        let n = syms.name_at(f.start_ip).unwrap_or("?");
        ctx.count(format!("signal-frame-fde:{n}"), 1);
    }

    // CFA program inventory.
    let len = f.insns_end.saturating_sub(f.insns_start);
    let Some(prog) = img.slice(f.insns_start, len) else {
        ctx.anom(
            "fde-instructions-unreadable",
            fde_addr,
            format!("{kn} FDE@{off:#x}"),
            raw,
        );
        return true;
    };
    let cie_cfa = evaluate_cie_only(img, f, bases);
    let st = cfi::walk_ops(
        prog,
        &ProgCtx {
            endian: img.byte_order(),
            is_cie: false,
            code_align: f.cie.code_align_factor,
            fde_enc: f.cie.fde_encoding,
            addr_size: f.cie.addr_size,
            segment_size: f.cie.segment_size,
            start_loc: f.initial_location,
            end_loc: f
                .initial_location
                .saturating_add(f.end_ip.saturating_sub(f.start_ip)),
            cfa_reg_defined: cie_cfa,
            prog_addr: f.insns_start,
        },
    );
    report_ops(ctx, kind, fde_addr, &st, prog, false);

    // Row table through reunwind, cross-checked against single-IP evaluation.
    // A row is about 1 KiB, so keep only the first ones for the cross-check.
    const CHECKED_ROWS: usize = 64;
    let mut n_rows = 0u64;
    let mut rows: Vec<(u64, CfiRegState)> = Vec::new();
    let res = evaluate_cfi_ranges(img, f, bases, |s, _, st| {
        n_rows += 1;
        if rows.len() < CHECKED_ROWS && s >= f.start_ip && s < f.end_ip {
            rows.push((s, *st));
        }
        0
    });
    match res {
        Ok(_) => {
            ctx.count("n:rows", n_rows);
            for (s, st) in &rows {
                match evaluate_cfi(img, f, *s, bases) {
                    Ok(one) if one == *st => {}
                    Ok(one) => {
                        ctx.anom(
                            "rust-evaluate_cfi-vs-ranges-mismatch",
                            *s,
                            format!(
                                "{kn} FDE@{off:#x}: ranges {} vs evaluate_cfi {}",
                                NRow::from_state(st).describe(),
                                NRow::from_state(&one).describe()
                            ),
                            prog,
                        );
                        break;
                    }
                    Err(e) => {
                        ctx.anom(
                            &format!("rust-evaluate_cfi-error-after-ranges-ok:{e:?}"),
                            *s,
                            format!("{kn} FDE@{off:#x}"),
                            prog,
                        );
                        break;
                    }
                }
            }
        }
        Err(e) => ctx.anom(
            &format!("rust-cfi-eval-error:{e:?}"),
            fde_addr,
            format!(
                "{kn} FDE@{off:#x} [{:#x},{:#x}) {}",
                f.start_ip,
                f.end_ip,
                syms.name_at(f.start_ip).unwrap_or("")
            ),
            prog,
        ),
    }
    true
}

/// Whether the CIE's initial instructions leave a register-based CFA rule in force.
fn evaluate_cie_only(img: &Image, f: &FdeInfo, bases: &PointerBases) -> bool {
    let mut cie_only = *f;
    cie_only.insns_start = f.insns_end;
    matches!(
        evaluate_cfi(img, &cie_only, f.start_ip, bases).map(|s| s.cfa),
        Ok(reunwind_dwarf::CfaRule::RegisterOffset { .. })
    )
}

fn in_exec(exec: &[(u64, u64)], a: u64) -> bool {
    exec.iter().any(|&(s, e)| a >= s && a < e)
}

/// `.eh_frame_hdr` (LSB Core 5.0 §10.6.2): version, encodings, table order, and that every
/// entry names the right FDE.
fn audit_eh_frame_hdr(
    ctx: &mut Ctx,
    img: &Image,
    hdr: u64,
    hsize: u64,
    eh: Option<&CfiSection>,
    bases: &PointerBases,
    exec: &[(u64, u64)],
) {
    let head = img.slice(hdr, 4.min(hsize)).unwrap_or(&[]);
    let Some(end) = hdr.checked_add(hsize) else {
        ctx.anom(
            "eh-frame-hdr-range-overflow",
            hdr,
            format!("size {hsize:#x}"),
            head,
        );
        return;
    };
    let (Some(&version), Some(&ptr_enc), Some(&cnt_enc), Some(&tab_enc)) =
        (head.first(), head.get(1), head.get(2), head.get(3))
    else {
        ctx.anom("eh-frame-hdr-unreadable", hdr, "", head);
        return;
    };
    ctx.count(
        format!("hdr:enc:{ptr_enc:#04x}/{cnt_enc:#04x}/{tab_enc:#04x}"),
        1,
    );
    if version != 1 {
        ctx.anom(
            "eh-frame-hdr-version",
            hdr,
            format!("version {version}"),
            head,
        );
        return;
    }
    // All four bytes were read, so this is at most `end`.
    let mut cur = hdr + 4;
    let eh_ptr = read_encoded_pointer(img, &mut cur, Some(end), ptr_enc, bases);
    match (eh_ptr, eh) {
        (Ok(Some(p)), Some(s)) if p != s.addr => ctx.anom(
            "eh-frame-hdr-eh-frame-ptr-mismatch",
            hdr,
            format!("eh_frame_ptr {p:#x}, .eh_frame at {:#x}", s.addr),
            head,
        ),
        (Err(e), _) => {
            ctx.anom(
                "eh-frame-hdr-eh-frame-ptr-undecodable",
                hdr,
                format!("{e:?}"),
                head,
            );
            return;
        }
        _ => {}
    }
    let count = match read_encoded_scalar(img, &mut cur, Some(end), cnt_enc, bases.addr_size) {
        Ok(Some(c)) => c,
        Ok(None) => {
            ctx.count("hdr:no-search-table", 1);
            return;
        }
        Err(e) => {
            ctx.anom(
                "eh-frame-hdr-fde-count-undecodable",
                hdr,
                format!("{e:?}"),
                head,
            );
            return;
        }
    };
    if tab_enc == 0xff {
        ctx.count("hdr:no-search-table", 1);
        return;
    }
    let Some(eh) = eh else {
        ctx.anom("eh-frame-hdr-without-eh-frame", hdr, "", head);
        return;
    };
    let real: u64 = eh.fdes.len() as u64;
    if count != real {
        let nonempty = eh
            .fdes
            .iter()
            .filter(|f| f.info.end_ip > f.info.start_ip)
            .count() as u64;
        ctx.anom(
            if count == nonempty {
                "eh-frame-hdr-fde-count-excludes-zero-length"
            } else {
                "eh-frame-hdr-fde-count-mismatch"
            },
            hdr,
            format!("fde_count {count}, .eh_frame has {real} parsed FDEs ({nonempty} non-empty)"),
            head,
        );
    }
    // DW_EH_PE_datarel | DW_EH_PE_sdata4 is what the search table normally uses; reunwind
    // binary-searches only that form (TableFormat::Sdata4Segbase).
    // DW_EH_PE_datarel | DW_EH_PE_sdata8 (0x3c) is lld's 64-bit table; reunwind searches
    // it as TableFormat::Sdata8Segbase.
    let (format, esize) = match tab_enc {
        0x3b => (TableFormat::Sdata4Segbase, 8u64),
        0x3c => {
            ctx.count("hdr:table-datarel-sdata8", 1);
            (TableFormat::Sdata8Segbase, 16u64)
        }
        _ => {
            ctx.anom(
                "eh-frame-hdr-table-encoding-unsupported",
                hdr,
                format!("table_enc {tab_enc:#x}"),
                head,
            );
            return;
        }
    };
    let table = cur;
    let need = count.saturating_mul(esize);
    if table.checked_add(need).is_none_or(|e| e > end) {
        ctx.anom(
            "eh-frame-hdr-table-truncated",
            hdr,
            format!("{count} entries need {need} bytes, section has {}", hsize),
            head,
        );
        return;
    }
    let by_addr: HashMap<u64, &FdeRec> = eh.fdes.iter().map(|f| (f.info.fde_addr, f)).collect();
    let mut prev: Option<u64> = None;
    let mut in_table: BTreeSet<u64> = BTreeSet::new();
    for i in 0..count {
        let e = table + i * esize;
        let pair = if esize == 8 {
            img.read_i32(e)
                .and_then(|a| Ok((i64::from(a), i64::from(img.read_i32(e + 4)?))))
        } else {
            img.read_i64(e).and_then(|a| Ok((a, img.read_i64(e + 8)?)))
        };
        let Ok((loc, fde)) = pair else {
            ctx.anom("eh-frame-hdr-table-unreadable", e, "", &[]);
            return;
        };
        let loc = hdr.wrapping_add(loc as u64);
        let fde = hdr.wrapping_add(fde as u64);
        let (loc, fde) = if bases.addr_size == 4 {
            (loc & 0xffff_ffff, fde & 0xffff_ffff)
        } else {
            (loc, fde)
        };
        in_table.insert(fde);
        if let Some(p) = prev {
            if loc < p {
                ctx.anom(
                    "eh-frame-hdr-table-unsorted",
                    e,
                    format!("entry {i} loc {loc:#x} < previous {p:#x}"),
                    &[],
                );
            } else if loc == p {
                ctx.anom(
                    "eh-frame-hdr-table-duplicate-loc",
                    e,
                    format!("entry {i} loc {loc:#x}"),
                    &[],
                );
            }
        }
        prev = Some(loc);
        match by_addr.get(&fde) {
            None => ctx.anom(
                "eh-frame-hdr-entry-not-an-fde",
                e,
                format!("entry {i}: loc {loc:#x} fde {fde:#x}"),
                &[],
            ),
            Some(f) if f.info.initial_location != loc => ctx.anom(
                "eh-frame-hdr-entry-loc-mismatch",
                e,
                format!(
                    "entry {i}: loc {loc:#x}, FDE initial location {:#x}",
                    f.info.initial_location
                ),
                &[],
            ),
            Some(_) => {}
        }
    }
    for f in &eh.fdes {
        if !in_table.contains(&f.info.fde_addr) {
            let class = if f.info.end_ip == f.info.start_ip {
                "eh-frame-hdr-missing-zero-length-fde"
            } else {
                "eh-frame-hdr-missing-fde"
            };
            ctx.anom(
                class,
                f.info.start_ip,
                format!("FDE@{:#x} not in search table", f.off),
                &[],
            );
        }
    }
    // Exercise reunwind's binary search at the first and last byte of every FDE.
    // FDEs left out of the table cannot be found through it by any unwinder; they are
    // reported above as missing.
    for f in eh
        .fdes
        .iter()
        .filter(|f| f.info.end_ip > f.info.start_ip && in_table.contains(&f.info.fde_addr))
    {
        for ip in [f.info.start_ip, f.info.end_ip - 1] {
            if !in_exec(exec, ip) {
                // Already reported as an invalid range above. This cannot
                // represent a sampled instruction pointer in this object.
                ctx.count("hdr:search-outside-exec", 1);
                continue;
            }
            // overlapping-fdes, DWARF 5 §6.4.1. This FDE covers the PC,
            // so an earlier start cannot be the nearest match. A later
            // start is valid at the last byte of an enclosing range.
            let raw =
                search_unwind_table_sized(img, table, count, hdr, format, ip, bases.addr_size);
            if let Ok(addr) = raw
                && let Some(candidate) = by_addr.get(&addr)
                // Keep the baseline independent of index-assisted relocation.
                && candidate.info.start_ip == candidate.info.initial_location
                && candidate.info.start_ip >= f.info.start_ip
                && (candidate.info.start_ip..candidate.info.end_ip).contains(&ip)
            {
                continue;
            }
            // On a miss, run the same record-aware lookup as remote unwinding.
            match search_remote_fde(img, table, count, hdr, format, ip, bases) {
                Err(error) => ctx.anom(
                    "rust-search_unwind_table-miss",
                    ip,
                    format!(
                        "FDE@{:#x} [{:#x},{:#x}) candidate {raw:?}, remote {error:?}",
                        f.off, f.info.start_ip, f.info.end_ip
                    ),
                    &[],
                ),
                Ok(found) if found.start_ip < f.info.start_ip => ctx.anom(
                    "rust-search_unwind_table-wrong-fde",
                    ip,
                    format!(
                        "FDE@{:#x} [{:#x},{:#x}) remote returned [{:#x},{:#x})",
                        f.off, f.info.start_ip, f.info.end_ip, found.start_ip, found.end_ip
                    ),
                    &[],
                ),
                Ok(_) => ctx.count("hdr:search-recovered", 1),
            }
        }
    }
}

/// Functions without unwind info, and symbol oddities that affect `unw_get_proc_name`.
fn coverage_checks(ctx: &mut Ctx, elf: &Elf, syms: &Syms, sections: &[CfiSection]) {
    let exec_secs: BTreeSet<usize> = elf
        .sections
        .iter()
        .filter(|s| s.is_exec())
        .map(|s| s.index)
        .collect();
    let in_exec_sec = |s: &elf::Sym| s.section_index.is_some_and(|i| exec_secs.contains(&i));
    let mut cov: Vec<(u64, u64)> = sections
        .iter()
        .flat_map(|s| s.fdes.iter())
        .filter(|f| f.info.end_ip > f.info.start_ip && f.live)
        .map(|f| (f.info.start_ip, f.info.end_ip))
        .collect();
    cov.sort_unstable();
    // Prefix maximum of FDE end addresses: an address is covered when any FDE
    // starting at or before it ends after it, however many FDEs precede it.
    let mut prefix_max_end: Vec<u64> = Vec::with_capacity(cov.len() + 1);
    let mut running_max = 0u64;
    prefix_max_end.push(0);
    for &(_, e) in &cov {
        running_max = running_max.max(e);
        prefix_max_end.push(running_max);
    }
    let covered = |a: u64| {
        let i = cov.partition_point(|&(s, _)| s <= a);
        prefix_max_end[i] > a
    };
    let has_cfi = !cov.is_empty();
    let arm_exidx = elf.machine == elf::EM_ARM && elf.section(".ARM.exidx").is_some();
    // Go writes no .comment; its functions have no CFI by design (only cgo C code does).
    let mut prod: Vec<String> = elf
        .section(".comment")
        .and_then(|s| elf.section_data(s))
        .map(|d| producers(&d).into_iter().collect())
        .unwrap_or_default();
    if elf.section(".gopclntab").is_some() || elf.section(".go.buildinfo").is_some() {
        prod.push("Go".into());
    }
    let producers = if prod.is_empty() {
        "<no .comment>".to_string()
    } else {
        prod.join(" | ")
    };
    ctx.count(
        if syms.from_symtab {
            "symbols:from-symtab"
        } else {
            "symbols:from-dynsym-only"
        },
        1,
    );

    let addr = |s: &elf::Sym| sym_addr(elf.machine, s);
    let mut funcs: Vec<&elf::Sym> = Vec::new();
    for s in &syms.list {
        if s.section_index.is_none() {
            continue;
        }
        match s.st_type {
            elf::STT_FUNC if in_exec_sec(s) => {
                if s.size == 0 {
                    ctx.anom("sym-func-zero-size", addr(s), s.name.clone(), &[]);
                } else {
                    funcs.push(s);
                }
            }
            elf::STT_GNU_IFUNC => ctx.count("sym:ifunc", 1),
            elf::STT_NOTYPE
                if in_exec_sec(s)
                    && !s.name.is_empty()
                    && !s.name.starts_with('$')
                    && !s.name.starts_with(".L") =>
            {
                ctx.count("sym:notype-in-exec", 1);
            }
            _ => {}
        }
    }
    // Uncovered functions (only meaningful when the file has CFI at all).
    if has_cfi && !arm_exidx {
        let mut uncovered = 0u64;
        for s in &funcs {
            let a = addr(s);
            if !covered(a) {
                uncovered += 1;
                ctx.anom(
                    "func-without-fde",
                    a,
                    format!("{} size {:#x} [{producers}]", s.name, s.size),
                    &[],
                );
            }
        }
        if uncovered > 0 {
            ctx.count(
                format!("uncovered-funcs-by-producer:{producers}"),
                uncovered,
            );
        }
        ctx.count("funcs-checked", funcs.len() as u64);
    }
    // Overlapping function symbols with different start addresses.
    funcs.sort_by_key(|s| (addr(s), s.size));
    let mut prev: Option<&elf::Sym> = None;
    for s in &funcs {
        let sa = addr(s);
        if let Some(p) = prev {
            let pa = addr(p);
            if sa > pa && sa < pa.saturating_add(p.size) {
                ctx.anom(
                    "sym-func-overlap",
                    sa,
                    format!(
                        "{} [{:#x},+{:#x}) inside {} [{:#x},+{:#x})",
                        s.name, sa, s.size, p.name, pa, p.size
                    ),
                    &[],
                );
            }
        }
        if prev.is_none_or(|p| sa.saturating_add(s.size) > addr(p).saturating_add(p.size)) {
            prev = Some(s);
        }
    }
    // FDEs whose start has no symbol (only with a full .symtab).
    if syms.from_symtab {
        for f in sections.iter().flat_map(|s| s.fdes.iter()) {
            if f.info.end_ip > f.info.start_ip && f.live && syms.name_at(f.info.start_ip).is_none()
            {
                ctx.count(format!("{}:fde-start-without-symbol", f.kind.name()), 1);
            }
        }
    }
}

/// Separate debuginfo links (GDB Manual §18.3): `.gnu_debuglink` CRC and build-id paths.
fn debuginfo_checks(ctx: &mut Ctx, path: &Path, elf: &Elf, build_id: Option<&[u8]>, opts: &Opts) {
    let Some(root) = &opts.root else { return };
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy();
    if rel_str.starts_with("usr/lib/debug") || rel_str.starts_with("/usr/lib/debug") {
        return;
    }
    let under = |p: &str| -> PathBuf { root.join(p.trim_start_matches('/')) };
    if let Some(id) = build_id {
        if id.len() < 2 {
            ctx.anom("build-id-too-short", 0, format!("{} bytes", id.len()), id);
        } else {
            ctx.count(format!("build-id-size:{}", id.len()), 1);
            let hex = hex_digits(id);
            let p = under(&format!(
                "usr/lib/debug/.build-id/{}/{}.debug",
                &hex[..2],
                &hex[2..]
            ));
            if p.exists() {
                match Elf::open(&p).map(|d| d.build_id()) {
                    Ok(Some(d)) if d == id => ctx.count("debug:build-id-file-match", 1),
                    Ok(_) => ctx.anom(
                        "debug-build-id-file-mismatch",
                        0,
                        p.display().to_string(),
                        &[],
                    ),
                    Err(e) => ctx.anom("debug-build-id-file-unreadable", 0, e, &[]),
                }
            }
        }
    }
    let Some(s) = elf.section(".gnu_debuglink") else {
        return;
    };
    let Some(data) = elf.section_data(s) else {
        return;
    };
    let name_end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let name = String::from_utf8_lossy(&data[..name_end]).into_owned();
    let crc_off = (name_end + 4) & !3;
    let Some(crc) = elf.endian.u32(&data, crc_off) else {
        ctx.anom("debuglink-truncated", 0, name, &data);
        return;
    };
    let dir = rel
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = dir.trim_start_matches('/');
    // The debuglink name is ELF-controlled: reject traversal or absolute names so a
    // crafted binary cannot make the audit read outside `--root`.
    let link_path = Path::new(&name);
    if link_path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        ctx.count("debug:debuglink-name-rejected", 1);
        return;
    }
    let Some(base) = link_path.file_name() else {
        ctx.count("debug:debuglink-name-rejected", 1);
        return;
    };
    let name = base.to_string_lossy().into_owned();
    let candidates = [
        under(&format!("{dir}/{name}")),
        under(&format!("{dir}/.debug/{name}")),
        under(&format!("usr/lib/debug/{dir}/{name}")),
    ];
    let Some(found) = candidates
        .iter()
        .find(|c| c.is_file() && c.as_path() != path)
    else {
        ctx.count("debug:debuglink-no-file", 1);
        return;
    };
    match std::fs::metadata(found) {
        Ok(m) if m.len() > (1 << 30) => ctx.count("debug:debuglink-crc-skipped-large", 1),
        Ok(_) => match std::fs::read(found) {
            Ok(bytes) if reunwind_elf::gnu_debuglink_crc32(&bytes) == crc => {
                ctx.count("debug:debuglink-crc-match", 1);
            }
            Ok(_) => ctx.anom(
                "debuglink-crc-mismatch",
                0,
                format!("{} (expected {crc:#010x})", found.display()),
                &[],
            ),
            Err(e) => ctx.error(format!("read {}: {e}", found.display())),
        },
        Err(e) => ctx.error(format!("stat {}: {e}", found.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "writes a temporary file")]
    fn debug_frame_pcrel_fde_decodes_relative_to_section_address() {
        // Minimal ELF64 DYN with one executable PT_LOAD at [0x1000, 0x1100) and a
        // non-alloc .debug_frame (sh_addr = 0) containing a 'zR' CIE with pcrel|sdata4
        // (0x1b) FDE encoding pointing to 0x1000.
        let mut df = Vec::new();
        // CIE at offset 0: length 16, CIE ID 0xffff_ffff, v3, "zR\0", caf=1, daf=-8, ra=16, auglen=1, R=0x1b.
        df.extend_from_slice(&16u32.to_le_bytes());
        df.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        df.extend_from_slice(&[3, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0, 0, 0]);
        let fde_off = df.len();
        assert_eq!(fde_off, 20);
        // FDE at offset 20: length 16, CIE ptr 0, initial_location at offset 28 (pcrel -> 0x1000),
        // range 0x40, auglen 0, pad.
        df.extend_from_slice(&16u32.to_le_bytes());
        df.extend_from_slice(&0u32.to_le_bytes());
        let rel = 0x1000i32 - (fde_off as i32 + 8);
        df.extend_from_slice(&rel.to_le_bytes());
        df.extend_from_slice(&0x40u32.to_le_bytes());
        df.extend_from_slice(&[0, 0, 0, 0]);

        let strtab = b"\0.shstrtab\0.debug_frame\0";
        let phoff = 64u64;
        let df_off = 120u64;
        let str_off = df_off + df.len() as u64;
        let shoff = (str_off + strtab.len() as u64 + 7) & !7;
        let total = shoff as usize + 3 * 64;
        let mut img = vec![0u8; total];

        // ELF64 header.
        img[..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[16..18].copy_from_slice(&elf::ET_DYN.to_le_bytes());
        img[18..20].copy_from_slice(&elf::EM_X86_64.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[32..40].copy_from_slice(&phoff.to_le_bytes());
        img[40..48].copy_from_slice(&shoff.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes());
        img[58..60].copy_from_slice(&64u16.to_le_bytes());
        img[60..62].copy_from_slice(&3u16.to_le_bytes());
        img[62..64].copy_from_slice(&1u16.to_le_bytes());

        // PT_LOAD covering [0x1000, 0x1100), PF_X | PF_R (System V gABI Ch. 5: PF_R = 4).
        let ph = phoff as usize;
        img[ph..ph + 4].copy_from_slice(&elf::PT_LOAD.to_le_bytes());
        img[ph + 4..ph + 8].copy_from_slice(&(elf::PF_X | 4u32).to_le_bytes());
        img[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        img[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        img[ph + 24..ph + 32].copy_from_slice(&0x1000u64.to_le_bytes());
        img[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes());
        img[ph + 40..ph + 48].copy_from_slice(&0x100u64.to_le_bytes());

        img[df_off as usize..df_off as usize + df.len()].copy_from_slice(&df);
        img[str_off as usize..str_off as usize + strtab.len()].copy_from_slice(strtab);

        // Section 1: .shstrtab (SHT_STRTAB = 3).
        let sh1 = shoff as usize + 64;
        img[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
        img[sh1 + 24..sh1 + 32].copy_from_slice(&str_off.to_le_bytes());
        img[sh1 + 32..sh1 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());

        // Section 2: .debug_frame (SHT_PROGBITS = 1, non-alloc, sh_addr = 0).
        let sh2 = shoff as usize + 128;
        img[sh2..sh2 + 4].copy_from_slice(&11u32.to_le_bytes());
        img[sh2 + 4..sh2 + 8].copy_from_slice(&1u32.to_le_bytes());
        img[sh2 + 24..sh2 + 32].copy_from_slice(&df_off.to_le_bytes());
        img[sh2 + 32..sh2 + 40].copy_from_slice(&(df.len() as u64).to_le_bytes());

        let path =
            std::env::temp_dir().join(format!("reunwind-audit-dbgbase-{}.elf", std::process::id()));
        std::fs::write(&path, &img).unwrap();
        let recs = analyze_file(&path, &Opts::default());
        let _ = std::fs::remove_file(&path);

        let fde_count = recs.iter().find_map(|r| match r {
            Rec::Count { key, value } if key == "n:fde:debug" => Some(*value),
            _ => None,
        });
        assert_eq!(fde_count, Some(1));
        assert!(
            !recs
                .iter()
                .any(|r| matches!(r, Rec::Anom { class, .. } if class == "debug_frame-fde-outside-exec-segment")),
            "unexpected anomaly in {recs:?}"
        );
    }
}
