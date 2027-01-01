// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala

//! Synthetic .eh_frame and .eh_frame_hdr pairs. Use the same input for
//! the remote ABI lookup, a header without record bounds and a section
//! walk that ignores the index. No linker or external inputs required.

extern crate std;

use super::*;
use crate::pe::{
    DW_EH_PE_DATAREL, DW_EH_PE_PCREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8, DW_EH_PE_UDATA4,
};
use core::cell::Cell;
use reunwind_core::{ByteOrder, SliceMemory};
use std::vec::Vec;

// LSB Core 5.0 §§10.6.1–2. A 12-byte header with fixed-width pairs,
// one zR CIE and one PC-relative FDE per function. Each function has
// 16 bytes of code followed by a 16-byte gap.
const COUNT: u64 = 18;
const PREFIX: u64 = 12;
const RECORD: u64 = 20;
const STEP: u64 = 32;
const LEN: u64 = 16;

struct Image {
    bytes: Vec<u8>,
    count: u64,
    order: ByteOrder,
    base: u64,
    header: u64,
    frame: u64,
    code: u64,
    format: TableFormat,
    bases: PointerBases,
}

impl Image {
    fn new(
        order: ByteOrder,
        width: u8,
        format: TableFormat,
        frame_first: bool,
        shift: i64,
    ) -> Self {
        Self::with_count(order, width, format, frame_first, shift, COUNT)
    }

    fn with_count(
        order: ByteOrder,
        width: u8,
        format: TableFormat,
        frame_first: bool,
        shift: i64,
        count: u64,
    ) -> Self {
        // On ELF32, the displacements cross address zero. On ELF64 the
        // full load bias must survive both the index and record reads.
        let base = if width == 4 {
            0xffff_0000
        } else {
            0x5555_0000_0000
        };
        let frame_size = (count + 1) * RECORD;
        let header_size = PREFIX + count * format.entry_size();
        let code = (base + 0x11000.max(frame_size + header_size)) & crate::address_mask(width);
        let (header, frame) = if frame_first {
            (base + frame_size, base)
        } else {
            (base, base + header_size)
        };
        let mut out = Self {
            count,
            bytes: std::vec![0; (frame_size + header_size) as usize],
            order,
            base,
            header,
            frame,
            code,
            format,
            bases: PointerBases {
                addr_size: width,
                ..PointerBases::new_64(Some(header))
            },
        };
        let encoding = if format == TableFormat::Sdata4Segbase {
            DW_EH_PE_SDATA4
        } else {
            DW_EH_PE_SDATA8
        };
        out.put(
            header,
            &[
                1,
                DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
                DW_EH_PE_UDATA4,
                DW_EH_PE_DATAREL | encoding,
            ],
        );
        out.word(header + 4, frame.wrapping_sub(header + 4), 4);
        out.word(header + 8, count, 4);
        // DWARF 5 §6.4.1. The FDE always has 4-byte PC and range fields.
        out.word(frame, RECORD - 4, 4);
        out.put(
            frame + 8,
            &[
                1,
                b'z',
                b'R',
                0,
                1,
                0x78,
                16,
                1,
                DW_EH_PE_PCREL | DW_EH_PE_SDATA4,
            ],
        );
        for i in 0..count {
            let start = code + STEP * i;
            let fde = frame + (i + 1) * RECORD;
            out.pair(i, start.wrapping_add_signed(shift), fde);
            out.word(fde, RECORD - 4, 4);
            out.word(fde + 4, fde + 4 - frame, 4);
            out.word(fde + 8, start.wrapping_sub(fde + 8), 4);
            out.word(fde + 12, LEN, 4);
        }
        out
    }

    fn put(&mut self, addr: u64, bytes: &[u8]) {
        let off = (addr - self.base) as usize;
        self.bytes[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn word(&mut self, addr: u64, value: u64, width: usize) {
        match self.order {
            ByteOrder::Little => self.put(addr, &value.to_le_bytes()[..width]),
            ByteOrder::Big => self.put(addr, &value.to_be_bytes()[8 - width..]),
        }
    }

    fn pair(&mut self, i: u64, key: u64, fde: u64) {
        let at = self.header + PREFIX + i * self.format.entry_size();
        let width = self.format.entry_size() / 2;
        self.word(at, key.wrapping_sub(self.header), width as usize);
        self.word(at + width, fde.wrapping_sub(self.header), width as usize);
    }

    fn memory(&self) -> SliceMemory<'_> {
        SliceMemory::with_byte_order(self.base, &self.bytes, self.order)
    }

    fn remote(&self, mem: &dyn MemoryAccess, ip: u64) -> Result<FdeInfo, UnwindError> {
        search_remote_fde(
            mem,
            self.header + PREFIX,
            self.count,
            self.header,
            self.format,
            ip,
            &self.bases,
        )
    }

    fn parsed(&self) -> EhFrameHdr {
        parse_eh_frame_hdr(
            &self.memory(),
            self.header,
            self.header + PREFIX + self.count * self.format.entry_size(),
            &self.bases,
        )
        .unwrap()
    }
}

#[test]
fn shifted_keys_match_record_walk_at_every_boundary() {
    // eh-frame-hdr-scan-fallback. Shift by more than the neighbor window
    // in both directions. The positive shift also hides the first key.
    for order in [ByteOrder::Little, ByteOrder::Big] {
        for width in [4, 8] {
            for format in [TableFormat::Sdata4Segbase, TableFormat::Sdata8Segbase] {
                for before in [false, true] {
                    if cfg!(miri) && (before || width != 8 || order == ByteOrder::Big) {
                        continue;
                    }
                    for shift in [-193, 193] {
                        let image = Image::new(order, width, format, before, shift);
                        check_boundaries(&image, shift);
                    }
                }
            }
        }
    }
}

fn check_boundaries(image: &Image, shift: i64) {
    let mem = image.memory();
    let header = image.parsed();
    let size = (COUNT + 1) * RECORD;
    let bounds = Some((image.frame, image.frame + size));
    for i in 0..COUNT {
        if cfg!(miri) && i != 0 {
            continue;
        }
        let pc = image.code + i * STEP;
        for ip in [pc - 1, pc, pc + LEN - 1, pc + LEN] {
            let expected =
                scan_section_for_fde(&mem, image.frame, size, false, 0, &image.bases, ip);
            assert_eq!(
                expected.as_ref().map(|f| f.start_ip).ok(),
                (pc..pc + LEN).contains(&ip).then_some(pc)
            );
            assert_eq!(
                image.remote(&mem, ip),
                expected,
                "remote {ip:#x}, shift {shift}"
            );
            for range in [None, bounds] {
                assert_eq!(
                    header.find_fde(&mem, range, &image.bases, ip),
                    expected,
                    "header {range:?} {shift} {ip:#x}"
                );
            }
        }
    }
}

#[test]
fn shifted_enclosing_hit_does_not_hide_a_nested_record() {
    // overlapping-fdes, eh-frame-hdr-scan-fallback. A forward shift
    // leaves the first key below the nested function and the next above.
    let mut image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 16);
    let outer = image.frame + RECORD;
    image.word(outer + 12, 2 * STEP, 4);
    let inner = image.code + STEP;
    let header = image.parsed();
    let end = image.frame + (COUNT + 1) * RECORD;
    let mem = image.memory();
    for (pc, start) in [
        (inner - 1, image.code),
        (inner, inner),
        (inner + LEN - 1, inner),
        (inner + LEN, image.code),
    ] {
        let expected = scan_section_for_fde(
            &mem,
            image.frame,
            end - image.frame,
            false,
            0,
            &image.bases,
            pc,
        )
        .unwrap();
        assert_eq!(expected.start_ip, start);
        for bounds in [Some((image.frame, end)), None] {
            assert_eq!(
                header.find_fde(&mem, bounds, &image.bases, pc),
                Ok(expected)
            );
        }
        assert_eq!(image.remote(&mem, pc), Ok(expected));
    }

    // An unreadable nested record on the optional retry cannot erase
    // the already verified enclosing match.
    let short = SliceMemory::new(
        image.base,
        &image.bytes[..(outer + RECORD - image.base) as usize],
    );
    for bounds in [Some((image.frame, end)), None] {
        assert_eq!(
            header
                .find_fde(&short, bounds, &image.bases, inner)
                .unwrap()
                .fde_addr,
            outer
        );
    }
    assert_eq!(image.remote(&short, inner).unwrap().fde_addr, outer);

    // A caller-requested stop during the shifted lookup is different
    // from an unavailable record. Stop at each read in turn.
    let mut access = Accesses {
        mem: image.memory(),
        count: Cell::new(0),
        fail_at: 0,
        error: UnwindError::StopUnwind,
    };
    assert_eq!(image.remote(&access, inner).unwrap().start_ip, inner);
    let reads = access.count.replace(0);
    for fail in 1..=reads {
        if cfg!(miri) && fail != reads {
            continue;
        }
        access.fail_at = fail;
        assert_eq!(image.remote(&access, inner), Err(UnwindError::StopUnwind));
        assert_eq!(access.count.replace(0), fail);
    }
}

#[test]
fn shifted_neighbor_does_not_hide_the_next_nested_function() {
    // overlapping-fdes, eh-frame-hdr-scan-fallback. At the second nested
    // function the predecessor points to the first, which has ended.
    // Searching back a key finds the outer function, also a stale hit.
    let mut image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 16);
    image.word(image.frame + RECORD + 12, 3 * STEP, 4);
    let second = image.code + 2 * STEP;
    let mem = image.memory();
    let header = image.parsed();
    let size = (COUNT + 1) * RECORD;
    for pc in [second, second + 1, second + LEN - 1] {
        let expected = scan_section_for_fde(&mem, image.frame, size, false, 0, &image.bases, pc);
        assert_eq!(expected.unwrap().start_ip, second);
        for bounds in [Some((image.frame, image.frame + size)), None] {
            assert_eq!(header.find_fde(&mem, bounds, &image.bases, pc), expected);
        }
        assert_eq!(image.remote(&mem, pc), expected);
    }
}

// Inject a failure at any single target access, including reads of the
// header, table pairs, FDEs, CIEs and the speculative retry.
struct Accesses<'a> {
    mem: SliceMemory<'a>,
    count: Cell<usize>,
    fail_at: usize,
    error: UnwindError,
}

impl Accesses<'_> {
    fn check(&self) -> Result<(), UnwindError> {
        let n = self.count.get() + 1;
        self.count.set(n);
        if n == self.fail_at {
            Err(self.error)
        } else {
            Ok(())
        }
    }
}

impl MemoryAccess for Accesses<'_> {
    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.check()?;
        self.mem.read_u8(addr)
    }
    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.check()?;
        self.mem.read_u16(addr)
    }
    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.check()?;
        self.mem.read_u32(addr)
    }
    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.check()?;
        self.mem.read_u64(addr)
    }
}

#[test]
fn bounded_shifted_lookup_retries_in_logarithmic_reads() {
    // eh-frame-hdr-scan-fallback. Local memory may need a syscall per
    // read. Avoid walking the section both when the first predecessor
    // covers the PC and when it misses.
    let count = if cfg!(miri) { 64 } else { 20_000 };
    let image = Image::with_count(
        ByteOrder::Little,
        8,
        TableFormat::Sdata4Segbase,
        false,
        8,
        count,
    );
    let header = image.parsed();
    let bounds = Some((image.frame, image.frame + (count + 1) * RECORD));
    let mut access = Accesses {
        mem: image.memory(),
        count: Cell::new(0),
        fail_at: 0,
        error: UnwindError::StopUnwind,
    };
    // Two binary searches of two-word entries plus a fixed allowance
    // for the neighbor window and decoding the selected CIEs and FDEs.
    let budget = 4 * (count.ilog2() as usize + 1) + 80;
    for (i, offset) in [(count - 1, 9), (count - 1, 1), (0, 1)] {
        let start = image.code + i * STEP;
        let ip = start + offset;
        access.fail_at = 0;
        let found = header.find_fde(&access, bounds, &image.bases, ip).unwrap();
        assert_eq!((found.start_ip, found.end_ip), (start, start + LEN));
        let reads = access.count.replace(0);
        assert!(
            reads <= budget,
            "{reads} reads for {count} entries at {ip:#x}"
        );
        access.fail_at = reads;
        assert_eq!(
            header.find_fde(&access, bounds, &image.bases, ip),
            Err(UnwindError::StopUnwind)
        );
        assert_eq!(access.count.replace(0), reads);
    }
}

#[test]
fn bounded_shifted_lookup_scans_when_the_index_omits_the_record() {
    // eh-frame-hdr-scan-fallback. The final pair points at the
    // preceding record instead of the last one.
    let mut image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 8);
    let last = image.code + STEP * (COUNT - 1);
    image.pair(COUNT - 1, last + 8, image.frame + (COUNT - 1) * RECORD);
    let bounds = Some((image.frame, image.frame + (COUNT + 1) * RECORD));
    let ip = last + 1;
    for unsorted in [false, true] {
        if unsorted {
            // Swapping two nearby pairs must not prevent section recovery.
            for (i, j) in [(COUNT - 4, COUNT - 3), (COUNT - 3, COUNT - 4)] {
                image.pair(i, image.code + j * STEP + 8, image.frame + (j + 1) * RECORD);
            }
        }
        let mem = image.memory();
        let header = image.parsed();
        assert_eq!(
            header.find_fde(&mem, None, &image.bases, ip),
            Err(UnwindError::NoInfo)
        );
        let found = header.find_fde(&mem, bounds, &image.bases, ip).unwrap();
        assert_eq!((found.start_ip, found.end_ip), (last, last + LEN));
    }
}

#[test]
fn every_remote_read_honors_stop_and_never_fabricates_coverage() {
    // eh-frame-hdr-scan-fallback. Move one pointer far away without
    // changing the sort order. The shift hint alone cannot find it.
    let mut image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 193);
    let last = image.code + STEP * (COUNT - 1);
    image.pair(0, image.code + 193, image.frame + COUNT * RECORD);
    image.pair(COUNT - 1, last + 193, image.frame + RECORD);
    let mut access = Accesses {
        mem: image.memory(),
        count: Cell::new(0),
        fail_at: 0,
        error: UnwindError::StopUnwind,
    };
    for pc in [image.code, image.code + STEP * 4, last, last + LEN] {
        access.fail_at = 0;
        access.count.set(0);
        let expected = image.remote(&access, pc);
        assert_eq!(
            expected.as_ref().map(|f| f.start_ip).ok(),
            (pc <= last).then_some(pc)
        );
        let reads = access.count.get();
        let stride = if cfg!(miri) { reads.max(1) } else { 1 };
        for fail in (1..=reads).step_by(stride).chain([reads]) {
            access.fail_at = fail;
            access.count.set(0);
            access.error = UnwindError::StopUnwind;
            assert_eq!(
                image.remote(&access, pc),
                Err(UnwindError::StopUnwind),
                "{pc:#x}, access {fail}/{reads}"
            );
            assert_eq!(access.count.get(), fail, "read continued after stop");
            access.count.set(0);
            access.error = UnwindError::BadFrame;
            if let Ok(found) = image.remote(&access, pc) {
                assert_eq!(Ok(found), expected);
            }
        }
    }
}

#[test]
fn recovery_never_uses_an_undeclared_or_truncated_pair() {
    let image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 193);
    let pc = image.code + STEP * (COUNT - 1);
    let end = image.frame;
    let mem = image.memory();
    // Even when all the bytes are mapped, only complete pairs within
    // the supplied extent may be used for stale-key recovery.
    for missing in 1..=image.format.entry_size() {
        let header = parse_eh_frame_hdr(&mem, image.header, end - missing, &image.bases).unwrap();
        assert_eq!(
            header.find_fde(&mem, None, &image.bases, pc),
            Err(UnwindError::NoInfo)
        );
    }
    // A missing header leaves the ordinary table search available,
    // but no independent extent for a stale-key retry.
    let bare = SliceMemory::new(image.base + PREFIX, &image.bytes[PREFIX as usize..]);
    assert_eq!(image.remote(&bare, pc), Err(UnwindError::NoInfo));
    let intact = image.remote(&mem, pc).unwrap();
    assert!(crate::evaluate_cfi(&mem, &intact, pc, &image.bases).is_ok());
    for cut in 0..RECORD {
        let end = (intact.fde_addr + cut - image.base) as usize;
        let short = SliceMemory::new(image.base, &image.bytes[..end]);
        let result = image.remote(&short, pc);
        if image.base + (end as u64) < intact.insns_start {
            assert!(result.is_err(), "accepted truncated FDE metadata at {cut}");
        } else {
            // Lookup is lazy. Missing instructions must fail on evaluation.
            assert_eq!(result, Ok(intact));
            assert!(crate::evaluate_cfi(&short, &intact, pc, &image.bases).is_err());
        }
    }
}

#[test]
fn intact_gap_does_not_consult_the_header_or_unrelated_records() {
    let image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 0);
    let pc = image.code + 9 * STEP;
    let mem = image.memory();
    let access = Accesses {
        mem,
        count: Cell::new(0),
        fail_at: 0,
        error: UnwindError::StopUnwind,
    };
    let ordinary = |ip| {
        search_remote_unwind_table(
            &access,
            image.header + PREFIX,
            COUNT,
            image.header,
            image.format,
            ip,
            8,
            |addr| covering(parse_fde(&access, addr, None, &image.bases)?, ip),
        )
    };
    for ip in [pc, pc + LEN - 1, pc + LEN] {
        access.count.set(0);
        let expected = ordinary(ip);
        let budget = access.count.replace(0);
        assert_eq!(image.remote(&access, ip), expected);
        assert_eq!(access.count.get(), budget, "ordinary lookup did extra work");
    }
    // Below the first key the first record can rule out a shift.
    // With no further records readable this must remain a clean miss.
    let short = SliceMemory::new(
        image.base,
        &image.bytes[..(image.frame + 2 * RECORD - image.base) as usize],
    );
    let bounds = Some((image.frame, image.frame + (COUNT + 1) * RECORD));
    assert_eq!(
        image
            .parsed()
            .find_fde(&short, bounds, &image.bases, image.code - 1),
        Err(UnwindError::NoInfo)
    );
}

#[test]
fn implicit_pcrel_requires_both_the_cie_and_the_exact_index_key() {
    // loongarch64-implicit-pcrel. LSB Core 5.0 §§10.6.1–2 and
    // LoongArch DWARF ABI, "CIE". Include a nonzero load bias.
    const BASE: u64 = 0x5555_0000_0000;
    const PC: u64 = BASE + 0x200;
    let bases = PointerBases::new_64(Some(BASE));
    for aug in [b"".as_slice(), b"zPL", b"zR"] {
        let mut image = std::vec![1, 0x1b, 3, 0x3b, 16, 0, 0, 0, 1, 0, 0, 0];
        image.extend(0x200u32.to_le_bytes());
        image.extend(0u32.to_le_bytes());
        let cie = image.len();
        image.extend([0; 8]);
        image.push(3);
        image.extend(aug);
        image.extend([0, 1, 0x7c, 1]);
        let ra = image.len() - 1;
        match aug {
            b"zPL" => image.extend([6, 0x1b, 4, 0, 0, 0, 0x1b]),
            b"zR" => image.extend([1, 0]),
            _ => {}
        }
        let cfa = image.len();
        image.extend([0x0c, 3, 0]);
        let addr = image.len() as u32;
        image[cie] = addr as u8 - cie as u8 - 4;
        image[16..20].copy_from_slice(&addr.to_le_bytes());
        let raw = PC - BASE - u64::from(addr) - 8;
        image.extend((20u32 + u32::from(!aug.is_empty())).to_le_bytes());
        image.extend((addr + 4 - cie as u32).to_le_bytes());
        image.extend(raw.to_le_bytes());
        image.extend(16u64.to_le_bytes());
        if !aug.is_empty() {
            image.push(0);
        }
        let lookup = |bytes: &[u8], ip| {
            let mem = SliceMemory::new(BASE, bytes);
            let found = search_remote_fde(
                &mem,
                BASE + 12,
                1,
                BASE,
                TableFormat::Sdata4Segbase,
                ip,
                &bases,
            );
            let hdr = parse_eh_frame_hdr(&mem, BASE, BASE + 20, &bases).unwrap();
            assert_eq!(found, hdr.find_fde(&mem, None, &bases, ip));
            found
        };
        let mem = SliceMemory::new(BASE, &image);
        let standalone = parse_fde(&mem, BASE + u64::from(addr), None, &bases).unwrap();
        assert_eq!(standalone.start_ip, raw);
        if aug == b"zR" {
            assert_eq!(lookup(&image, PC), Err(UnwindError::NoInfo));
            continue;
        }
        for ip in [PC, PC + 15] {
            let found = lookup(&image, ip).unwrap();
            assert_eq!(
                (found.start_ip, found.end_ip, found.initial_location),
                (PC, PC + 16, raw)
            );
        }
        assert_eq!(lookup(&image, PC + 16), Err(UnwindError::NoInfo));
        assert!(lookup(&image[..image.len() - 1], PC).is_err());
        let access = Accesses {
            mem,
            count: Cell::new(0),
            fail_at: 0,
            error: UnwindError::StopUnwind,
        };
        let remote = |access: &Accesses<'_>| {
            search_remote_fde(
                access,
                BASE + PREFIX,
                1,
                BASE,
                TableFormat::Sdata4Segbase,
                PC,
                &bases,
            )
        };
        assert_eq!(remote(&access).unwrap().start_ip, PC);
        for fail_at in 1..=access.count.get() {
            let fail = Accesses {
                fail_at,
                count: Cell::new(0),
                ..access
            };
            assert_eq!(remote(&fail), Err(UnwindError::StopUnwind));
            assert_eq!(fail.count.get(), fail_at);
        }
        for at in [12, ra - 2, ra - 1, ra, cfa, cfa + 1, cfa + 2] {
            image[at] ^= 1;
            assert_eq!(lookup(&image, PC + 1), Err(UnwindError::NoInfo));
            image[at] ^= 1;
        }
        let field = addr as usize + 8;
        // An ordinary absolute address with the same CIE is unchanged.
        image[field..field + 8].copy_from_slice(&PC.to_le_bytes());
        let absolute = lookup(&image, PC).unwrap();
        assert_eq!((absolute.start_ip, absolute.initial_location), (PC, PC));
        // A signed negative displacement, including nonzero load bias.
        let low = BASE - 0x1000;
        image[12..16].copy_from_slice(&(-0x1000i32).to_le_bytes());
        let delta = low.wrapping_sub(BASE + field as u64);
        image[field..field + 8].copy_from_slice(&delta.to_le_bytes());
        assert_eq!(lookup(&image, low + 15).unwrap().start_ip, low);
        // A matching key must never legitimize an overflowing end address.
        image[field + 8..field + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(lookup(&image, low), Err(UnwindError::BadFrame));
    }
}

#[test]
fn only_a_matching_header_authorizes_extra_index_reads() {
    // eh-frame-hdr-scan-fallback. A raw IP_OFFSET registration has no
    // associated .eh_frame_hdr even if one happens to be mapped at base.
    let mut image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 193);
    let pc = image.code + STEP * 12;
    let table = image.header + PREFIX;
    assert_eq!(image.remote(&image.memory(), pc).unwrap().start_ip, pc);
    for (format, data, width) in [
        (TableFormat::Sdata4IpOffset, table, 8),
        (TableFormat::Sdata4Segbase, table + 8, 8),
        (TableFormat::Sdata4Segbase, u64::MAX - 7, 8),
        (TableFormat::Sdata8Segbase, table, 8),
    ] {
        assert_eq!(
            index_header(&image.memory(), data, image.header, format, width),
            Ok(None)
        );
    }
    image.format = TableFormat::Sdata4IpOffset;
    assert_eq!(image.remote(&image.memory(), pc), Err(UnwindError::NoInfo));
    image.bases.addr_size = 3;
    assert_eq!(image.remote(&image.memory(), pc), Err(UnwindError::Invalid));
}

#[test]
fn header_lookup_respects_record_bounds_errors_and_stops() {
    let mut image = Image::new(ByteOrder::Little, 8, TableFormat::Sdata4Segbase, false, 0);
    let header = image.parsed();
    let bounds = Some((image.frame, image.frame + (COUNT + 1) * RECORD));
    let pc = image.code;
    let mem = image.memory();
    let find = |range| header.find_fde(&mem, range, &image.bases, pc);
    for bad in [(0, image.frame), (image.frame + 1, u64::MAX)] {
        assert_eq!(find(Some(bad)), Err(UnwindError::BadFrame));
    }
    let missing = EhFrameHdr {
        table: None,
        ..header
    };
    assert_eq!(
        missing.find_fde(&mem, None, &image.bases, pc),
        Err(UnwindError::NoInfo)
    );
    assert_eq!(missing.find_fde(&mem, bounds, &image.bases, pc), find(None));
    let stopped = Accesses {
        mem,
        count: Cell::new(0),
        fail_at: 1,
        error: UnwindError::StopUnwind,
    };
    assert_eq!(
        header.find_fde(&stopped, bounds, &image.bases, pc),
        Err(UnwindError::StopUnwind)
    );
    assert_eq!(stopped.count.get(), 1);
    // Exchange two distant pairs. Local and remote search must both
    // recover the displaced first function from the unsorted index.
    let last = pc + (COUNT - 1) * STEP;
    image.pair(0, last, image.frame + COUNT * RECORD);
    image.pair(COUNT - 1, pc, image.frame + RECORD);
    let mem = image.memory();
    for ip in [pc, last + LEN - 1] {
        let found = header.find_fde(&mem, None, &image.bases, ip).unwrap();
        assert_eq!(found.start_ip, if ip == pc { pc } else { last });
        assert_eq!(image.remote(&mem, ip), Ok(found));
    }
}
