// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `.eh_frame_hdr` binary search table and CIE/FDE parsing (LSB Core 5.0 §10.6, DWARF 5 §6.4.1).

use reunwind_core::{MemoryAccess, UnwindError};

use crate::leb128::{read_sleb128, read_uleb128};
use crate::pe::{
    DW_EH_PE_ABSPTR, DW_EH_PE_FORMAT_MASK, DW_EH_PE_OMIT, PointerBases, read_encoded_pointer,
    read_encoded_scalar,
};

/// 32-bit DWARF sentinel indicating a 64-bit initial length follows (DWARF 5 §7.4).
const DWARF64_LENGTH_SENTINEL: u32 = 0xffff_ffff;

/// CIE identifier in `.debug_frame` for 32-bit DWARF (DWARF 5 §6.4.1).
const DEBUG_FRAME_CIE_ID_32: u64 = 0xffff_ffff;

/// CIE identifier in `.debug_frame` for 64-bit DWARF (DWARF 5 §6.4.1).
const DEBUG_FRAME_CIE_ID_64: u64 = 0xffff_ffff_ffff_ffff;

/// Maximum CIE augmentation string length accepted (defensive bound against corrupt memory).
const MAX_AUGMENTATION_LEN: usize = 32;

/// Table entry encoding for `.eh_frame_hdr` / `unw_dyn_info_t` searches.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TableFormat {
    /// 32-bit signed `(start_ip_offset, fde_offset)` pairs relative to `segbase`
    /// (`UNW_INFO_FORMAT_REMOTE_TABLE` / `UNW_INFO_FORMAT_TABLE`, LSB Core 5.0 §10.6.2).
    Sdata4Segbase,
    /// 64-bit signed `(start_ip_offset, fde_offset)` pairs relative to `segbase`
    /// (`UNW_INFO_FORMAT_REMOTE_TABLE_64`, `libunwind` 1.11 ABI).
    Sdata8Segbase,
    /// 32-bit signed `(start_ip_offset, fde_offset)` pairs relative to `start_ip`
    /// (`UNW_INFO_FORMAT_IP_OFFSET`, `libunwind` ABI).
    Sdata4IpOffset,
}

impl TableFormat {
    /// Byte size of one pair.
    const fn entry_size(self) -> u64 {
        match self {
            Self::Sdata4Segbase | Self::Sdata4IpOffset => 8,
            Self::Sdata8Segbase => 16,
        }
    }
}

/// Extent of a `.debug_frame` section, whose FDEs name their CIE by `CIE_pointer`, an offset
/// from the start of the section (DWARF 5 §6.4.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DebugFrameSection {
    /// Address of the first byte of the section.
    pub start: u64,
    /// Size of the section in bytes.
    pub len: u64,
}

impl DebugFrameSection {
    fn end(&self) -> Result<u64, UnwindError> {
        self.start
            .checked_add(self.len)
            .ok_or(UnwindError::BadFrame)
    }
}

/// Parsed Common Information Entry (CIE) metadata (DWARF 5 §6.4.1, LSB Core 5.0 §10.6.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CieInfo {
    /// CIE format version (`1`, `3`, or `4`).
    pub version: u8,
    /// Target pointer size in bytes (`4` or `8`).
    pub addr_size: u8,
    /// Segment selector size in bytes (DWARF 4/5 §6.4.1; `0` on flat address spaces).
    pub segment_size: u8,
    /// Code alignment factor (`ULEB128`, DWARF 5 §6.4.1).
    pub code_align_factor: u64,
    /// Data alignment factor (`SLEB128`, DWARF 5 §6.4.1).
    pub data_align_factor: i64,
    /// Return address register column number (DWARF 5 §6.4.1).
    pub return_addr_reg: u64,
    /// Whether augmentation starts with `'z'` (LSB Core 5.0 §10.6.1).
    pub has_z_augmentation: bool,
    /// Whether augmentation contains `'S'` (signal trampoline frame, GCC/LSB convention).
    pub is_signal_frame: bool,
    /// Whether augmentation contains `'B'` (AArch64 PAC B-key signing, AADWARF64).
    pub is_b_key_frame: bool,
    /// Pointer encoding for FDE `initial_location` and `address_range` (`'R'`).
    pub fde_encoding: u8,
    /// Pointer encoding for FDE LSDA pointer (`'L'`).
    pub lsda_encoding: u8,
    /// Decoded personality routine address (`'P'`), or `0` if absent.
    pub handler: u64,
    /// Start address of the CIE initial CFI instruction byte stream.
    pub initial_insns_start: u64,
    /// Exclusive end address of the CIE initial CFI instruction byte stream.
    pub initial_insns_end: u64,
}

/// Parsed Frame Description Entry (FDE) metadata (DWARF 5 §6.4.1, LSB Core 5.0 §10.6.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FdeInfo {
    /// Address of the FDE itself in the unwind table memory space.
    pub fde_addr: u64,
    /// First instruction address covered by this FDE (inclusive).
    pub start_ip: u64,
    /// First instruction address after this FDE (exclusive).
    pub end_ip: u64,
    /// The FDE's `initial_location` as decoded from the table (DWARF 5 §6.4.1), which is
    /// `start_ip` until a caller moves `start_ip` and `end_ip` to where the code runs: by
    /// the load offset of a `.debug_frame` FDE, which holds link-time addresses, or to an
    /// `UNW_DYN_ALIAS` copy of the function. `DW_CFA_set_loc` operands use the same
    /// addresses as `initial_location`, so the CFI interpreter moves them by
    /// `start_ip - initial_location` as well.
    pub initial_location: u64,
    /// Object bias for DW_OP_addr in unrelocated .debug_frame data.
    /// Moving a dynamic alias alone does not move its data references.
    pub expression_bias: u64,
    /// Decoded LSDA address, or `0` if absent.
    pub lsda: u64,
    /// Associated CIE metadata.
    pub cie: CieInfo,
    /// Start address of the FDE CFI instruction byte stream.
    pub insns_start: u64,
    /// Exclusive end address of the FDE CFI instruction byte stream.
    pub insns_end: u64,
}

/// Binary-search a sorted `.eh_frame_hdr` table for the FDE covering `ip`
/// (LSB Core 5.0 §10.6.2).
///
/// Returns the target address of the candidate FDE (the caller must still parse the FDE
/// and confirm `fde.start_ip <= ip < fde.end_ip`).
pub fn search_unwind_table<M: MemoryAccess + ?Sized>(
    mem: &M,
    table_data: u64,
    entry_count: u64,
    base: u64,
    format: TableFormat,
    ip: u64,
) -> Result<u64, UnwindError> {
    search_unwind_table_sized(mem, table_data, entry_count, base, format, ip, 8)
}

/// Search a table whose relative offsets are added at the target's address width.
/// LSB Core 5.0 §10.6.2 defines the table offsets relative to their designated base.
pub fn search_unwind_table_sized<M: MemoryAccess + ?Sized>(
    mem: &M,
    table_data: u64,
    entry_count: u64,
    base: u64,
    format: TableFormat,
    ip: u64,
    addr_size: u8,
) -> Result<u64, UnwindError> {
    search_unwind_table_sized_with(
        mem,
        table_data,
        entry_count,
        base,
        format,
        ip,
        addr_size,
        Ok,
    )
}

/// As in [search_unwind_table_sized], validating the candidate against the
/// FDE in the caller's address space. A coverage miss permits bounded recovery.
#[allow(clippy::too_many_arguments)]
pub fn search_unwind_table_sized_with<M: MemoryAccess + ?Sized, T>(
    mem: &M,
    table_data: u64,
    entry_count: u64,
    base: u64,
    format: TableFormat,
    ip: u64,
    addr_size: u8,
    resolve: impl FnMut(u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    if !matches!(addr_size, 4 | 8) {
        return Err(UnwindError::Invalid);
    }
    let mask = crate::address_mask(addr_size);
    let entry_size = format.entry_size();
    search_entries(
        entry_count,
        ip,
        // The descriptor cannot tell whether the linker dropped entries.
        true,
        |idx| read_segbased_entry(mem, table_data, entry_size, base, format, mask, idx),
        resolve,
    )
}

/// As in [search_unwind_table_sized_with], for a table in target memory whose descriptor can
/// come straight from a damaged `.eh_frame_hdr`. After a miss, use the header at `base` to
/// look for entries that `entry_count` leaves out.
#[allow(clippy::too_many_arguments)]
pub fn search_remote_unwind_table<M: MemoryAccess + ?Sized, T>(
    mem: &M,
    table_data: u64,
    entry_count: u64,
    base: u64,
    format: TableFormat,
    ip: u64,
    addr_size: u8,
    mut resolve: impl FnMut(u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    search_remote_unwind_table_with_key(
        mem,
        table_data,
        entry_count,
        base,
        format,
        ip,
        addr_size,
        |_, addr| resolve(addr),
    )
}

/// Like [search_remote_unwind_table], passing the indexed start and the FDE
/// address to `resolve`. A caller with independent record bounds can detect
/// a stale key by comparing it with the FDE's actual start.
#[allow(clippy::too_many_arguments)]
pub fn search_remote_unwind_table_with_key<M: MemoryAccess + ?Sized, T>(
    mem: &M,
    table_data: u64,
    entry_count: u64,
    base: u64,
    format: TableFormat,
    ip: u64,
    addr_size: u8,
    mut resolve: impl FnMut(u64, u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    if !matches!(addr_size, 4 | 8) {
        return Err(UnwindError::Invalid);
    }
    let mask = crate::address_mask(addr_size);
    let read = |idx| {
        read_segbased_entry(
            mem,
            table_data,
            format.entry_size(),
            base,
            format,
            mask,
            idx,
        )
    };
    let header = || index_header(mem, table_data, base, format, addr_size);
    let found = search_entries_within(
        entry_count,
        ip,
        true,
        // A declared count that is too large must not extend a scan into the records.
        || Ok(header()?.map(|(_, capacity)| capacity.min(entry_count))),
        read,
        &mut resolve,
    );
    match found {
        Err(UnwindError::NoInfo) if format != TableFormat::Sdata4IpOffset => {
            search_undeclared_entries(entry_count, base & mask, ip, header, read, resolve)
        }
        result => result,
    }
}

#[derive(Default)]
struct IndexProbe {
    first_start: Option<u64>,
    displacement: Option<u64>,
}

impl IndexProbe {
    fn observe(&mut self, key: u64, fde: &FdeInfo) {
        self.first_start.get_or_insert(fde.start_ip);
        if key != fde.start_ip {
            self.displacement
                .get_or_insert(key.wrapping_sub(fde.start_ip));
        }
    }

    fn needs_retry(&self, ip: u64, result: &Result<FdeInfo, UnwindError>) -> bool {
        match result {
            Err(UnwindError::NoInfo) => self.first_start.is_none() || self.displacement.is_some(),
            // Either the predecessor or an enclosing neighbor can hide
            // a nested function. Only an exact start rules out a closer one.
            Ok(fde) => self.displacement.is_some() && fde.start_ip < ip,
            Err(_) => false,
        }
    }

    // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): If
    // every key moved forward, there may be no predecessor to compare.
    // Why: libunwind (commit f020b240) misses the leading functions in
    // this case. Try just the first pair to establish a displacement.
    fn check_first<M: MemoryAccess + ?Sized>(
        &mut self,
        mem: &M,
        count: u64,
        read: impl FnOnce(u64) -> Result<(u64, u64), UnwindError>,
        records: core::ops::Range<u64>,
        bases: &PointerBases,
    ) -> Result<(), UnwindError> {
        if self.first_start.is_some() || count == 0 {
            return Ok(());
        }
        let first = read(0).and_then(|(key, addr)| {
            let fde = parse_fde_within(mem, addr, records, false, Some(key), bases, &mut None)?;
            Ok((key, fde))
        });
        match first {
            Ok((key, fde)) => self.observe(key, &fde),
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            // An unreadable speculative record leaves the original miss intact.
            Err(_) => {}
        }
        Ok(())
    }

    fn shifted_ip(&self, ip: u64, addr_size: u8) -> Option<u64> {
        self.displacement
            .map(|delta| ip.wrapping_add(delta) & crate::address_mask(addr_size))
    }
}

/// Look up and parse a covering FDE in target memory. Unlike the low-level
/// [search_remote_unwind_table], this can compare index keys with decoded
/// record starts. A stale key permits a bounded retry within the index.
pub fn search_remote_fde<M: MemoryAccess + ?Sized>(
    mem: &M,
    table_data: u64,
    entry_count: u64,
    base: u64,
    format: TableFormat,
    ip: u64,
    bases: &PointerBases,
) -> Result<FdeInfo, UnwindError> {
    let mut probe = IndexProbe::default();
    let result = search_remote_unwind_table_with_key(
        mem,
        table_data,
        entry_count,
        base,
        format,
        ip,
        bases.addr_size,
        |key, addr| {
            let fde = parse_fde_within(mem, addr, 0..u64::MAX, false, Some(key), bases, &mut None)?;
            probe.observe(key, &fde);
            covering(fde, ip)
        },
    );
    if entry_count == 0 || !probe.needs_retry(ip, &result) {
        return result;
    }
    let Some((frame, capacity)) = index_header(mem, table_data, base, format, bases.addr_size)?
    else {
        return result;
    };
    let mask = crate::address_mask(bases.addr_size);
    let end = if frame < base {
        base
    } else {
        mask.saturating_add(1)
    };
    let read = |idx| {
        read_segbased_entry(
            mem,
            table_data,
            format.entry_size(),
            base,
            format,
            mask,
            idx,
        )
    };
    let count = entry_count.min(capacity);
    probe.check_first(mem, count, read, frame..end, bases)?;
    let shifted = probe
        .shifted_ip(ip, bases.addr_size)
        .ok_or(UnwindError::NoInfo)?;
    let retry = search_stale_index(count, ip, shifted, read, mem, frame..end, bases);
    prefer_covering(result, retry)
}

// DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): Keep the greatest
// covering start, breaking ties in section order. A speculative read
// failure cannot erase an already verified match.
fn prefer_covering(
    original: Result<FdeInfo, UnwindError>,
    retry: Result<FdeInfo, UnwindError>,
) -> Result<FdeInfo, UnwindError> {
    match (original, retry) {
        (_, Err(UnwindError::StopUnwind)) => Err(UnwindError::StopUnwind),
        (Ok(old), Ok(new)) if nearer(&new, &old) => Ok(new),
        (Ok(old), _) => Ok(old),
        (_, result) => result,
    }
}

fn nearer(fde: &FdeInfo, old: &FdeInfo) -> bool {
    fde.start_ip > old.start_ip || (fde.start_ip == old.start_ip && fde.fde_addr < old.fde_addr)
}

fn covering(fde: FdeInfo, ip: u64) -> Result<FdeInfo, UnwindError> {
    (fde.start_ip..fde.end_ip)
        .contains(&ip)
        .then_some(fde)
        .ok_or(UnwindError::NoInfo)
}

// An accessor may need a syscall for each word. Never turn a large
// caller-supplied count into a linear number of speculative FDE decodes.
const MAX_STALE_SCAN: u64 = 1024;

#[inline(never)]
fn search_stale_index<M: MemoryAccess + ?Sized>(
    count: u64,
    ip: u64,
    probe: u64,
    read: impl Fn(u64) -> Result<(u64, u64), UnwindError>,
    mem: &M,
    records: core::ops::Range<u64>,
    bases: &PointerBases,
) -> Result<FdeInfo, UnwindError> {
    // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): Try the
    // observed key displacement as a search hint only. Check every
    // candidate against the original PC. A few keys may have moved
    // independently, so also try the indexed records in small tables.
    // Why: libunwind (commit f020b240) assumes valid keys. SwiftShader
    // has sorted, stale keys but intact FDE pointers. Without section
    // bounds we must never advance from one record to the next by length.
    let mut last_cie = None;
    let mut resolve = |key, addr| {
        let fde = parse_fde_within(
            mem,
            addr,
            records.clone(),
            false,
            Some(key),
            bases,
            &mut last_cie,
        )?;
        covering(fde, ip)
    };
    match search_entries_within(count, probe, false, || Ok(None), &read, &mut resolve) {
        hit @ (Ok(_) | Err(UnwindError::StopUnwind)) => return hit,
        Err(_) if count > MAX_STALE_SCAN => return Err(UnwindError::NoInfo),
        Err(_) => {}
    }
    let mut best: Option<FdeInfo> = None;
    for idx in 0..count {
        let fde = match read(idx).and_then(|(key, addr)| resolve(key, addr)) {
            Ok(fde) => fde,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => continue,
        };
        // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): Use the closest
        // covering start, breaking ties in section order.
        if best.is_none_or(|old| nearer(&fde, &old)) {
            best = Some(fde);
        }
    }
    best.ok_or(UnwindError::NoInfo)
}

/// Return the start of `.eh_frame` and a bound on the number of index entries, if the
/// header at `base` describes the table at `table_data` (LSB Core 5.0 §10.6.2).
#[inline(never)]
fn index_header<M: MemoryAccess + ?Sized>(
    mem: &M,
    table_data: u64,
    base: u64,
    format: TableFormat,
    addr_size: u8,
) -> Result<Option<(u64, u64)>, UnwindError> {
    use crate::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8};
    let encoding = match format {
        TableFormat::Sdata4Segbase => DW_EH_PE_DATAREL | DW_EH_PE_SDATA4,
        TableFormat::Sdata8Segbase => DW_EH_PE_DATAREL | DW_EH_PE_SDATA8,
        TableFormat::Sdata4IpOffset => return Ok(None),
    };
    let bases = PointerBases {
        addr_size,
        ..PointerBases::new_64(Some(base))
    };
    let entry_size = format.entry_size();
    let Some(first_end) = table_data.checked_add(entry_size) else {
        return Ok(None);
    };
    let header = match parse_eh_frame_hdr(mem, base, first_end, &bases) {
        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
        Err(_) => return Ok(None),
        Ok(header) => header,
    };
    let eh_frame = header.eh_frame_ptr;
    Ok(header
        .table
        .filter(|table| table.addr == table_data && table.encoding == encoding)
        .map(|table| match eh_frame.checked_sub(table_data) {
            // Most linkers place .eh_frame after the header, where it bounds the table.
            Some(size) => (eh_frame, size / entry_size),
            // It can also come first. Each entry names a record there, which has at least a
            // length and a CIE pointer (LSB Core 5.0 §10.6.1.2).
            None => {
                let records = base.saturating_sub(eh_frame) / 8;
                (eh_frame, table.declared_count.min(records))
            }
        }))
}

/// Search the entries that follow the declared ones.
#[inline(never)]
fn search_undeclared_entries<T>(
    count: u64,
    base: u64,
    ip: u64,
    header: impl FnOnce() -> Result<Option<(u64, u64)>, UnwindError>,
    read: impl Fn(u64) -> Result<(u64, u64), UnwindError>,
    mut resolve: impl FnMut(u64, u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): After a miss above the last
    // declared entry, also search the entries between it and .eh_frame. If that section comes
    // first, search those that the header declares.
    // Why: A caller such as perf passes a short count on unchecked, and libunwind's search
    // (commit f020b240) stops there. Unused slots that LLD leaves are zero, so they end the
    // sorted part. The lookup costs one more read otherwise.
    let known = match count.checked_sub(1) {
        Some(idx) => match read(idx) {
            Ok(entry) => Some(entry),
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => return Err(UnwindError::NoInfo),
        },
        None => None,
    };
    if known.is_some_and(|(start, _)| start > ip) {
        return Err(UnwindError::NoInfo);
    }
    let (eh_frame, capacity) = header()?
        .filter(|&(_, capacity)| capacity > count)
        .ok_or(UnwindError::NoInfo)?;
    let is_real_slot = |entry: (u64, u64)| -> bool {
        // LLD zero-fills unused trailing slots; relative to `base` they decode to `(base, base)`.
        // Also require the FDE pointer to fall on `.eh_frame`'s side of `base`.
        if entry == (base, base) || entry.1 < eh_frame {
            return false;
        }
        eh_frame >= base || entry.1 < base
    };
    let last = match known {
        Some((start, _)) => start,
        None => match read(0) {
            Ok(entry) if is_real_slot(entry) => entry.0,
            Ok(_) => return Err(UnwindError::NoInfo),
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => return Err(UnwindError::NoInfo),
        },
    };
    let (mut lo, mut hi) = (count, capacity);
    let mut candidate = None;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match read(mid) {
            Ok(entry) if is_real_slot(entry) && (last..=ip).contains(&entry.0) => {
                candidate = Some(entry);
                lo = mid + 1;
            }
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => hi = mid,
        }
    }
    match candidate.map(|(key, addr)| resolve(key, addr)) {
        // These entries are a guess, so a bad record is still a miss.
        None | Some(Err(UnwindError::NoInfo)) => Err(UnwindError::NoInfo),
        Some(Err(error)) if error != UnwindError::StopUnwind => Err(UnwindError::NoInfo),
        Some(result) => result,
    }
}

fn read_segbased_entry<M: MemoryAccess + ?Sized>(
    mem: &M,
    table_data: u64,
    entry_size: u64,
    base: u64,
    format: TableFormat,
    mask: u64,
    idx: u64,
) -> Result<(u64, u64), UnwindError> {
    let off = idx.checked_mul(entry_size).ok_or(UnwindError::BadFrame)?;
    let entry_addr = table_data.checked_add(off).ok_or(UnwindError::BadFrame)?;
    match format {
        TableFormat::Sdata4Segbase | TableFormat::Sdata4IpOffset => {
            let ip_off = i64::from(mem.read_i32(entry_addr)?) as u64;
            let fde_word = entry_addr.checked_add(4).ok_or(UnwindError::BadFrame)?;
            let fde_off = i64::from(mem.read_i32(fde_word)?) as u64;
            Ok((
                base.wrapping_add(ip_off) & mask,
                base.wrapping_add(fde_off) & mask,
            ))
        }
        TableFormat::Sdata8Segbase => {
            let ip_off = mem.read_i64(entry_addr)? as u64;
            let fde_word = entry_addr.checked_add(8).ok_or(UnwindError::BadFrame)?;
            let fde_off = mem.read_i64(fde_word)? as u64;
            Ok((
                base.wrapping_add(ip_off) & mask,
                base.wrapping_add(fde_off) & mask,
            ))
        }
    }
}

/// Search `count` index entries sorted by start for the FDE covering `ip`
/// (LSB Core 5.0 §10.6.2). `read` returns the start and record address of an
/// entry. `resolve` returns `NoInfo` for a record that does not cover `ip`.
/// A miss checks a few neighbors for an enclosing or misplaced record. Pass
/// `complete = false` if the index may lack records. An enclosing record is
/// then not a match, because the nearest one can be among those missing.
// Upper bound by initial location. Keep the last predecessor so successful
// searches never reread the selected entry.
pub fn search_entries<T>(
    count: u64,
    ip: u64,
    complete: bool,
    read: impl Fn(u64) -> Result<(u64, u64), UnwindError>,
    mut resolve: impl FnMut(u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    search_entries_within(
        count,
        ip,
        complete,
        || Ok(Some(count)),
        read,
        |_, addr| resolve(addr),
    )
}

/// As in [search_entries]. `extent` returns how many of the entries are known to belong to the
/// index, which bounds a scan of an unsorted one.
fn search_entries_within<T>(
    count: u64,
    ip: u64,
    complete: bool,
    extent: impl FnOnce() -> Result<Option<u64>, UnwindError>,
    read: impl Fn(u64) -> Result<(u64, u64), UnwindError>,
    mut resolve: impl FnMut(u64, u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    let (mut lo, mut hi) = (0, count);
    let mut candidate = None;
    let mut successor = None;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry = read(mid)?;
        if entry.0 > ip {
            successor = Some(entry.0);
            hi = mid;
        } else {
            candidate = Some(entry);
            lo = mid + 1;
        }
    }
    if let Some((start, addr)) = candidate {
        match resolve(start, addr) {
            Err(UnwindError::NoInfo) => {}
            result => return result,
        }
    }
    let around = (candidate, successor);
    let mut sorted = true;
    let found = search_neighbors(
        count,
        ip,
        complete,
        lo,
        around,
        &read,
        &mut resolve,
        &mut sorted,
    );
    match found {
        Err(UnwindError::NoInfo) if !sorted => {
            search_unsorted(ip, candidate, extent()?, read, resolve)
        }
        result => result,
    }
}

/// Entries read on each side of the insertion point after a miss.
const NEIGHBORS: u64 = 4;

// Keep the miss path and its window out of the frame of a successful search.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn search_neighbors<T>(
    count: u64,
    ip: u64,
    complete: bool,
    insertion: u64,
    (candidate, successor): (Option<(u64, u64)>, Option<u64>),
    read: impl Fn(u64) -> Result<(u64, u64), UnwindError>,
    mut resolve: impl FnMut(u64, u64) -> Result<T, UnwindError>,
    sorted: &mut bool,
) -> Result<T, UnwindError> {
    // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): On a miss,
    // check nearby entries for a misplaced predecessor. This recovers the
    // swapped entries in `eh-hdr-unsorted` even through perf. A remote
    // table alone cannot recover entries omitted by `eh-hdr-short`.
    // Why: libunwind's binary search (commit f020b240) assumes sorted
    // entries. Bound speculative reads independently of the caller's
    // count so gaps in large tables still cost O(log n).
    let mut nearby = [None; 2 * NEIGHBORS as usize];
    let window =
        insertion.saturating_sub(NEIGHBORS)..count.min(insertion.saturating_add(NEIGHBORS));
    let mut previous = 0;
    let mut follow = |start| {
        *sorted &= previous <= start;
        previous = start;
    };
    for (slot, idx) in nearby.iter_mut().zip(window) {
        // The immediate predecessor and successor were already compared.
        if idx == insertion || idx.checked_add(1) == Some(insertion) {
            let known = if idx == insertion {
                successor
            } else {
                candidate.map(|(start, _)| start)
            };
            known.into_iter().for_each(&mut follow);
            continue;
        }
        *slot = match read(idx) {
            Ok((start, addr)) => {
                follow(start);
                (start <= ip && (complete || candidate.is_none_or(|(nearest, _)| start > nearest)))
                    .then_some((start, addr))
            }
            // Nothing has matched yet, so a request to stop still counts.
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            // An optional probe must not erase a better candidate or
            // turn an ordinary gap into an accessor error.
            _ => None,
        };
    }
    let leftmost = nearby[0];
    // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): When a nested FDE ends
    // before the PC, continue with the entries before it, greatest start
    // first, so the rest of an enclosing function keeps its rows.
    while let Some((slot, (start, addr))) = nearby
        .iter()
        .enumerate()
        .filter_map(|(slot, entry)| Some((slot, (*entry)?)))
        // The last of equal starts, matching the binary search.
        .max_by_key(|&(_, (start, _))| start)
    {
        nearby[slot] = None;
        if candidate.is_some_and(|(_, tried)| tried == addr) {
            continue;
        }
        match resolve(start, addr) {
            Err(UnwindError::NoInfo) => {}
            // An enclosing record is a guess. Only a nearer entry, which
            // replaces the candidate, can report that its record is bad.
            Err(error)
                if error != UnwindError::StopUnwind
                    && candidate.is_some_and(|(nearest, _)| start <= nearest) => {}
            result => return result,
        }
    }
    // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): A covering FDE can
    // precede many empty ones with the same start, as in Geekbench 4.
    // Why: libunwind (commit f020b240) takes the last predecessor. If
    // the whole left window shares its key, try the first equal entry
    // too. Binary search keeps even an all-empty index logarithmic.
    if *sorted
        && insertion > NEIGHBORS
        && let (Some((key, tried)), Some((left, _))) = (candidate, leftmost)
        && key == left
    {
        let (mut lo, mut hi) = (0, insertion - NEIGHBORS);
        let mut first = None;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match read(mid) {
                Ok((start, _)) if start < key => lo = mid + 1,
                Ok((start, addr)) if start == key => {
                    first = Some(addr);
                    hi = mid;
                }
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                _ => return Err(UnwindError::NoInfo),
            }
        }
        if let Some(addr) = first
            && addr != tried
        {
            match resolve(key, addr) {
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => {}
                ok => return ok,
            }
        }
    }
    Err(UnwindError::NoInfo)
}

/// Find the entry with the greatest start up to `ip` among all `extent` entries, after the
/// ones around the insertion point turned out to be out of order.
#[inline(never)]
fn search_unsorted<T>(
    ip: u64,
    candidate: Option<(u64, u64)>,
    extent: Option<u64>,
    read: impl Fn(u64) -> Result<(u64, u64), UnwindError>,
    mut resolve: impl FnMut(u64, u64) -> Result<T, UnwindError>,
) -> Result<T, UnwindError> {
    // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): Read the whole index when a miss
    // shows that it is not sorted there, to find an entry that is far from its place.
    // Why: Where an entry traded places with another, that one breaks the order. A sorted
    // index never comes here, so its gaps still cost O(log n).
    let mut nearest = None;
    for idx in 0..extent.unwrap_or(0) {
        match read(idx) {
            Ok(entry) if entry.0 <= ip && nearest.is_none_or(|(start, _)| start <= entry.0) => {
                nearest = Some(entry);
            }
            Ok(_) => {}
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => break,
        }
    }
    match nearest {
        Some((start, addr)) if candidate.is_none_or(|(tried, _)| tried < start) => {
            resolve(start, addr)
        }
        _ => Err(UnwindError::NoInfo),
    }
}

/// A decoded `.eh_frame_hdr` search table (LSB Core 5.0 §10.6.2): `count`
/// entries at `addr`, each two values in `encoding` form (§10.5.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EhFrameSearchTable {
    /// Address of the first table entry.
    pub addr: u64,
    /// Entry count, already clamped to the entries that fit the header.
    pub count: u64,
    /// Entry count declared by the header before clamping. It exceeds
    /// `count` when the header claims entries past its supplied extent.
    pub declared_count: u64,
    /// Complete entries that fit the supplied header extent, excluding
    /// any trailing padding shorter than one pair.
    pub capacity: u64,
    /// `table_enc` byte from the header.
    pub encoding: u8,
}

impl EhFrameSearchTable {
    /// Whether the declared pairs fill the header (LSB Core 5.0 §10.6.2).
    /// LLD can omit duplicate starts with or without leaving spare slots.
    /// Even a full index can therefore lack records.
    pub const fn is_complete(&self) -> bool {
        self.declared_count >= self.capacity
    }

    /// Whether the header declares pairs but its extent holds none of them.
    /// Such a truncated table cannot serve as an object's index.
    pub const fn lost_all_pairs(&self) -> bool {
        self.count == 0 && self.declared_count != 0
    }
}

/// A parsed `.eh_frame_hdr` header (LSB Core 5.0 §10.6.2, Table 10-11).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EhFrameHdr {
    /// Base for data-relative table entries, independent of the FDE's data base.
    pub hdr_addr: u64,
    /// Decoded pointer to the start of the `.eh_frame` section.
    pub eh_frame_ptr: u64,
    /// The binary search table, or `None` when it is absent or uses an
    /// encoding whose entries have no fixed size.
    pub table: Option<EhFrameSearchTable>,
}

/// Byte size of one search-table entry (two encoded values) for the
/// fixed-size formats of LSB Core 5.0 §10.5.1, or `None` for the
/// variable-size formats, which cannot be index-searched.
fn table_entry_size(encoding: u8, addr_size: u8) -> Option<u64> {
    use crate::pe::{
        DW_EH_PE_APPL_MASK, DW_EH_PE_DATAREL, DW_EH_PE_FUNCREL, DW_EH_PE_PCREL, DW_EH_PE_SDATA2,
        DW_EH_PE_SDATA4, DW_EH_PE_SDATA8, DW_EH_PE_TEXTREL, DW_EH_PE_UDATA2, DW_EH_PE_UDATA4,
        DW_EH_PE_UDATA8,
    };
    // Aligned values have variable padding and reserved application nibbles (0x60/0x70)
    // are undefined (LSB Core 5.0 §10.5.1 Table 10-6).
    if !matches!(
        encoding & DW_EH_PE_APPL_MASK,
        DW_EH_PE_ABSPTR | DW_EH_PE_PCREL | DW_EH_PE_TEXTREL | DW_EH_PE_DATAREL | DW_EH_PE_FUNCREL
    ) {
        return None;
    }
    let value_size = match encoding & DW_EH_PE_FORMAT_MASK {
        DW_EH_PE_ABSPTR => u64::from(addr_size),
        DW_EH_PE_UDATA2 | DW_EH_PE_SDATA2 => 2,
        DW_EH_PE_UDATA4 | DW_EH_PE_SDATA4 => 4,
        DW_EH_PE_UDATA8 | DW_EH_PE_SDATA8 => 8,
        _ => return None,
    };
    Some(2 * value_size)
}

/// Parse the `.eh_frame_hdr` at `hdr_addr`, whose bytes end at `hdr_end`
/// (LSB Core 5.0 §10.6.2). `bases.data_base` is the header address, the
/// base for `DW_EH_PE_datarel` fields.
///
/// A `version` other than 1 is not interpreted and returns
/// `Err(UnwindError::BadVersion)`; callers that know where `.eh_frame`
/// lies by other means may then scan it. An `fde_count` claiming entries
/// past `hdr_end` is clamped to the complete entries that fit, which can
/// be none.
// DEVIATION(eh-frame-hdr-encodings, LSB 5.0 §10.6.2): Decode both the
// pointer and table with their stated encodings (§10.5.1). Direct x86-64
// range lookup recovers `eh-hdr-pcrel` where pinned libunwind fails.
// Both libraries handle `eh-hdr-datarel` in that API.
// Why: The remote table ABI (commit f020b240) describes segment-relative
// pairs. Perf 7.4.rc5 rejects the data-relative pointer and discards the
// table encoding before lookup, so this decoder cannot fix those replays.
pub fn parse_eh_frame_hdr<M: MemoryAccess + ?Sized>(
    mem: &M,
    hdr_addr: u64,
    hdr_end: u64,
    bases: &PointerBases,
) -> Result<EhFrameHdr, UnwindError> {
    parse_eh_frame_hdr_if_supported(mem, hdr_addr, hdr_end, bases)?.ok_or(UnwindError::BadVersion)
}

/// Parse a loaded header, distinguishing an unsupported header version
/// (LSB Core 5.0 §10.6.2) from an unsupported encoding in a version-1
/// header. Only the former returns `Ok(None)`.
pub fn parse_eh_frame_hdr_if_supported<M: MemoryAccess + ?Sized>(
    mem: &M,
    hdr_addr: u64,
    hdr_end: u64,
    bases: &PointerBases,
) -> Result<Option<EhFrameHdr>, UnwindError> {
    if hdr_end.checked_sub(hdr_addr).is_none_or(|len| len < 4)
        || hdr_end > crate::address_mask(bases.addr_size).saturating_add(1)
    {
        return Err(UnwindError::BadFrame);
    }
    let mut encoding = [0; 4];
    mem.read_bytes(hdr_addr, &mut encoding)?;
    let [version, eh_frame_ptr_enc, fde_count_enc, table_enc] = encoding;
    // LSB Core 5.0 §10.6.2: the version value shall be 1.
    if version != 1 {
        return Ok(None);
    }
    let mut cur = hdr_addr + 4;
    let limit = Some(hdr_end);
    let eh_frame_ptr = read_encoded_pointer(mem, &mut cur, limit, eh_frame_ptr_enc, bases)?
        .ok_or(UnwindError::NoInfo)?;
    let table = match read_encoded_scalar(mem, &mut cur, limit, fde_count_enc, bases.addr_size)? {
        Some(count) => match table_entry_size(table_enc, bases.addr_size) {
            Some(entry_size) => {
                let fits = hdr_end.saturating_sub(cur) / entry_size;
                Some(EhFrameSearchTable {
                    addr: cur,
                    count: count.min(fits),
                    declared_count: count,
                    capacity: fits,
                    encoding: table_enc,
                })
            }
            None => None,
        },
        None => None,
    };
    Ok(Some(EhFrameHdr {
        hdr_addr,
        eh_frame_ptr,
        table,
    }))
}

fn read_table_entry<M: MemoryAccess + ?Sized>(
    mem: &M,
    table: &EhFrameSearchTable,
    entry_size: u64,
    index: u64,
    bases: &PointerBases,
) -> Result<(u64, u64), UnwindError> {
    let mut cur = table
        .addr
        .checked_add(index.checked_mul(entry_size).ok_or(UnwindError::BadFrame)?)
        .ok_or(UnwindError::BadFrame)?;
    let end = Some(cur.checked_add(entry_size).ok_or(UnwindError::BadFrame)?);
    let start_ip = read_encoded_pointer(mem, &mut cur, end, table.encoding, bases)?
        .ok_or(UnwindError::BadFrame)?;
    let fde_addr = read_encoded_pointer(mem, &mut cur, end, table.encoding, bases)?
        .ok_or(UnwindError::BadFrame)?;
    Ok((start_ip, fde_addr))
}

/// Search a decoded table. The caller must still check FDE coverage.
pub fn search_eh_frame_table<M: MemoryAccess + ?Sized>(
    mem: &M,
    table: &EhFrameSearchTable,
    bases: &PointerBases,
    ip: u64,
) -> Result<u64, UnwindError> {
    let size = table_entry_size(table.encoding, bases.addr_size).ok_or(UnwindError::NoInfo)?;
    search_entries(
        table.count,
        ip,
        table.is_complete(),
        |idx| read_table_entry(mem, table, size, idx, bases),
        Ok,
    )
}

/// Decode and search an ELF header with its object bounds, or a caller-supplied
/// index with an exact extent (`None`). `bases` describes the CIE and FDE fields.
pub fn find_fde_in_eh_frame_hdr<M: MemoryAccess + ?Sized>(
    mem: &M,
    hdr_addr: u64,
    hdr_end: u64,
    scan_range: Option<(u64, u64)>,
    bases: &PointerBases,
    ip: u64,
) -> Result<FdeInfo, UnwindError> {
    let header_bases = PointerBases {
        data_base: Some(hdr_addr),
        ..*bases
    };
    parse_eh_frame_hdr(mem, hdr_addr, hdr_end, &header_bases)?.find_fde(mem, scan_range, bases, ip)
}

impl EhFrameHdr {
    /// Search an already validated header without rereading its fields.
    /// Only complete pairs are used, like libunwind since commit d7a541f2, and
    /// the FDE they name must cover `ip`. ELF bounds also permit bounded record
    /// recovery. The extent of a caller-supplied index (`None`) says nothing
    /// about the end of the separate `.eh_frame` records.
    pub fn find_fde<M: MemoryAccess + ?Sized>(
        &self,
        mem: &M,
        scan_range: Option<(u64, u64)>,
        bases: &PointerBases,
        ip: u64,
    ) -> Result<FdeInfo, UnwindError> {
        let target_end = crate::address_mask(bases.addr_size).saturating_add(1);
        let (start, end) = scan_range.unwrap_or((0, target_end));
        if !(start..end).contains(&self.eh_frame_ptr) || end > target_end {
            return Err(UnwindError::BadFrame);
        }
        let records = self.eh_frame_ptr..end;
        let scan = || {
            scan_section_for_fde(
                mem,
                records.start,
                records.end - records.start,
                false,
                0,
                bases,
                ip,
            )
        };
        let table_error = if let Some(table) = &self.table {
            // LSB Core 5.0 §10.6.2. Only the index uses the header as
            // its data base. For example, i386 FDEs use the object's GOT.
            let header_bases = PointerBases {
                data_base: Some(self.hdr_addr),
                ..*bases
            };
            let size =
                table_entry_size(table.encoding, bases.addr_size).ok_or(UnwindError::NoInfo)?;
            let mut probe = IndexProbe::default();
            let read = |idx| read_table_entry(mem, table, size, idx, &header_bases);
            // Neighbor probes and a shifted retry often share a CIE.
            let mut last_cie = None;
            let mut decode = |key, addr| {
                parse_fde_within(
                    mem,
                    addr,
                    records.clone(),
                    false,
                    Some(key),
                    bases,
                    &mut last_cie,
                )
            };
            let result = search_entries_within(
                table.count,
                ip,
                table.is_complete(),
                || Ok(Some(table.count)),
                read,
                |key, addr| {
                    let fde = decode(key, addr)?;
                    probe.observe(key, &fde);
                    covering(fde, ip)
                },
            );
            if probe.needs_retry(ip, &result) {
                probe.check_first(mem, table.count, read, records.clone(), bases)?;
                if let Some(shifted) = probe.shifted_ip(ip, bases.addr_size) {
                    if scan_range.is_none() {
                        let retry =
                            search_stale_index(table.count, ip, shifted, read, mem, records, bases);
                        return prefer_covering(result, retry);
                    }
                    // A local read can cost a syscall. Try the displaced
                    // predecessor before walking the section. A miss may
                    // mean the linker omitted a nearer record, so leave
                    // enclosing neighbors to the bounded section walk.
                    let retry = search_entries_within(
                        table.count,
                        shifted,
                        false,
                        || Ok(None),
                        read,
                        |key, addr| covering(decode(key, addr)?, ip),
                    );
                    return match retry {
                        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
                        Ok(_) => prefer_covering(result, retry),
                        Err(_) => prefer_covering(result, scan()),
                    };
                }
            }
            // DEVIATION(eh-frame-hdr-scan-fallback, LSB 5.0 §10.6.2): A
            // short count can leave a sorted index with a complete pair
            // unaccounted for. Only scan intact records for a missing or
            // suspect index. A key that disagrees with its FDE is also
            // evidence of a stale index, even when sorted and full.
            // Why: libunwind (commit f020b240) trusts those keys and
            // misses functions in some linked SwiftShader libraries.
            match result {
                // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): A compact
                // index may hide a wider FDE at the missed start. Verify an
                // enclosing match when the caller supplied record bounds.
                Ok(fde)
                    if scan_range.is_some()
                        && probe.first_start.is_some_and(|s| fde.start_ip < s) =>
                {
                    UnwindError::NoInfo
                }
                Ok(fde) => return Ok(fde),
                Err(UnwindError::NoInfo)
                    if probe.displacement.is_none()
                        && table.count != 0
                        && table.declared_count == table.capacity =>
                {
                    return Err(UnwindError::NoInfo);
                }
                // The accessor asked for the walk to end, not for recovery.
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(error) => error,
            }
        } else {
            UnwindError::NoInfo
        };
        if scan_range.is_none() {
            return Err(table_error);
        }
        // Keep a concrete index error if recovery fails. An index miss
        // alone must not hide a malformed or unreadable record.
        match scan() {
            Err(e) if e != UnwindError::StopUnwind && table_error != UnwindError::NoInfo => {
                Err(table_error)
            }
            result => result,
        }
    }
}

/// Read the DWARF initial length header (DWARF 5 §7.4) of a record that must end at or
/// before `limit` (`u64::MAX` when the extent of the surrounding section is unknown).
///
/// Returns `(record_end, is_dwarf64)`. Returns `Err(UnwindError::NoInfo)` on a zero terminator
/// and `Err(UnwindError::BadFrame)` if the length field or the record crosses `limit`.
fn read_initial_length<M: MemoryAccess + ?Sized>(
    mem: &M,
    addr: &mut u64,
    limit: u64,
) -> Result<(u64, bool), UnwindError> {
    let field_end = |at: u64, size: u64| match at.checked_add(size) {
        Some(end) if end <= limit => Ok(end),
        _ => Err(UnwindError::BadFrame),
    };
    let len_end = field_end(*addr, 4)?;
    let len32 = mem.read_u32(*addr)?;
    *addr = len_end;
    if len32 == 0 {
        return Err(UnwindError::NoInfo);
    }
    let (len, is_dwarf64) = if len32 == DWARF64_LENGTH_SENTINEL {
        let len_end = field_end(*addr, 8)?;
        let len64 = mem.read_u64(*addr)?;
        *addr = len_end;
        (len64, true)
    } else if len32 >= 0xffff_fff0 {
        // DWARF 5 §7.2.2 reserves the remaining initial lengths.
        return Err(UnwindError::BadFrame);
    } else {
        (u64::from(len32), false)
    };
    Ok((field_end(*addr, len)?, is_dwarf64))
}

/// LSB Core 5.0 §§10.6.1.1–2: extended lengths leave both CIE fields
/// four bytes wide in .eh_frame. Only DWARF64 .debug_frame widens them
/// (DWARF 5 §§6.4.1 and 7.4). None identifies a CIE, Some an FDE.
fn read_cie_reference<M: MemoryAccess + ?Sized>(
    mem: &M,
    cur: &mut u64,
    end: u64,
    debug: bool,
    extended: bool,
) -> Result<Option<u64>, UnwindError> {
    let wide = debug && extended;
    let next = cur
        .checked_add(if wide { 8 } else { 4 })
        .filter(|&next| next <= end)
        .ok_or(UnwindError::BadFrame)?;
    let (value, sentinel) = if wide {
        (mem.read_u64(*cur)?, DEBUG_FRAME_CIE_ID_64)
    } else {
        (
            u64::from(mem.read_u32(*cur)?),
            if debug { DEBUG_FRAME_CIE_ID_32 } else { 0 },
        )
    };
    *cur = next;
    Ok((value != sentinel).then_some(value))
}

/// Parse a CIE starting at `cie_addr` (DWARF 5 §6.4.1, LSB Core 5.0 §10.6.1).
pub fn parse_cie<M: MemoryAccess + ?Sized>(
    mem: &M,
    cie_addr: u64,
    is_debug_frame: bool,
    bases: &PointerBases,
) -> Result<CieInfo, UnwindError> {
    parse_cie_within(mem, cie_addr, u64::MAX, is_debug_frame, bases).map(|cie| cie.info)
}

#[derive(Copy, Clone)]
struct ParsedCie {
    info: CieInfo,
    // Preserve the distinction between an omitted R and an explicit
    // absolute encoding. Both normally decode as DW_EH_PE_absptr.
    implicit_encoding: bool,
}

/// Parse a CIE at `cie_addr` whose record must end at or before `limit`, so that a corrupt
/// length cannot make the parser read beyond the bytes known to hold call frame information.
fn parse_cie_within<M: MemoryAccess + ?Sized>(
    mem: &M,
    cie_addr: u64,
    limit: u64,
    is_debug_frame: bool,
    bases: &PointerBases,
) -> Result<ParsedCie, UnwindError> {
    let mut cur = cie_addr;
    let (cie_end, is_dwarf64) = read_initial_length(mem, &mut cur, limit)?;

    if read_cie_reference(mem, &mut cur, cie_end, is_debug_frame, is_dwarf64)?.is_some() {
        return Err(UnwindError::BadFrame);
    }

    if cur >= cie_end {
        return Err(UnwindError::BadFrame);
    }
    let version = mem.read_u8(cur)?;
    cur += 1;

    // LSB Core 5.0 §10.6.1.1 uses 1 and DWARF 3 §6.4.1 uses 3.
    // DWARF 5 §7.24 retains DWARF 4's CIE version 4.
    if !matches!(version, 1 | 3 | 4) {
        return Err(UnwindError::BadVersion);
    }

    // Read NUL-terminated augmentation string.
    let mut aug_buf = [0u8; MAX_AUGMENTATION_LEN];
    let mut aug_len = 0usize;
    loop {
        if cur >= cie_end {
            return Err(UnwindError::BadFrame);
        }
        let b = mem.read_u8(cur)?;
        cur += 1;
        if b == 0 {
            break;
        }
        if aug_len >= MAX_AUGMENTATION_LEN {
            return Err(UnwindError::BadFrame);
        }
        aug_buf[aug_len] = b;
        aug_len += 1;
    }
    let aug = &aug_buf[..aug_len];

    // Legacy GCC "eh" augmentation carries a pointer-sized field before alignment factors.
    if aug.starts_with(b"eh") {
        if !matches!(bases.addr_size, 4 | 8) {
            return Err(UnwindError::BadVersion);
        }
        cur = cur
            .checked_add(u64::from(bases.addr_size))
            .ok_or(UnwindError::BadFrame)?;
        if cur > cie_end {
            return Err(UnwindError::BadFrame);
        }
    }

    let mut addr_size = bases.addr_size;
    let mut segment_size = 0u8;
    if version >= 4 {
        if cur.checked_add(2).ok_or(UnwindError::BadFrame)? > cie_end {
            return Err(UnwindError::BadFrame);
        }
        addr_size = mem.read_u8(cur)?;
        segment_size = mem.read_u8(cur + 1)?;
        cur += 2;
        if !matches!(addr_size, 4 | 8) {
            return Err(UnwindError::BadVersion);
        }
    }

    let code_align_factor = read_uleb128(mem, &mut cur, Some(cie_end))?;
    let data_align_factor = read_sleb128(mem, &mut cur, Some(cie_end))?;

    // DWARF 2 / .eh_frame v1 encodes return_address_register as ubyte; DWARF 3+ uses ULEB128.
    let return_addr_reg = if version == 1 {
        if cur >= cie_end {
            return Err(UnwindError::BadFrame);
        }
        let r = u64::from(mem.read_u8(cur)?);
        cur += 1;
        r
    } else {
        read_uleb128(mem, &mut cur, Some(cie_end))?
    };

    let mut cie_bases = *bases;
    cie_bases.addr_size = addr_size;

    let has_z = aug.first() == Some(&b'z');
    let mut fde_encoding = DW_EH_PE_ABSPTR;
    let mut lsda_encoding = DW_EH_PE_OMIT;
    let mut handler = 0u64;
    let mut is_signal_frame = false;
    let mut is_b_key_frame = false;

    // DEVIATION(sized-cie-augmentation, LSB 5.0 §10.6.1.1): Use the declared 'z' length
    // to bound the CIE augmentation fields and locate the first CFI instruction. The
    // pinned libunwind starts CFI where it stopped parsing the augmentation, so unknown
    // sized payload bytes can be interpreted as instructions and change the unwind row.
    // Why: libunwind's CIE parser reads the length without applying it to the instruction
    // start (commit 46b7b819).
    if has_z {
        let aug_data_len = read_uleb128(mem, &mut cur, Some(cie_end))?;
        let aug_data_end = cur.checked_add(aug_data_len).ok_or(UnwindError::BadFrame)?;
        if aug_data_end > cie_end {
            return Err(UnwindError::BadFrame);
        }

        for &ch in &aug[1..] {
            match ch {
                b'R' => {
                    if cur >= aug_data_end {
                        return Err(UnwindError::BadFrame);
                    }
                    fde_encoding = mem.read_u8(cur)?;
                    cur += 1;
                }
                b'L' => {
                    if cur >= aug_data_end {
                        return Err(UnwindError::BadFrame);
                    }
                    lsda_encoding = mem.read_u8(cur)?;
                    cur += 1;
                }
                b'P' => {
                    if cur >= aug_data_end {
                        return Err(UnwindError::BadFrame);
                    }
                    let pers_enc = mem.read_u8(cur)?;
                    cur += 1;
                    handler = read_encoded_pointer(
                        mem,
                        &mut cur,
                        Some(aug_data_end),
                        pers_enc,
                        &cie_bases,
                    )?
                    .unwrap_or(0);
                }
                b'S' => {
                    is_signal_frame = true;
                }
                b'B' => {
                    is_b_key_frame = true;
                }
                // AADWARF64 §4.3: MTE stack tagging and PAuth_LR signing.
                // Neither has augmentation data or changes how a row unwinds.
                b'G' | b'N' => {}
                _ => {
                    // Forward-compatible: unknown augmentation characters terminate parsing;
                    // the 'z' length skips any remaining augmentation payload bytes.
                    break;
                }
            }
        }
        cur = aug_data_end;
    } else {
        // DEVIATION(augmentation-without-z, DWARF 5 §6.4.1): Without a leading 'z' a CIE has
        // no augmentation data, and 'L', 'P' and 'R' may only appear after 'z' (LSB Core 5.0
        // §10.6.1.1.1), so only augmentation characters that carry no data can be understood:
        // 'S' (signal frame; GNU as emits a bare "S" `.debug_frame` CIE for `.cfi_signal_frame`)
        // and 'B', 'G' and 'N' (AADWARF64 §4.3). Anything else is an unexpected
        // augmentation, after which DWARF 5 §6.4.1 allows reading no further CIE fields, so
        // the CIE is rejected with UNW_EINVAL, as libunwind rejects unknown characters.
        // libunwind instead reads 'L', 'P' and 'R' arguments after the return address column
        // even without 'z', and for 'S' reads a 16-bit ABI/tag pair from the start of every
        // FDE's instructions, skipping the first 4 bytes of the CFA program of a `.debug_frame`
        // signal frame. Interop impact: such signal frames unwind correctly here; CIEs with
        // 'L', 'P' or 'R' but no 'z', which no known producer emits, get no unwind info.
        // Why: libunwind has read the 'L', 'P' and 'R' arguments regardless of 'z' since its
        // initial revision (commit 32f3a1e5), and added the ABI/tag pair together with 'S'
        // (commit 46b7b819) for `.eh_frame`, where the end of the 'z' augmentation data resets
        // the FDE instruction start, so the extra read went unnoticed there.
        let flags = aug.strip_prefix(b"eh").unwrap_or(aug);
        for &ch in flags {
            match ch {
                b'S' => is_signal_frame = true,
                b'B' => is_b_key_frame = true,
                b'G' | b'N' => {}
                _ => return Err(UnwindError::Invalid),
            }
        }
    }

    let info = CieInfo {
        version,
        addr_size,
        segment_size,
        code_align_factor,
        data_align_factor,
        return_addr_reg,
        has_z_augmentation: has_z,
        is_signal_frame,
        is_b_key_frame,
        fde_encoding,
        lsda_encoding,
        handler,
        initial_insns_start: cur,
        initial_insns_end: cie_end,
    };
    Ok(ParsedCie {
        info,
        implicit_encoding: matches!(aug, b"" | b"zPL"),
    })
}

/// Parse an FDE at `fde_addr` together with its referenced CIE (LSB Core 5.0 §10.6.1, DWARF 5 §6.4.1).
///
/// For `.debug_frame`, `debug_frame` gives the extent of the section, which must contain the FDE
/// and its CIE; for `.eh_frame` it is `None`.
pub fn parse_fde<M: MemoryAccess + ?Sized>(
    mem: &M,
    fde_addr: u64,
    debug_frame: Option<DebugFrameSection>,
    bases: &PointerBases,
) -> Result<FdeInfo, UnwindError> {
    let bounds = match debug_frame {
        Some(section) => section.start..section.end()?,
        None => 0..u64::MAX,
    };
    parse_fde_within(
        mem,
        fde_addr,
        bounds,
        debug_frame.is_some(),
        None,
        bases,
        &mut None,
    )
}

/// The last CIE a walk parsed, with its address. The FDEs of one input section
/// usually share a CIE, so a walk need not decode it again for each of them.
type LastCie = Option<(u64, ParsedCie)>;

// Bound the record bytes, leaving indirect pointer targets (such as a
// personality slot in the GOT) in the caller's address space.
fn parse_fde_within<M: MemoryAccess + ?Sized>(
    mem: &M,
    fde_addr: u64,
    bounds: core::ops::Range<u64>,
    is_debug_frame: bool,
    index_key: Option<u64>,
    bases: &PointerBases,
    last_cie: &mut LastCie,
) -> Result<FdeInfo, UnwindError> {
    if !bounds.contains(&fde_addr) {
        return Err(UnwindError::BadFrame);
    }
    let mut cur = fde_addr;
    let (fde_end, is_dwarf64) = read_initial_length(mem, &mut cur, bounds.end)?;
    let cie_ptr_addr = cur;
    let cie_ptr = read_cie_reference(mem, &mut cur, fde_end, is_debug_frame, is_dwarf64)?
        .ok_or(UnwindError::NoInfo)?;

    let (cie_addr, cie_limit) = if is_debug_frame {
        // DWARF 5 §6.4.1. A .debug_frame CIE pointer is a section offset.
        if cie_ptr >= bounds.end - bounds.start {
            return Err(UnwindError::BadFrame);
        }
        (bounds.start + cie_ptr, bounds.end)
    } else {
        // LSB Core 5.0 §10.6.1.2: the CIE Pointer is subtracted from the address of the field
        // itself, so the CIE precedes this FDE and, as records do not overlap, ends before it.
        let cie_addr = cie_ptr_addr
            .checked_sub(cie_ptr)
            .filter(|addr| (bounds.start..fde_addr).contains(addr))
            .ok_or(UnwindError::BadFrame)?;
        (cie_addr, fde_addr)
    };

    let parsed = match *last_cie {
        // The record must still end before the limit for this FDE.
        Some((addr, cie)) if addr == cie_addr && cie.info.initial_insns_end <= cie_limit => cie,
        _ => {
            let cie = parse_cie_within(mem, cie_addr, cie_limit, is_debug_frame, bases)?;
            *last_cie = Some((cie_addr, cie));
            cie
        }
    };

    let cie = parsed.info;
    let mut fde_bases = *bases;
    fde_bases.addr_size = cie.addr_size;

    // Skip optional segment selector if present (DWARF 4/5 §6.4.1).
    if cie.segment_size != 0 {
        cur = cur
            .checked_add(u64::from(cie.segment_size))
            .ok_or(UnwindError::BadFrame)?;
        if cur > fde_end {
            return Err(UnwindError::BadFrame);
        }
    }

    let place = cur;
    let initial_location =
        read_encoded_pointer(mem, &mut cur, Some(fde_end), cie.fde_encoding, &fde_bases)?
            .ok_or(UnwindError::BadFrame)?;
    let mut start_ip = initial_location;
    // DEVIATION(loongarch64-implicit-pcrel, LSB 5.0 §10.6.1.2): Some
    // LoongArch64 objects store a signed PC-relative displacement with
    // no R augmentation. Only relocate when the index independently
    // gives exactly that address and the CIE matches the producer.
    // Why: libunwind (commit 80cf9885) treats the field as absolute
    // and misses these functions in WeChat. Keep the unindexed decode
    // and the original CFI coordinate system intact.
    if let Some(key) = index_key
        && key != initial_location
        && initial_location != 0
        && parsed.implicit_encoding
        // DWARF 3 §6.4.1 and LoongArch DWARF ABI, "CIE". These
        // producers use code and data alignment factors 1 and -4.
        && cie.version == 3 && cie.addr_size == 8
        && cie.return_addr_reg == 1 && cie.code_align_factor == 1 && cie.data_align_factor == -4
        && place.checked_add_signed(initial_location as i64) == Some(key)
        && cie.initial_insns_end - cie.initial_insns_start >= 3
    {
        // DWARF 5 §6.4.2.2, DW_CFA_def_cfa r3, 0.
        let mut cfa = [0; 3];
        match mem.read_bytes(cie.initial_insns_start, &mut cfa) {
            Ok(()) if cfa == [0x0c, 3, 0] => start_ip = key,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => {}
        }
    }

    // Address range uses only the value format nibble (no pcrel/datarel/indirect, LSB Core 5.0 §10.6.1).
    let range_enc = cie.fde_encoding & DW_EH_PE_FORMAT_MASK;
    let addr_range = read_encoded_scalar(mem, &mut cur, Some(fde_end), range_enc, cie.addr_size)?
        .ok_or(UnwindError::BadFrame)?;
    let end_ip = start_ip
        .checked_add(addr_range)
        .filter(|&end| end <= crate::address_mask(cie.addr_size).saturating_add(1))
        .ok_or(UnwindError::BadFrame)?;

    fde_bases.func_base = Some(start_ip);

    let mut lsda = 0u64;
    // DEVIATION(augmentation-without-z, DWARF 5 §6.4.1): An FDE has augmentation data, such
    // as an 'S' ABI/tag pair, only when its CIE's augmentation starts with 'z'; otherwise the
    // instructions follow address_range.
    if cie.has_z_augmentation {
        let fde_aug_len = read_uleb128(mem, &mut cur, Some(fde_end))?;
        let fde_aug_end = cur.checked_add(fde_aug_len).ok_or(UnwindError::BadFrame)?;
        if fde_aug_end > fde_end {
            return Err(UnwindError::BadFrame);
        }
        if cie.lsda_encoding != DW_EH_PE_OMIT && cur < fde_aug_end {
            lsda = read_encoded_pointer(
                mem,
                &mut cur,
                Some(fde_aug_end),
                cie.lsda_encoding,
                &fde_bases,
            )?
            .unwrap_or(0);
        }
        cur = fde_aug_end;
    }

    Ok(FdeInfo {
        fde_addr,
        start_ip,
        end_ip,
        initial_location,
        expression_bias: 0,
        lsda,
        cie,
        insns_start: cur,
        insns_end: fde_end,
    })
}

/// Linearly scan a `.eh_frame` or `.debug_frame` section for the FDE covering `ip`
/// (DWARF 5 §6.4.1, LSB Core 5.0 §10.6.1).
///
/// Overlapping FDEs resolve to the greatest covering start, then to the first
/// record in section order. A malformed later record does not discard a match.
///
/// - For `.debug_frame`, pass `is_debug_frame = true` and `ip_load_offset` equal to the
///   containing ELF object's runtime load bias (`runtime_addr - elf_vaddr`), since
///   `.debug_frame` FDEs store link-time virtual addresses.
/// - For `.eh_frame`, pass `is_debug_frame = false` and `ip_load_offset = 0`.
pub fn scan_section_for_fde<M: MemoryAccess + ?Sized>(
    mem: &M,
    section_start: u64,
    section_len: u64,
    is_debug_frame: bool,
    ip_load_offset: u64,
    bases: &PointerBases,
    ip: u64,
) -> Result<FdeInfo, UnwindError> {
    let mut found: Option<FdeInfo> = None;
    let walked = visit_section_fdes(
        mem,
        section_start,
        section_len,
        is_debug_frame,
        ip_load_offset,
        bases,
        |fde| {
            // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): Read on for a
            // nested FDE with a greater start. An exact start is final.
            if (fde.start_ip..fde.end_ip).contains(&ip)
                && found.is_none_or(|best| fde.start_ip > best.start_ip)
            {
                found = Some(fde);
            }
            found.is_none_or(|best| best.start_ip != ip)
        },
    );
    // Reads past the first match are optional, so no error there discards it.
    found.ok_or_else(|| walked.err().unwrap_or(UnwindError::NoInfo))
}

/// Skip whole blocks of zero padding from `cur`. Zero-filled sections can be
/// large, and four bytes at a time would make them slow to reject.
fn skip_zero_blocks<M: MemoryAccess + ?Sized>(
    mem: &M,
    mut cur: u64,
    end: u64,
) -> Result<u64, UnwindError> {
    let mut block = [0u8; 64];
    while end - cur >= block.len() as u64 {
        match mem.read_bytes(cur, &mut block) {
            Ok(()) if block == [0; 64] => cur += block.len() as u64,
            Ok(()) => break,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(_) => break,
        }
    }
    Ok(cur)
}

/// Visit each decodable FDE in section order (DWARF 5 §6.4.1).
/// Returning false stops the walk.
pub fn visit_section_fdes<M: MemoryAccess + ?Sized>(
    mem: &M,
    section_start: u64,
    section_len: u64,
    is_debug_frame: bool,
    ip_load_offset: u64,
    bases: &PointerBases,
    mut visit: impl FnMut(FdeInfo) -> bool,
) -> Result<(), UnwindError> {
    let section_end = section_start
        .checked_add(section_len)
        .ok_or(UnwindError::BadFrame)?;
    let mut cur = section_start;
    let mut last_cie = None;
    // Every pass consumes at least the four-byte length, so the section size
    // bounds the walk. Stopping at a record count would hide later FDEs.
    while cur < section_end {
        let rec_start = cur;
        let mut hdr_cur = cur;
        let (rec_end, is_dwarf64) = match read_initial_length(mem, &mut hdr_cur, section_end) {
            Ok((end, is_dwarf64)) if end > hdr_cur => (end, is_dwarf64),
            Err(UnwindError::NoInfo) => {
                // Zero-length terminator ends `.eh_frame` (LSB Core 5.0 §10.6.1);
                // in `.debug_frame` skip 4-byte zero padding if bytes remain.
                if is_debug_frame {
                    cur = skip_zero_blocks(mem, hdr_cur, section_end)?;
                    continue;
                }
                break;
            }
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            // As in libunwind (commit 10cd681a), a `.debug_frame` record that does not fit
            // in the section ends the search.
            _ if is_debug_frame => break,
            Ok(_) => return Err(UnwindError::BadFrame),
            Err(e) => return Err(e),
        };

        match read_cie_reference(mem, &mut hdr_cur, rec_end, is_debug_frame, is_dwarf64) {
            Ok(Some(_)) => {
                let mut fde = match parse_fde_within(
                    mem,
                    rec_start,
                    section_start..section_end,
                    is_debug_frame,
                    None,
                    bases,
                    &mut last_cie,
                ) {
                    Ok(fde) => fde,
                    Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                    // As in libunwind (commit 10cd681a), skip a `.debug_frame` FDE that cannot be
                    // parsed, such as one whose CIE pointer leaves the section.
                    Err(_) if is_debug_frame => {
                        cur = rec_end;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if is_debug_frame {
                    fde.expression_bias = ip_load_offset;
                }
                if ip_load_offset != 0 {
                    // DWARF 5 §6.4.1 and System V gABI Ch. 5, Base Address.
                    // Relocate at the same width used to decode this FDE, preserving
                    // an exclusive end_ip == 2^32 on 32-bit images.
                    let mask = crate::address_mask(fde.cie.addr_size);
                    let range = fde.end_ip - fde.start_ip;
                    fde.start_ip = fde.start_ip.wrapping_add(ip_load_offset) & mask;
                    fde.end_ip = fde
                        .start_ip
                        .checked_add(range)
                        .filter(|&end| end <= mask.saturating_add(1))
                        .unwrap_or_else(|| fde.end_ip.wrapping_add(ip_load_offset) & mask);
                }
                if !visit(fde) {
                    return Ok(());
                }
            }
            Ok(None) => {}
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            // Skip a `.debug_frame` record shorter than its CIE reference, matching
            // the skip behavior for later malformed FDEs (commit 10cd681a).
            Err(_) if is_debug_frame => {
                cur = rec_end;
                continue;
            }
            Err(e) => return Err(e),
        }

        cur = rec_end;
    }

    Ok(())
}

#[cfg(test)]
mod index_tests;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::pe::{DW_EH_PE_PCREL, DW_EH_PE_SDATA4};
    use reunwind_core::SliceMemory;

    #[test]
    fn elf32_counts_and_ranges_keep_high_bits() {
        use crate::pe::{DW_EH_PE_UDATA8, DW_EH_PE_ULEB128};
        let bases = PointerBases {
            addr_size: 4,
            ..PointerBases::new_64(None)
        };
        let wide = 0x1_0000_0001_u64;
        for (enc, bytes, pc) in [
            (
                DW_EH_PE_UDATA8,
                &wide.to_le_bytes()[..],
                &[1, 0, 0, 0, 0, 0, 0, 0][..],
            ),
            (DW_EH_PE_ULEB128, &[0x81, 0x80, 0x80, 0x80, 0x10], &[1]),
        ] {
            // LSB Core 5.0 §10.6.2. The one complete pair is searched. It
            // is all zero, so the record it names is the header itself.
            let mut hdr = [0; 24];
            hdr[..8].copy_from_slice(&[1, 0, enc, 0, 0, 1, 0, 0]);
            hdr[8..8 + bytes.len()].copy_from_slice(bytes);
            let mem = SliceMemory::new(0, &hdr);
            let parsed = parse_eh_frame_hdr(&mem, 0, (16 + bytes.len()) as u64, &bases).unwrap();
            let table = parsed.table.unwrap();
            assert_eq!((table.declared_count, table.count), (wide, 1));
            assert_eq!(
                parsed.find_fde(&mem, None, &bases, 1),
                Err(UnwindError::BadFrame)
            );
            // LSB Core 5.0 §10.6.1.2. The same scalar as an FDE length
            // cannot be truncated to a one-byte range.
            let mut frame = [0; 48];
            frame[..28].copy_from_slice(&[
                16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 8, 1, enc, 0, 0, 0, 24, 0, 0,
                0, 24, 0, 0, 0,
            ]);
            frame[28..28 + pc.len()].copy_from_slice(pc);
            let at = 28 + pc.len();
            frame[at..at + bytes.len()].copy_from_slice(bytes);
            assert_eq!(
                parse_fde(&SliceMemory::new(0, &frame), 20, None, &bases),
                Err(UnwindError::BadFrame)
            );
            frame[at..at + bytes.len()].fill(0);
            frame[at] = 1;
            assert_eq!(
                parse_fde(&SliceMemory::new(0, &frame), 20, None, &bases)
                    .unwrap()
                    .end_ip,
                2
            );
        }
    }

    #[test]
    fn signed_counts_and_ranges_reject_negative_values() {
        use crate::pe::{DW_EH_PE_SLEB128, DW_EH_PE_UDATA4};
        let bases = PointerBases::new_64(None);
        for (enc, negative, width) in [
            (DW_EH_PE_SDATA4, &[0xff; 4][..], 4),
            (DW_EH_PE_SLEB128, &[0x7f][..], 1),
        ] {
            // LSB Core 5.0 §10.6.2. A negative count is invalid even
            // when the table has room for a complete entry.
            let mut hdr = [0; 32];
            hdr[..8].copy_from_slice(&[1, DW_EH_PE_UDATA4, enc, DW_EH_PE_SDATA4, 1, 0, 0, 0]);
            hdr[8..8 + width].copy_from_slice(negative);
            assert_eq!(
                parse_eh_frame_hdr(&SliceMemory::new(0, &hdr), 0, hdr.len() as u64, &bases),
                Err(UnwindError::BadFrame)
            );

            // LSB Core 5.0 §10.6.1.2. A zero PC isolates the negative
            // range check from overflow when adding it to a nonzero PC.
            let mut frame = [0; 48];
            frame[..28].copy_from_slice(&[
                16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, enc, 0, 0, 0, 24, 0, 0,
                0, 24, 0, 0, 0,
            ]);
            frame[28 + width..28 + 2 * width].copy_from_slice(negative);
            let parse = |bytes: &[u8]| parse_fde(&SliceMemory::new(0, bytes), 20, None, &bases);
            assert_eq!(parse(&frame), Err(UnwindError::BadFrame));
            frame[28 + width..28 + 2 * width].fill(0);
            frame[28 + width] = 1;
            assert_eq!(parse(&frame).unwrap().end_ip, 1);
        }
    }

    #[test]
    fn extended_record_lengths_and_cie_reference_widths_are_independent() {
        // LSB Core 5.0 §§10.6.1.1–2 and DWARF 5 §6.4.1. A v1 CIE
        // without augmentation and an FDE with two absolute addresses.
        fn length(out: &mut [u8], extended: bool, len: u8) -> usize {
            if extended {
                out[..4].fill(0xff);
                out[4] = len;
                12
            } else {
                out[0] = len;
                4
            }
        }
        for (debug, cie64, fde64) in [
            (false, true, false),
            (false, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let mut buf = [0; 80];
            let width = if debug { 8 } else { 4 };
            let id = length(&mut buf, cie64, width as u8 + 8);
            if debug {
                buf[id..id + width].fill(0xff);
            }
            buf[id + width..id + width + 5].copy_from_slice(&[1, 0, 1, 0x78, 16]);
            let fde = id + width + 8;
            let ptr = fde + length(&mut buf[fde..], fde64, width as u8 + 16);
            if !debug {
                buf[ptr] = ptr as u8;
            }
            let start = ptr + width;
            buf[start + 1] = 0x11;
            buf[start + 8] = 0x40;
            let size = (start + 16) as u64;
            let mem = SliceMemory::new(0, &buf);
            let bases = PointerBases::new_64(None);
            let found = scan_section_for_fde(&mem, 0, size, debug, 0, &bases, 0x1101).unwrap();
            assert_eq!(
                (found.fde_addr, found.start_ip, found.end_ip),
                (fde as u64, 0x1100, 0x1140)
            );
            assert!(scan_section_for_fde(&mem, 0, size - 1, debug, 0, &bases, 0x1101).is_err());
        }
    }

    // One CIE (absolute eight-byte pointers) and an FDE per range.
    fn section_with(ranges: &[(u64, u64)]) -> std::vec::Vec<u8> {
        let mut out = std::vec![13, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0];
        for (start, len) in ranges {
            let pointer = out.len() as u32 + 4;
            out.extend(21u32.to_le_bytes());
            out.extend(pointer.to_le_bytes());
            out.extend(start.to_le_bytes());
            out.extend(len.to_le_bytes());
            out.push(0);
        }
        out
    }

    #[test]
    fn displaced_records_are_bounded_by_the_index() {
        // eh-frame-hdr-scan-fallback, overlapping-fdes. The first
        // record is not indexed. The fifth record is truncated.
        // List equal starts in reverse order, then an enclosing range.
        let mut bytes = section_with(&[
            (0x1042, 4),
            (0x1000, 0x100),
            (0x1040, 8),
            (0x1040, 7),
            (0x2000, 8),
        ]);
        bytes.pop();
        let mem = SliceMemory::new(0, &bytes);
        let bases = PointerBases::new_64(None);
        let lookup = |ip, error| {
            search_stale_index(
                6,
                ip,
                0,
                |i| match i {
                    0 => Ok((1, 42)),
                    1 => Ok((2, 117)),
                    2 => Ok((3, 92)),
                    3 => Ok((4, 67)),
                    4 => Ok((5, 42)),
                    5 => Err(error),
                    _ => panic!("read past the index"),
                },
                &mem,
                0..bytes.len() as u64,
                &bases,
            )
        };
        let best = lookup(0x1043, UnwindError::BadFrame).unwrap();
        assert_eq!((best.start_ip, best.fde_addr), (0x1040, 67));
        assert_eq!(
            lookup(0x1048, UnwindError::BadFrame).unwrap().start_ip,
            0x1000
        );
        assert_eq!(
            lookup(0x1100, UnwindError::BadFrame),
            Err(UnwindError::NoInfo)
        );
        assert_eq!(
            lookup(0x1043, UnwindError::StopUnwind),
            Err(UnwindError::StopUnwind)
        );
    }

    #[test]
    fn large_stale_indexes_only_retry_the_binary_search() {
        use core::cell::Cell;
        let bytes = section_with(&[(0x1000, 8)]);
        let mem = SliceMemory::new(0, &bytes);
        let bases = PointerBases::new_64(None);
        for count in [MAX_STALE_SCAN + 1, u64::MAX] {
            for ip in [0x1007, 0x1008] {
                let reads = Cell::new(0);
                let result = search_stale_index(
                    count,
                    ip,
                    0x80,
                    |i| {
                        reads.set(reads.get() + 1);
                        assert!(reads.get() <= count.ilog2() + 7);
                        Ok((i, if i == 0x80 { 17 } else { 0 }))
                    },
                    &mem,
                    0..bytes.len() as u64,
                    &bases,
                );
                if ip < 0x1008 {
                    assert_eq!(result.unwrap().start_ip, 0x1000);
                } else {
                    assert_eq!(result, Err(UnwindError::NoInfo));
                }
            }
        }
    }

    #[test]
    fn overlapping_fdes_resolve_to_the_nearest_covering_start() {
        // overlapping-fdes. The shapes come from Chrome and Edge: a function
        // inside a jump table, a table that runs into the next function, and
        // an eight-byte table entry that shares a function's start.
        let ranges = [
            (0x1000, 0x100),
            (0x1040, 0x10),
            (0x1060, 0),
            (0x1070, 0x20),
            (0x1080, 8),
            (0x10f8, 0x40),
            (0x2000, 0x41),
            (0x2000, 8),
            (0x3000, 6),
            (0x3000, 0x88),
        ];
        let bytes = section_with(&ranges);
        let mem = SliceMemory::new(0, &bytes);
        let bases = PointerBases::new_64(None);
        let scan = |ip| scan_section_for_fde(&mem, 0, bytes.len() as u64, false, 0, &bases, ip);
        // Sorted, without the later record of an equal start, as LLD writes it.
        let index: std::vec::Vec<_> = (0..ranges.len())
            .filter(|&i| i == 0 || ranges[i - 1].0 != ranges[i].0)
            .map(|i| (ranges[i].0, 17 + 25 * i as u64))
            .collect();
        let search = |ip| {
            search_entries(
                index.len() as u64,
                ip,
                true,
                |i| Ok(index[i as usize]),
                |addr| {
                    let fde = parse_fde(&mem, addr, None, &bases)?;
                    covering(fde, ip)
                },
            )
        };
        for (ip, expected) in [
            (0x1000, Some(0)),
            (0x1040, Some(1)),
            (0x1050, Some(0)),
            (0x1060, Some(0)),
            (0x1084, Some(4)),
            (0x1088, Some(3)),
            (0x10f8, Some(5)),
            (0x1100, Some(5)),
            (0x1138, None),
            (0x2000, Some(6)),
            (0x2007, Some(6)),
            (0x2008, Some(6)),
            (0x3005, Some(8)),
        ] {
            let expected = expected
                .map(|i: u64| 17 + 25 * i)
                .ok_or(UnwindError::NoInfo);
            assert_eq!(scan(ip).map(|fde| fde.fde_addr), expected, "scan {ip:#x}");
            assert_eq!(
                search(ip).map(|fde| fde.fde_addr),
                expected,
                "index {ip:#x}"
            );
        }
        // The index search gives up after three earlier entries.
        assert_eq!(scan(0x10a0).unwrap().start_ip, 0x1000);
        assert_eq!(search(0x10a0), Err(UnwindError::NoInfo));
        // Only the section still has the record LLD drops from the index.
        assert_eq!(scan(0x3006).unwrap().end_ip, 0x3088);
        assert_eq!(search(0x3006), Err(UnwindError::NoInfo));

        // A malformed record after the match does not discard it.
        let mut bad = bytes.clone();
        bad.extend([3, 0, 0, 0, 1, 2, 3]);
        let mem = SliceMemory::new(0, &bad);
        let scan = |ip| scan_section_for_fde(&mem, 0, bad.len() as u64, false, 0, &bases, ip);
        assert_eq!(scan(0x1050).unwrap().start_ip, 0x1000);
        assert_eq!(scan(0x5000), Err(UnwindError::BadFrame));
    }

    #[test]
    fn a_dropped_record_prevents_an_enclosing_index_match() {
        // LLD keeps [0x3040, 0x3048) and drops [0x3040, 0x30c8).
        // LLD 21 leaves a spare slot and LLD 23 compacts the index.
        let ranges = [(0x3040, 8), (0x3040, 0x88), (0x3000, 0x1000)];
        let frames = section_with(&ranges);
        let image = |indexed: &[usize], slots: usize| {
            let size = 12 + 8 * slots;
            let mut out = std::vec![1, 0x1b, 3, 0x3b];
            out.extend((size as i32 - 4).to_le_bytes());
            out.extend((indexed.len() as u32).to_le_bytes());
            for &i in indexed {
                out.extend((ranges[i].0 as i32).to_le_bytes());
                out.extend((size as i32 + 17 + 25 * i as i32).to_le_bytes());
            }
            out.resize(size, 0);
            out.extend(&frames);
            (out, size as u64)
        };
        let bases = PointerBases::new_64(None);
        let find = |indexed: &[usize], slots, ip| {
            let (bytes, size) = image(indexed, slots);
            let mem = SliceMemory::new(0, &bytes);
            // A real section ends in a terminator. Bound this one exactly.
            let object = Some((0, bytes.len() as u64));
            let bounded = find_fde_in_eh_frame_hdr(&mem, 0, size, object, &bases, ip);
            let indexed = find_fde_in_eh_frame_hdr(&mem, 0, size, None, &bases, ip);
            (
                bounded.map(|fde| (fde.start_ip, fde.end_ip)),
                indexed.map(|fde| (fde.start_ip, fde.end_ip)),
            )
        };
        let missing = Err(UnwindError::NoInfo);
        assert_eq!(
            find(&[2, 0], 3, 0x3044),
            (Ok((0x3040, 0x3048)), Ok((0x3040, 0x3048)))
        );
        assert_eq!(find(&[2, 0], 3, 0x3050), (Ok((0x3040, 0x30c8)), missing));
        assert_eq!(find(&[2, 0], 3, 0x30c8), (Ok((0x3000, 0x4000)), missing));
        // With only the compact index, there is no evidence of the missing
        // record and no safe bound for a scan. With bounds, check the records.
        assert_eq!(
            find(&[2, 0], 2, 0x3050),
            (Ok((0x3040, 0x30c8)), Ok((0x3000, 0x4000)))
        );
        assert_eq!(
            find(&[2, 0], 2, 0x30c8),
            (Ok((0x3000, 0x4000)), Ok((0x3000, 0x4000)))
        );
        assert_eq!(
            find(&[2, 1], 2, 0x30c8),
            (Ok((0x3000, 0x4000)), Ok((0x3000, 0x4000)))
        );
    }

    #[test]
    fn a_late_stop_keeps_the_match_and_zero_runs_end_at_the_next_record() {
        struct StopAt<'a>(SliceMemory<'a>, u64);
        impl StopAt<'_> {
            fn check(&self, addr: u64) -> Result<(), UnwindError> {
                (addr < self.1).then_some(()).ok_or(UnwindError::StopUnwind)
            }
        }
        impl MemoryAccess for StopAt<'_> {
            fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
                self.check(addr).and_then(|()| self.0.read_u8(addr))
            }
            fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
                self.check(addr).and_then(|()| self.0.read_u16(addr))
            }
            fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
                self.check(addr).and_then(|()| self.0.read_u32(addr))
            }
            fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
                self.check(addr).and_then(|()| self.0.read_u64(addr))
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
                self.check(addr).and_then(|()| self.0.read_bytes(addr, buf))
            }
        }
        let bytes = section_with(&[(0x1000, 0x10), (0x2000, 0x10)]);
        let mem = StopAt(SliceMemory::new(0, &bytes), 17 + 25);
        let bases = PointerBases::new_64(None);
        let scan = |ip| scan_section_for_fde(&mem, 0, bytes.len() as u64, false, 0, &bases, ip);
        assert_eq!(scan(0x1004).unwrap().start_ip, 0x1000);
        assert_eq!(scan(0x2004), Err(UnwindError::StopUnwind));

        // Padding of any length in .debug_frame, including partial blocks.
        for words in [0, 1, 15, 16, 17, 40, 1000] {
            let mut buf = std::vec![0u8; words * 4];
            let mut records = [0u8; 48];
            debug_frame_v4_cie_and_fde(&mut records, words as u32 * 4, 0x1100);
            buf.extend(records);
            buf.extend(std::vec![0u8; words * 4]);
            let mem = SliceMemory::new(0, &buf);
            let fde =
                scan_section_for_fde(&mem, 0, buf.len() as u64, true, 0, &bases, 0x1120).unwrap();
            assert_eq!(fde.fde_addr, words as u64 * 4 + 20);
        }
    }

    #[test]
    fn a_walk_reuses_only_the_cie_an_fde_names() {
        use core::cell::Cell;
        // Two CIEs that differ in code alignment, referenced alternately.
        // Count the reads of the first one's version byte.
        struct Counting<'a>(SliceMemory<'a>, Cell<u32>);
        impl MemoryAccess for Counting<'_> {
            fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
                self.1.set(self.1.get() + u32::from(addr == 8));
                self.0.read_u8(addr)
            }
            fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
                self.0.read_u16(addr)
            }
            fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
                self.0.read_u32(addr)
            }
            fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
                self.0.read_u64(addr)
            }
            fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
                self.0.read_bytes(addr, buf)
            }
        }
        let cie = section_with(&[]);
        let mut bytes = [cie.clone(), cie.clone()].concat();
        bytes[cie.len() + 12] = 4;
        for (i, second) in [false, false, false, true, false, false]
            .into_iter()
            .enumerate()
        {
            let pointer = bytes.len() + 4 - if second { cie.len() } else { 0 };
            bytes.extend(21u32.to_le_bytes());
            bytes.extend((pointer as u32).to_le_bytes());
            bytes.extend((0x1000 + 16 * i as u64).to_le_bytes());
            bytes.extend(16u64.to_le_bytes());
            bytes.push(0);
        }
        let mem = Counting(SliceMemory::new(0, &bytes), Cell::new(0));
        let mut factors = std::vec::Vec::new();
        let bases = PointerBases::new_64(None);
        visit_section_fdes(&mem, 0, bytes.len() as u64, false, 0, &bases, |fde| {
            assert_eq!(Ok(fde), parse_fde(&mem.0, fde.fde_addr, None, &bases));
            factors.push(fde.cie.code_align_factor);
            true
        })
        .unwrap();
        assert_eq!(factors, [1, 1, 1, 4, 1, 1]);
        assert_eq!(mem.1.get(), 2, "once for each run of FDEs");
    }

    #[test]
    fn a_stop_from_a_neighbor_or_the_index_ends_the_lookup() {
        // The search reads 2, 3 and then the neighbors 0 and 1.
        for stop in 0..4 {
            let result = search_entries(
                4,
                45,
                true,
                |i| {
                    if i == stop {
                        Err(UnwindError::StopUnwind)
                    } else {
                        Ok((10 * (i + 1), i))
                    }
                },
                |_| Err::<(), _>(UnwindError::NoInfo),
            );
            assert_eq!(result, Err(UnwindError::StopUnwind), "entry {stop}");
        }
    }

    #[test]
    fn arm_augmentation_flags_do_not_hide_later_ones() {
        // AADWARF64 §4.3. Clang writes "zRN" and GNU as puts 'S' last.
        let bases = PointerBases::new_64(None);
        for (flags, signal, b_key) in [(b"zRNS", true, false), (b"zRBG", false, true)] {
            let mut bytes = std::vec![15, 0, 0, 0, 0, 0, 0, 0, 1];
            bytes.extend(flags);
            bytes.extend([0, 1, 0x78, 30, 1, 0]);
            let mem = SliceMemory::new(0, &bytes);
            let cie = parse_cie(&mem, 0, false, &bases).unwrap();
            assert_eq!((cie.is_signal_frame, cie.is_b_key_frame), (signal, b_key));
        }
        for (flags, signal, b_key) in [(b"N\0", false, false), (b"GS", true, false)] {
            let mut bytes = std::vec![0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 3];
            bytes.extend(flags.iter().take_while(|&&byte| byte != 0));
            bytes.extend([0, 1, 0x78, 30, 0]);
            bytes[0] = bytes.len() as u8 - 4;
            let mem = SliceMemory::new(0, &bytes);
            let cie = parse_cie(&mem, 0, true, &bases).unwrap();
            assert_eq!((cie.is_signal_frame, cie.is_b_key_frame), (signal, b_key));
        }
    }

    #[test]
    fn unreadable_enclosing_records_keep_the_original_miss() {
        let index = [(0x1000, 1), (0x1010, 2), (0x1020, 3)];
        for error in [
            UnwindError::BadFrame,
            UnwindError::Invalid,
            UnwindError::StopUnwind,
        ] {
            let result: Result<(), _> = search_entries(
                3,
                0x1030,
                true,
                |i| Ok(index[i as usize]),
                |addr| {
                    Err(if addr == 1 {
                        error
                    } else {
                        UnwindError::NoInfo
                    })
                },
            );
            let expected = if error == UnwindError::StopUnwind {
                error
            } else {
                UnwindError::NoInfo
            };
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "walks 25 MB")]
    fn the_last_of_a_million_records_is_found() {
        let ranges: std::vec::Vec<_> = (0..1_000_001).map(|i| (0x1000 + i * 16, 16)).collect();
        let bytes = section_with(&ranges);
        let fde = scan_section_for_fde(
            &SliceMemory::new(0, &bytes),
            0,
            bytes.len() as u64,
            false,
            0,
            &PointerBases::new_64(None),
            0x1000 + 1_000_000 * 16 + 5,
        )
        .unwrap();
        assert_eq!(fde.start_ip, 0x1000 + 1_000_000 * 16);
    }

    #[test]
    fn long_equal_starts_try_the_first_fde_in_logarithmic_reads() {
        use core::cell::Cell;
        // overlapping-fdes: a long function, eight or more empty records
        // at its start, and a distinct successor. The last duplicate can
        // also have a shorter, nonempty range of its own.
        for count in [11, 1 << 20, u64::MAX] {
            let find = |ip, complete, first| {
                let reads = Cell::new(0);
                search_entries(
                    count,
                    ip,
                    complete,
                    |i| {
                        assert!(i < count);
                        reads.set(reads.get() + 1);
                        assert!(reads.get() <= 2 * (count.ilog2() + 1) + 6);
                        let start = if i == 0 {
                            0x1000
                        } else if i == count - 1 {
                            0x3000
                        } else {
                            0x2000
                        };
                        Ok((start, i))
                    },
                    |i| {
                        if i == 1 {
                            return first;
                        }
                        if i == count - 2 && ip == 0x2000 {
                            return Ok(i);
                        }
                        Err(UnwindError::NoInfo)
                    },
                )
            };
            assert_eq!(find(0x2000, true, Ok(1)), Ok(count - 2));
            assert_eq!(find(0x20ff, true, Ok(1)), Ok(1));
            assert_eq!(find(0x20ff, false, Ok(1)), Err(UnwindError::NoInfo));
            for err in [
                UnwindError::NoInfo,
                UnwindError::BadFrame,
                UnwindError::StopUnwind,
            ] {
                let expected = if err == UnwindError::StopUnwind {
                    err
                } else {
                    UnwindError::NoInfo
                };
                assert_eq!(find(0x2100, true, Err(err)), Err(expected));
            }
        }
    }

    #[test]
    fn equal_key_retry_handles_a_short_run_and_a_failed_lower_bound_read() {
        // overlapping-fdes. Exactly one entry lies before the window
        // of equal keys. It might belong to another function.
        for (prefix, expected) in [
            (Ok((0x1000, 0)), UnwindError::NoInfo),
            (Err(UnwindError::BadFrame), UnwindError::NoInfo),
            (Err(UnwindError::StopUnwind), UnwindError::StopUnwind),
        ] {
            let result = search_entries(
                NEIGHBORS + 1,
                0x2001,
                true,
                |i| if i == 0 { prefix } else { Ok((0x2000, i)) },
                |i| {
                    assert_ne!(i, 0);
                    Err::<(), _>(UnwindError::NoInfo)
                },
            );
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    fn large_index_gaps_cost_binary_search_plus_bounded_probes() {
        use core::cell::Cell;
        // The remote count may come straight from the recording. A
        // synthetic reader keeps even a huge count cheap to exercise.
        for count in [1 << 20, u64::MAX] {
            let reads = Cell::new(0);
            let budget = count.ilog2() + 1 + 6;
            let result = search_entries(
                count,
                count / 2,
                true,
                |index| {
                    assert!(index < count);
                    reads.set(reads.get() + 1);
                    assert!(reads.get() <= budget);
                    Ok((index, index))
                },
                |_| Err::<(), _>(UnwindError::NoInfo),
            );
            assert_eq!(result, Err(UnwindError::NoInfo));
        }
    }

    #[test]
    fn entries_far_from_their_place_are_found() {
        const COUNT: u64 = 1000;
        for (a, b) in [(3, 900), (500, 501), (0, 999), (499, 20), (250, 750)] {
            let search = |ip| {
                search_entries(
                    COUNT,
                    ip,
                    true,
                    |i| {
                        let i = match i {
                            _ if i == a => b,
                            _ if i == b => a,
                            _ => i,
                        };
                        Ok((0x1000 + 16 * i, i))
                    },
                    // Each record leaves the second half of its slot uncovered.
                    |i| {
                        ((0x1000 + 16 * i)..(0x1008 + 16 * i))
                            .contains(&ip)
                            .then_some(i)
                            .ok_or(UnwindError::NoInfo)
                    },
                )
            };
            // Miri is too slow to look up every entry.
            let step = if cfg!(miri) { 101 } else { 1 };
            for i in (0..COUNT).step_by(step).chain([a, b]) {
                assert_eq!(search(0x1000 + 16 * i), Ok(i), "{a} {b}");
                assert_eq!(search(0x100c + 16 * i), Err(UnwindError::NoInfo));
            }
        }
    }

    #[test]
    fn remote_search_continues_past_a_short_count() {
        use core::cell::Cell;
        const COUNT: usize = 50;
        const HDR: u64 = 0x1000;
        const TABLE: u64 = HDR + 12;
        // .eh_frame comes right after the index, after unused slots, or before the header.
        for (spare, frame) in [
            (0, TABLE + 8 * COUNT as u64),
            (5, TABLE + 8 * (COUNT + 5) as u64),
            (0, HDR - 8 * COUNT as u64),
        ] {
            let mut bytes = std::vec![1, 0x1b, 3, 0x3b];
            bytes.extend((frame as i32 - (HDR as i32 + 4)).to_le_bytes());
            bytes.extend((COUNT as u32).to_le_bytes());
            for i in 0..COUNT as u32 {
                bytes.extend((0x10000 + 16 * i).to_le_bytes());
                bytes.extend(
                    (frame.wrapping_sub(HDR) as u32)
                        .wrapping_add(8 * i)
                        .to_le_bytes(),
                );
            }
            bytes.resize(bytes.len() + 8 * spare, 0);
            let search = |bytes: &[u8], count, ip| {
                let read_past = Cell::new(false);
                let result = search_remote_unwind_table(
                    &SliceMemory::new(HDR, bytes),
                    TABLE,
                    count,
                    HDR,
                    TableFormat::Sdata4Segbase,
                    ip,
                    8,
                    |addr| {
                        read_past.set(addr < frame);
                        let start = HDR + 0x10000 + 2 * addr.wrapping_sub(frame);
                        (start..start + 8)
                            .contains(&ip)
                            .then_some(addr)
                            .ok_or(UnwindError::NoInfo)
                    },
                );
                assert!(!read_past.get());
                result
            };
            for count in [0, 1, 20, 49, 50] {
                let indices: &[u64] = if cfg!(miri) {
                    &[0, 1, 19, 20, 21, 35, 48, 49]
                } else {
                    &[]
                };
                if cfg!(miri) {
                    for &i in indices {
                        let ip = HDR + 0x10000 + 16 * i;
                        assert_eq!(search(&bytes, count, ip), Ok(frame + 8 * i), "{count} {i}");
                        assert_eq!(search(&bytes, count, ip + 8), Err(UnwindError::NoInfo));
                    }
                } else {
                    for i in 0..COUNT as u64 {
                        let ip = HDR + 0x10000 + 16 * i;
                        assert_eq!(search(&bytes, count, ip), Ok(frame + 8 * i), "{count} {i}");
                        assert_eq!(search(&bytes, count, ip + 8), Err(UnwindError::NoInfo));
                    }
                }
            }
            // Without a header that describes the table, only the declared entries count.
            for (at, value) in [(0, 2), (3, 0x1b), (1, 0xff)] {
                let mut other = bytes.clone();
                other[at] = value;
                let ip = |i: u64| HDR + 0x10000 + 16 * i;
                assert_eq!(search(&other, 20, ip(19)), Ok(frame + 8 * 19));
                assert_eq!(search(&other, 20, ip(20)), Err(UnwindError::NoInfo));
            }
        }
    }

    #[test]
    fn optional_probe_errors_keep_the_best_predecessor_or_the_original_miss() {
        // eh-frame-hdr-scan-fallback: binary search reads 4, 2 and 3.
        // Entry 0 is misplaced and entry 1 is unreadable.
        for first in [0, 35] {
            let result = search_entries(
                8,
                35,
                true,
                |i| match i {
                    0 => Ok((first, first)),
                    1 => Err(UnwindError::Invalid),
                    _ => Ok((i * 10, i * 10)),
                },
                |addr| (addr == 35).then_some(addr).ok_or(UnwindError::NoInfo),
            );
            assert_eq!(
                result,
                if first == 35 {
                    Ok(35)
                } else {
                    Err(UnwindError::NoInfo)
                }
            );
        }
        // A failed required read is still an error.
        assert_eq!(
            search_entries(1, 0, true, |_| Err(UnwindError::Invalid), Ok),
            Err(UnwindError::Invalid)
        );
    }

    #[test]
    fn remote_table_offsets_wrap_at_the_target_width() {
        let mut table = [0; 8];
        table[..4].copy_from_slice(&0x200_i32.to_le_bytes());
        table[4..].copy_from_slice(&0x180_i32.to_le_bytes());
        let memory = SliceMemory::new(0x2000, &table);
        assert_eq!(
            search_unwind_table_sized(
                &memory,
                0x2000,
                1,
                0xffff_ff00,
                TableFormat::Sdata4Segbase,
                0x110,
                4,
            ),
            Ok(0x80)
        );
    }

    #[test]
    fn binary_search_sdata4_and_sdata8() {
        // segbase = 0x10000; 3 entries at start_ips 0x10100, 0x10200, 0x10400
        let mut table = [0u8; 24];
        let entries: [(i32, i32); 3] = [(0x100, 0x800), (0x200, 0x840), (0x400, 0x880)];
        for (i, (ip_off, fde_off)) in entries.iter().enumerate() {
            table[i * 8..i * 8 + 4].copy_from_slice(&ip_off.to_le_bytes());
            table[i * 8 + 4..i * 8 + 8].copy_from_slice(&fde_off.to_le_bytes());
        }

        let mem = SliceMemory::new(0x10010, &table);
        assert_eq!(
            search_unwind_table(
                &mem,
                0x10010,
                3,
                0x10000,
                TableFormat::Sdata4Segbase,
                0x100ff
            ),
            Err(UnwindError::NoInfo)
        );
        assert_eq!(
            search_unwind_table(
                &mem,
                0x10010,
                3,
                0x10000,
                TableFormat::Sdata4Segbase,
                0x10100
            ),
            Ok(0x10800)
        );
        assert_eq!(
            search_unwind_table(
                &mem,
                0x10010,
                3,
                0x10000,
                TableFormat::Sdata4Segbase,
                0x10250
            ),
            Ok(0x10840)
        );
        assert_eq!(
            search_unwind_table(
                &mem,
                0x10010,
                3,
                0x10000,
                TableFormat::Sdata4Segbase,
                0x10999
            ),
            Ok(0x10880)
        );

        // sdata8 table
        let mut table64 = [0u8; 32];
        table64[0..8].copy_from_slice(&0x1000i64.to_le_bytes());
        table64[8..16].copy_from_slice(&0x2000i64.to_le_bytes());
        table64[16..24].copy_from_slice(&0x5000i64.to_le_bytes());
        table64[24..32].copy_from_slice(&0x2100i64.to_le_bytes());
        let mem64 = SliceMemory::new(0x20000, &table64);
        assert_eq!(
            search_unwind_table(
                &mem64,
                0x20000,
                2,
                0x20000,
                TableFormat::Sdata8Segbase,
                0x24fff
            ),
            Ok(0x22000)
        );
        assert_eq!(
            search_unwind_table(
                &mem64,
                0x20000,
                2,
                0x20000,
                TableFormat::Sdata8Segbase,
                0x25000
            ),
            Ok(0x22100)
        );
    }

    #[test]
    fn parse_eh_frame_cie_and_fde_with_zrs() {
        // Construct a minimal .eh_frame at 0x30000:
        // CIE at 0x30000 (length = 16 -> ends at 0x30014):
        //   [0..4]   length = 16
        //   [4..8]   cie_id = 0
        //   [8]      version = 1
        //   [9..13]  augmentation = "zRS\0"
        //   [13]     code_align = 1
        //   [14]     data_align = -8 (0x78)
        //   [15]     ret_addr_reg = 16
        //   [16]     aug_len = 1
        //   [17]     fde_encoding = DW_EH_PE_pcrel | DW_EH_PE_sdata4 (0x1b)
        //   [18..20] initial_insns = [0x0c, 0x07] (dummy 2 bytes)
        // FDE at 0x30014 (length = 16 -> ends at 0x30028):
        //   [20..24] length = 16
        //   [24..28] cie_ptr = 0x30018 - 0x30000 = 24
        //   [28..32] initial_location (pcrel sdata4 at 0x3001c): -0x1000 -> 0x2f01c
        //   [32..36] address_range (sdata4): 0x40 -> end_ip = 0x2f05c
        //   [36]     fde_aug_len = 0
        //   [37..40] fde_insns = [0x00, 0x00, 0x00]
        let mut buf = [0u8; 40];
        buf[0..4].copy_from_slice(&16u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0u32.to_le_bytes());
        buf[8] = 1;
        buf[9..13].copy_from_slice(b"zRS\0");
        buf[13] = 1;
        buf[14] = 0x78; // -8 in SLEB128
        buf[15] = 16;
        buf[16] = 1;
        buf[17] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
        buf[18] = 0x0c;
        buf[19] = 0x07;

        buf[20..24].copy_from_slice(&16u32.to_le_bytes());
        buf[24..28].copy_from_slice(&24u32.to_le_bytes());
        buf[28..32].copy_from_slice(&(-0x1000i32).to_le_bytes());
        buf[32..36].copy_from_slice(&0x40i32.to_le_bytes());
        buf[36] = 0;

        let mem = SliceMemory::new(0x30000, &buf);
        let bases = PointerBases::new_64(Some(0x30000));
        let fde = parse_fde(&mem, 0x30014, None, &bases).unwrap();

        assert_eq!(fde.start_ip, 0x2f01c);
        assert_eq!(fde.end_ip, 0x2f05c);
        assert!(fde.cie.is_signal_frame);
        assert_eq!(fde.cie.code_align_factor, 1);
        assert_eq!(fde.cie.data_align_factor, -8);
        assert_eq!(fde.cie.return_addr_reg, 16);
        assert_eq!(fde.cie.initial_insns_start, 0x30012);
        assert_eq!(fde.cie.initial_insns_end, 0x30014);
        assert_eq!(fde.insns_start, 0x30025);
        assert_eq!(fde.insns_end, 0x30028);
    }

    #[test]
    fn reads_s390x_linker_eh_frame() {
        // Clang's s390x assembler and GNU ld -Ttext=0x1000 --eh-frame-hdr.
        // stmg %r14,%r15,112(%r15); aghi %r15,-160; lmg %r14,%r15,272(%r15); br %r14.
        // readelf -wf reports CFA r15+320 and saved r14 at CFA-48 after the aghi.
        let bytes = [
            0, 0, 0, 0x14, 0, 0, 0, 0, 1, 0x7a, 0x52, 0, 1, 0x78, 14, 1, 0x1b, 0x0c, 15, 0xa0, 1,
            0, 0, 0, 0, 0, 0, 0x1c, 0, 0, 0, 0x1c, 0xff, 0xff, 0xff, 0xb8, 0, 0, 0, 0x12, 0, 0x46,
            0x8e, 6, 0x8f, 5, 0x44, 0x0e, 0xc0, 2, 0x46, 0xce, 0xcf, 0x0e, 0xa0, 1,
        ];
        let mem = SliceMemory::with_byte_order(0x1028, &bytes, reunwind_core::ByteOrder::Big);
        let bases = PointerBases::new_64(None);
        let fde = parse_fde(&mem, 0x1040, None, &bases).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x1000, 0x1012));
        assert_eq!(fde.cie.return_addr_reg, 14);
        let row = crate::evaluate_cfi(&mem, &fde, 0x100a, &bases).unwrap();
        assert_eq!(
            row.cfa,
            crate::CfaRule::RegisterOffset {
                reg: 15,
                offset: 320
            }
        );
        assert_eq!(row.reg_rule(14), crate::RegRule::Offset(-48));
    }

    /// A `.debug_frame` CIE as GNU as emits it for `.cfi_signal_frame` with
    /// `.cfi_sections .debug_frame`: augmentation `aug` and no augmentation data.
    #[test]
    fn reserved_initial_lengths_are_invalid_even_without_section_bounds() {
        let (mut bytes, _) = debug_frame_cie_with_augmentation(b"");
        for length in 0xffff_fff0u32..0xffff_ffff {
            bytes[..4].copy_from_slice(&length.to_le_bytes());
            let mem = SliceMemory::new(0, &bytes);
            assert!(matches!(
                parse_cie(&mem, 0, true, &PointerBases::new_64(None)),
                Err(UnwindError::BadFrame)
            ));
        }
    }

    #[test]
    fn dwarf_five_uses_cie_version_four() {
        let mut bytes = [12, 0, 0, 0, 255, 255, 255, 255, 4, 0, 8, 0, 1, 120, 30, 0];
        let parse = |data: &[u8]| {
            parse_cie(
                &SliceMemory::new(0, data),
                0,
                true,
                &PointerBases::new_64(None),
            )
        };
        assert_eq!(parse(&bytes).unwrap().version, 4);
        bytes[8] = 5;
        assert!(matches!(parse(&bytes), Err(UnwindError::BadVersion)));
    }

    fn debug_frame_cie_with_augmentation(aug: &[u8]) -> ([u8; 32], u64) {
        // CIE_id, version 1, aug, code_align 1, data_align -8, return address column 16,
        // then DW_CFA_def_cfa r7 8; DW_CFA_offset r16 1.
        let mut body = [0u8; 28];
        let mut n = 0;
        for &b in [0xff, 0xff, 0xff, 0xff, 1]
            .iter()
            .chain(aug)
            .chain(&[0, 1, 0x78, 0x10, 0x0c, 0x07, 0x08, 0x90, 0x01])
        {
            body[n] = b;
            n += 1;
        }
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&(n as u32).to_le_bytes());
        buf[4..4 + n].copy_from_slice(&body[..n]);
        (buf, 4 + n as u64)
    }

    /// Asserts deviation `augmentation-without-z`: no ABI/tag pair is read for 'S'.
    #[test]
    fn debug_frame_signal_augmentation_without_z() {
        let (buf, end) = debug_frame_cie_with_augmentation(b"S");
        let mem = SliceMemory::new(0x50000, &buf);
        let cie = parse_cie(&mem, 0x50000, true, &PointerBases::new_64(None)).unwrap();
        assert!(cie.is_signal_frame);
        assert!(!cie.has_z_augmentation);
        assert_eq!(cie.return_addr_reg, 16);
        // Instructions start right after the return address column: no augmentation data.
        assert_eq!(cie.initial_insns_start, 0x50000 + 4 + 4 + 1 + 2 + 3);
        assert_eq!(cie.initial_insns_end, 0x50000 + end);
        assert_eq!(mem.read_u8(cie.initial_insns_start), Ok(0x0c));
    }

    /// Asserts deviation `sized-cie-augmentation`: the CFI starts after unknown payload bytes.
    #[test]
    fn sized_cie_augmentation_bounds_fields_and_skips_unknown_payload() {
        // LSB Core 5.0 §10.6.1.1: version 1 CIE with 'zRX', a two-byte augmentation
        // body (R = absptr and an unknown X byte), then DW_CFA_def_cfa r7 8.
        let mut bytes = [
            18, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', b'X', 0, 1, 0x78, 16, 2, 0, 0xff, 0x0c, 7, 8,
        ];
        let bases = PointerBases::new_64(None);
        let cie = parse_cie(&SliceMemory::new(0x5000, &bytes), 0x5000, false, &bases).unwrap();
        assert_eq!(cie.initial_insns_start, 0x5000 + 19);
        assert_eq!(cie.initial_insns_end, 0x5000 + bytes.len() as u64);

        bytes[16] = 0; // The declared payload no longer has room for the known R field.
        assert_eq!(
            parse_cie(&SliceMemory::new(0x5000, &bytes), 0x5000, false, &bases),
            Err(UnwindError::BadFrame)
        );
    }

    /// Asserts deviation `augmentation-without-z`: 'L', 'P' and 'R' need 'z'.
    #[test]
    fn unknown_augmentation_without_z_is_rejected() {
        // Without 'z' there is no augmentation data length to skip what is not understood
        // (DWARF 5 §6.4.1), and 'R', 'L' and 'P' require 'z' (LSB Core 5.0 §10.6.1.1.1).
        for aug in [&b"X"[..], b"R", b"SL", b"P"] {
            let (buf, _) = debug_frame_cie_with_augmentation(aug);
            let mem = SliceMemory::new(0x50000, &buf);
            assert_eq!(
                parse_cie(&mem, 0x50000, true, &PointerBases::new_64(None)),
                Err(UnwindError::Invalid),
                "augmentation {aug:?}"
            );
        }
        let (buf, _) = debug_frame_cie_with_augmentation(b"B");
        let mem = SliceMemory::new(0x50000, &buf);
        let cie = parse_cie(&mem, 0x50000, true, &PointerBases::new_64(None)).unwrap();
        assert!(cie.is_b_key_frame && !cie.is_signal_frame);
    }

    /// A DWARF 4 `.debug_frame` CIE (20 bytes at offset 0) followed by an FDE (28 bytes at
    /// offset 20) for `[start, start + 0x50)` whose CIE_pointer is `cie_ptr`.
    fn debug_frame_v4_cie_and_fde(buf: &mut [u8], cie_ptr: u32, start: u64) {
        buf[0..4].copy_from_slice(&16u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        buf[8] = 4; // version
        buf[9] = 0; // augmentation ""
        buf[10] = 8; // address_size
        buf[11] = 0; // segment_selector_size
        buf[12] = 1; // code_alignment_factor
        buf[13] = 0x78; // data_alignment_factor -8
        buf[14] = 16; // return_address_register
        buf[15..20].fill(0); // DW_CFA_nop
        buf[20..24].copy_from_slice(&24u32.to_le_bytes());
        buf[24..28].copy_from_slice(&cie_ptr.to_le_bytes());
        buf[28..36].copy_from_slice(&start.to_le_bytes());
        buf[36..44].copy_from_slice(&0x50u64.to_le_bytes());
        buf[44..48].fill(0);
    }

    #[test]
    fn debug_frame_cie_pointer_must_stay_in_the_section() {
        // The section is the first 48 bytes; a well-formed CIE follows it at offset 48, where
        // a CIE_pointer of 48 would find it if it were not bounded to the section.
        let mut buf = [0u8; 68];
        debug_frame_v4_cie_and_fde(&mut buf, 0, 0x1100);
        let cie = buf[0..20].to_vec();
        buf[48..68].copy_from_slice(&cie);
        let mem = SliceMemory::new(0x40000, &buf);
        let bases = PointerBases::new_64(None);
        let section = Some(DebugFrameSection {
            start: 0x40000,
            len: 48,
        });
        assert!(parse_fde(&mem, 0x40014, section, &bases).is_ok());

        for cie_ptr in [48u32, 0xffff_fff0] {
            buf[24..28].copy_from_slice(&cie_ptr.to_le_bytes());
            let mem = SliceMemory::new(0x40000, &buf);
            assert_eq!(
                parse_fde(&mem, 0x40014, section, &bases),
                Err(UnwindError::BadFrame),
                "CIE_pointer {cie_ptr:#x}"
            );
        }

        // An FDE outside the section, or one whose length runs past its end, is rejected too.
        let section = Some(DebugFrameSection {
            start: 0x40000,
            len: 40,
        });
        buf[24..28].copy_from_slice(&0u32.to_le_bytes());
        let mem = SliceMemory::new(0x40000, &buf);
        assert_eq!(
            parse_fde(&mem, 0x40014, section, &bases),
            Err(UnwindError::BadFrame)
        );
        let section = Some(DebugFrameSection {
            start: 0x40018,
            len: 48,
        });
        assert_eq!(
            parse_fde(&mem, 0x40014, section, &bases),
            Err(UnwindError::BadFrame)
        );
    }

    #[test]
    fn scan_debug_frame_skips_fde_with_corrupt_cie_pointer() {
        // CIE, an FDE for [0x1100, 0x1150) with a corrupt CIE_pointer, then a good FDE for the
        // same range; the bad FDE is skipped as libunwind skips it.
        let mut buf = [0u8; 76];
        debug_frame_v4_cie_and_fde(&mut buf, 0xffff_fff0, 0x1100);
        let good = {
            let mut tmp = [0u8; 48];
            debug_frame_v4_cie_and_fde(&mut tmp, 0, 0x1100);
            tmp
        };
        buf[48..76].copy_from_slice(&good[20..48]);
        let mem = SliceMemory::new(0x40000, &buf);
        let bases = PointerBases::new_64(None);
        let fde = scan_section_for_fde(&mem, 0x40000, 76, true, 0, &bases, 0x1120).unwrap();
        assert_eq!(fde.fde_addr, 0x40030);

        // With only the corrupt FDE there is no unwind info, rather than an error.
        assert_eq!(
            scan_section_for_fde(&mem, 0x40000, 48, true, 0, &bases, 0x1120),
            Err(UnwindError::NoInfo)
        );
        // A record running past the end of the section ends the search.
        assert_eq!(
            scan_section_for_fde(&mem, 0x40000, 70, true, 0, &bases, 0x1120),
            Err(UnwindError::NoInfo)
        );
    }

    #[test]
    fn eh_frame_cie_must_end_before_the_fde() {
        // .eh_frame: CIE (20 bytes) then FDE whose CIE Pointer is 4, which would make the FDE
        // its own CIE; and one whose CIE runs into the FDE.
        let mut buf = [0u8; 48];
        buf[0..4].copy_from_slice(&16u32.to_le_bytes());
        buf[8] = 1;
        buf[9] = 0;
        buf[10] = 1;
        buf[11] = 0x78;
        buf[12] = 16;
        buf[20..24].copy_from_slice(&24u32.to_le_bytes());
        buf[24..28].copy_from_slice(&24u32.to_le_bytes());
        buf[28..36].copy_from_slice(&0x2000u64.to_le_bytes());
        buf[36..44].copy_from_slice(&0x40u64.to_le_bytes());
        let mem = SliceMemory::new(0x60000, &buf);
        let bases = PointerBases::new_64(None);
        assert!(parse_fde(&mem, 0x60014, None, &bases).is_ok());

        buf[24..28].copy_from_slice(&4u32.to_le_bytes());
        let mem = SliceMemory::new(0x60000, &buf);
        assert_eq!(
            parse_fde(&mem, 0x60014, None, &bases),
            Err(UnwindError::BadFrame)
        );

        buf[24..28].copy_from_slice(&24u32.to_le_bytes());
        buf[0..4].copy_from_slice(&17u32.to_le_bytes());
        let mem = SliceMemory::new(0x60000, &buf);
        assert_eq!(
            parse_fde(&mem, 0x60014, None, &bases),
            Err(UnwindError::BadFrame)
        );
    }

    #[test]
    fn elf32_debug_frame_moves_both_endpoints_at_target_width() {
        // DWARF 5 §6.4.1. v1 CIE, absolute [0x1000, 0x1010) FDE.
        let bytes = [
            12, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 1, 0x7c, 8, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0,
            0, 0, 0x10, 0, 0, 16, 0, 0, 0,
        ];
        let base = 0x1_0000_0000;
        let mem = SliceMemory::new(base, &bytes);
        let bases = PointerBases {
            addr_size: 4,
            ..PointerBases::new_64(None)
        };
        for (bias, start) in [(0xffff_ff00, 0xf00), (0xf700_0000, 0xf700_1000)] {
            let find =
                |ip| scan_section_for_fde(&mem, base, bytes.len() as u64, true, bias, &bases, ip);
            let fde = find(start + 15).unwrap();
            assert_eq!(
                (fde.start_ip, fde.end_ip, fde.initial_location),
                (start, start + 16, 0x1000)
            );
            assert_eq!(fde.fde_addr, base + 16);
            assert_eq!(find(start + 16), Err(UnwindError::NoInfo));
        }
    }

    #[test]
    fn scan_debug_frame_section_v4_with_load_offset() {
        // Construct a synthetic DWARF 4 `.debug_frame` section at 0x40000:
        // CIE (length = 16 -> total 20 bytes, 0..20):
        //   [0..4]   length = 16
        //   [4..8]   CIE_id = 0xffff_ffff
        //   [8]      version = 4
        //   [9]      augmentation = "" (NUL)
        //   [10]     address_size = 8
        //   [11]     segment_size = 0
        //   [12]     code_align = 1
        //   [13]     data_align = -8 (0x78)
        //   [14]     ret_addr_reg = 16
        //   [15..20] initial_insns (NOPs)
        // FDE (length = 24 -> total 28 bytes, 20..48):
        //   [20..24] length = 24
        //   [24..28] CIE_pointer = 0 (offset from section_start)
        //   [28..36] initial_location = 0x1100 (link-time vaddr)
        //   [36..44] address_range = 0x50
        //   [44..48] FDE insns (NOPs)
        let mut buf = [0u8; 48];
        buf[0..4].copy_from_slice(&16u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        buf[8] = 4;
        buf[9] = 0;
        buf[10] = 8;
        buf[11] = 0;
        buf[12] = 1;
        buf[13] = 0x78;
        buf[14] = 16;

        buf[20..24].copy_from_slice(&24u32.to_le_bytes());
        buf[24..28].copy_from_slice(&0u32.to_le_bytes());
        buf[28..36].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[36..44].copy_from_slice(&0x50u64.to_le_bytes());

        let mem = SliceMemory::new(0x40000, &buf);
        let bases = PointerBases::new_64(None);
        let load_bias = 0x5555_0000_0000u64;

        let find = |bases: &PointerBases, ip| {
            scan_section_for_fde(&mem, 0x40000, buf.len() as u64, true, load_bias, bases, ip)
        };
        let ip = load_bias + 0x1120;
        let fde = find(&bases, ip).expect("should find FDE in .debug_frame");
        assert_eq!(fde.fde_addr, 0x40014);
        assert_eq!(fde.start_ip, load_bias + 0x1100);
        assert_eq!(fde.end_ip, load_bias + 0x1150);
        assert_eq!(fde.cie.version, 4);
        assert_eq!(fde.cie.return_addr_reg, 16);

        // DWARF 5 §6.4.1. The CIE's explicit address size overrides
        // the reader's default for relocation as well as decoding.
        let narrow = PointerBases {
            addr_size: 4,
            ..bases
        };
        assert_eq!(find(&narrow, ip), Ok(fde));
        assert_eq!(find(&bases, load_bias + 0x1200), Err(UnwindError::NoInfo));
    }

    #[test]
    fn undeclared_search_ignores_lld_zero_padding_above_base_and_probe_errors() {
        use crate::pe::{DW_EH_PE_DATAREL, DW_EH_PE_UDATA4};
        // Build an `.eh_frame_hdr` at HDR = 0x2000 with space for 6 entries (48 bytes) before
        // `.eh_frame` at 0x203c:
        // - slot 0 (declared): start = 0x1000 (< HDR), fde = 0x203c
        // - slot 1 (undeclared): start = 0x2200 (> HDR), fde = 0x2050
        // - slots 2..6: LLD zero-padded `(0, 0)` which decode to `(HDR, HDR)`.
        const HDR: u64 = 0x2000;
        const TABLE: u64 = HDR + 12;
        const EH_FRAME: u64 = TABLE + 6 * 8;
        let mut buf = [0u8; 12 + 6 * 8];
        buf[0] = 1; // version
        buf[1] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
        buf[2] = DW_EH_PE_UDATA4;
        buf[3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
        let eh_rel = (EH_FRAME - (HDR + 4)) as i32;
        buf[4..8].copy_from_slice(&eh_rel.to_le_bytes());
        buf[8..12].copy_from_slice(&1u32.to_le_bytes()); // short declared count = 1
        // Slot 0: start = 0x1000, fde = EH_FRAME.
        buf[12..16].copy_from_slice(&((0x1000i64 - HDR as i64) as i32).to_le_bytes());
        buf[16..20].copy_from_slice(&((EH_FRAME as i64 - HDR as i64) as i32).to_le_bytes());
        // Slot 1 (undeclared): start = 0x2200 (> HDR), fde = EH_FRAME + 0x14.
        buf[20..24].copy_from_slice(&((0x2200i64 - HDR as i64) as i32).to_le_bytes());
        buf[24..28]
            .copy_from_slice(&(((EH_FRAME + 0x14) as i64 - HDR as i64) as i32).to_le_bytes());
        // Slots 2..6 remain all-zero LLD padding.

        let mem = SliceMemory::new(HDR, &buf);
        let found = search_remote_unwind_table(
            &mem,
            TABLE,
            1,
            HDR,
            TableFormat::Sdata4Segbase,
            0x2210,
            8,
            |fde| {
                assert_ne!(fde, HDR, "zero padding must never reach resolve");
                if fde == EH_FRAME + 0x14 {
                    Ok(fde)
                } else {
                    Err(UnwindError::NoInfo)
                }
            },
        );
        assert_eq!(found, Ok(EH_FRAME + 0x14));

        // Oversized entry_count (7 > 6 mapped slots): binary search probes slots 3, 1, 0
        // (all > 0x0800) and misses with NoInfo, then undeclared search probes slot 6
        // (unmapped) and must preserve NoInfo instead of turning it into Invalid.
        let oversized = search_remote_unwind_table(
            &mem,
            TABLE,
            7,
            HDR,
            TableFormat::Sdata4Segbase,
            0x0800,
            8,
            Ok,
        );
        assert_eq!(oversized, Err(UnwindError::NoInfo));

        // Short count 0 with readable 12-byte header and unreadable table entries must yield NoInfo.
        let header_only = SliceMemory::new(HDR, &buf[..12]);
        let missing = search_remote_unwind_table(
            &header_only,
            TABLE,
            0,
            HDR,
            TableFormat::Sdata4Segbase,
            0x2210,
            8,
            Ok,
        );
        assert_eq!(missing, Err(UnwindError::NoInfo));
    }

    #[test]
    fn stop_unwind_propagates_through_hdr_recovery_and_debug_frame_scans() {
        use crate::pe::{DW_EH_PE_DATAREL, DW_EH_PE_UDATA4};

        struct StopAt<'a> {
            inner: SliceMemory<'a>,
            stop_from: u64,
        }
        impl MemoryAccess for StopAt<'_> {
            fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
                if addr >= self.stop_from {
                    return Err(UnwindError::StopUnwind);
                }
                self.inner.read_u8(addr)
            }
            fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
                if addr >= self.stop_from {
                    return Err(UnwindError::StopUnwind);
                }
                self.inner.read_u16(addr)
            }
            fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
                if addr >= self.stop_from {
                    return Err(UnwindError::StopUnwind);
                }
                self.inner.read_u32(addr)
            }
            fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
                if addr >= self.stop_from {
                    return Err(UnwindError::StopUnwind);
                }
                self.inner.read_u64(addr)
            }
        }

        // 1. EhFrameHdr::find_fde: index fails with BadFrame (corrupt FDE target), then
        // fallback scan_section_for_fde hits StopUnwind and must not be masked by table_error.
        const HDR: u64 = 0x3000;
        const EH: u64 = HDR + 20;
        let mut hdr_buf = [0u8; 40];
        hdr_buf[0] = 1;
        hdr_buf[1] = DW_EH_PE_PCREL | DW_EH_PE_SDATA4;
        hdr_buf[2] = DW_EH_PE_UDATA4;
        hdr_buf[3] = DW_EH_PE_DATAREL | DW_EH_PE_SDATA4;
        hdr_buf[4..8].copy_from_slice(&((EH - (HDR + 4)) as i32).to_le_bytes());
        hdr_buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        // Table entry 0 points at an invalid FDE offset (before EH) -> index lookup fails with BadFrame.
        hdr_buf[12..16].copy_from_slice(&((0x1000i64 - HDR as i64) as i32).to_le_bytes());
        hdr_buf[16..20].copy_from_slice(&(-16i32).to_le_bytes());
        let bases = PointerBases::new_64(Some(HDR));
        let hdr = parse_eh_frame_hdr(&SliceMemory::new(HDR, &hdr_buf), HDR, EH, &bases).unwrap();
        let stop_on_eh = StopAt {
            inner: SliceMemory::new(HDR, &hdr_buf),
            stop_from: EH,
        };
        assert_eq!(
            hdr.find_fde(&stop_on_eh, Some((EH, HDR + 40)), &bases, 0x1000),
            Err(UnwindError::StopUnwind)
        );

        // 2. visit_section_fdes in .debug_frame: StopUnwind during skip_zero_blocks.
        let zeros = [0u8; 128];
        let stop_zeros = StopAt {
            inner: SliceMemory::new(0x5000, &zeros),
            stop_from: 0x5010,
        };
        assert_eq!(
            visit_section_fdes(&stop_zeros, 0x5000, 128, true, 0, &bases, |_| true),
            Err(UnwindError::StopUnwind)
        );

        // 3. visit_section_fdes in .debug_frame: StopUnwind inside parse_fde_within.
        let mut df = [0u8; 48];
        df[0..4].copy_from_slice(&16u32.to_le_bytes());
        df[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        df[8..15].copy_from_slice(&[4, 0, 8, 0, 1, 0x78, 16]);
        df[20..24].copy_from_slice(&24u32.to_le_bytes());
        df[24..28].copy_from_slice(&0u32.to_le_bytes());
        df[28..36].copy_from_slice(&0x1100u64.to_le_bytes());
        df[36..44].copy_from_slice(&0x50u64.to_le_bytes());
        let stop_fde = StopAt {
            inner: SliceMemory::new(0x6000, &df),
            // Let initial length + CIE reference at 0x6014..0x601c succeed, then stop during FDE body.
            stop_from: 0x601c,
        };
        assert_eq!(
            visit_section_fdes(&stop_fde, 0x6000, 48, true, 0, &bases, |_| true),
            Err(UnwindError::StopUnwind)
        );

        // 4. visit_section_fdes in .debug_frame: StopUnwind during read_cie_reference.
        let stop_cie_ref = StopAt {
            inner: SliceMemory::new(0x6000, &df),
            stop_from: 0x6018,
        };
        assert_eq!(
            visit_section_fdes(&stop_cie_ref, 0x6000, 48, true, 0, &bases, |_| true),
            Err(UnwindError::StopUnwind)
        );
    }

    #[test]
    fn fde_end_ip_allows_exact_32bit_limit_and_rejects_overflow() {
        use crate::pe::DW_EH_PE_UDATA4;

        // .debug_frame CIE (version 4, addr_size = 4, udata4 FDE encoding).
        let mut df = std::vec::Vec::new();
        df.extend_from_slice(&12u32.to_le_bytes()); // CIE length
        df.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // CIE ID
        df.extend_from_slice(&[4, 0, 4, 0, 1, 0x78, 14, 0]); // v4, "", addr=4, seg=0, caf=1, daf=-8, ra=14, nop

        let fde_at = df.len() as u64;
        df.extend_from_slice(&12u32.to_le_bytes()); // FDE length
        df.extend_from_slice(&0u32.to_le_bytes()); // CIE pointer -> 0
        df.extend_from_slice(&0xffff_0000u32.to_le_bytes()); // initial_location
        df.extend_from_slice(&0x1_0000u32.to_le_bytes()); // range -> end_ip == 0x1_0000_0000

        let bases32 = PointerBases {
            addr_size: 4,
            ..PointerBases::new_64(None)
        };
        let mem = SliceMemory::new(0x1000, &df);
        let fde = scan_section_for_fde(
            &mem,
            0x1000,
            df.len() as u64,
            true,
            0,
            &bases32,
            0xffff_ffff,
        )
        .unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0xffff_0000, 0x1_0000_0000));

        // Relocation reaching exactly 2^32 preserves exclusive end_ip == 0x1_0000_0000.
        let mut df_rel = df[..fde_at as usize].to_vec();
        df_rel.extend_from_slice(&12u32.to_le_bytes());
        df_rel.extend_from_slice(&0u32.to_le_bytes());
        df_rel.extend_from_slice(&0x1000u32.to_le_bytes());
        df_rel.extend_from_slice(&0x1000u32.to_le_bytes());
        let mem_rel = SliceMemory::new(0x1000, &df_rel);
        let relocated = scan_section_for_fde(
            &mem_rel,
            0x1000,
            df_rel.len() as u64,
            true,
            0xffff_e000,
            &bases32,
            0xffff_ffff,
        )
        .unwrap();
        assert_eq!(
            (relocated.start_ip, relocated.end_ip),
            (0xffff_f000, 0x1_0000_0000)
        );

        // 32-bit FDE exceeding 2^32 by 1 is rejected.
        let mut df_over = df.clone();
        df_over[fde_at as usize + 12..fde_at as usize + 16]
            .copy_from_slice(&0x1_0001u32.to_le_bytes());
        let mem_over = SliceMemory::new(0x1000, &df_over);
        let mut last_cie = None;
        assert_eq!(
            parse_fde_within(
                &mem_over,
                0x1000 + fde_at,
                0x1000..0x1000 + df_over.len() as u64,
                true,
                None,
                &bases32,
                &mut last_cie,
            ),
            Err(UnwindError::BadFrame)
        );

        // 64-bit FDE overflowing u64::MAX is still rejected.
        let mut eh64 = std::vec::Vec::new();
        eh64.extend_from_slice(&16u32.to_le_bytes()); // CIE length
        eh64.extend_from_slice(&0u32.to_le_bytes()); // CIE ID = 0 (.eh_frame)
        eh64.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, DW_EH_PE_UDATA4, 0, 0, 0]);
        let eh_fde_at = eh64.len();
        eh64.extend_from_slice(&20u32.to_le_bytes());
        eh64.extend_from_slice(&((eh_fde_at + 4) as u32).to_le_bytes());
        eh64.extend_from_slice(&(u64::MAX - 0xf).to_le_bytes());
        eh64.extend_from_slice(&0x10u64.to_le_bytes());
        // Switch CIE R encoding to udata8 (0x04) so 64-bit initial_location and range are read.
        eh64[16] = 0x04;
        let bases64 = PointerBases::new_64(None);
        let mem64 = SliceMemory::new(0x2000, &eh64);
        let mut last_cie = None;
        assert_eq!(
            parse_fde_within(
                &mem64,
                0x2000 + eh_fde_at as u64,
                0x2000..0x2000 + eh64.len() as u64,
                false,
                None,
                &bases64,
                &mut last_cie,
            ),
            Err(UnwindError::BadFrame)
        );
    }

    #[test]
    fn debug_frame_scan_skips_short_cie_reference_records() {
        let mut df = std::vec::Vec::new();
        // Valid CIE at offset 0 (length 12, DWARF32, addr_size = 8).
        df.extend_from_slice(&12u32.to_le_bytes());
        df.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        df.extend_from_slice(&[4, 0, 8, 0, 1, 0x78, 16, 0]);
        // Short DWARF32 record (length 2 < 4-byte CIE reference).
        df.extend_from_slice(&2u32.to_le_bytes());
        df.extend_from_slice(&[0, 0]);
        // Short DWARF64 record (length 4 < 8-byte CIE reference).
        df.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        df.extend_from_slice(&4u64.to_le_bytes());
        df.extend_from_slice(&[0; 4]);
        // Valid FDE referencing CIE at offset 0 covering [0x4000, 0x4040).
        df.extend_from_slice(&20u32.to_le_bytes());
        df.extend_from_slice(&0u32.to_le_bytes());
        df.extend_from_slice(&0x4000u64.to_le_bytes());
        df.extend_from_slice(&0x40u64.to_le_bytes());

        let bases = PointerBases::new_64(None);
        let mem = SliceMemory::new(0x1000, &df);
        let fde =
            scan_section_for_fde(&mem, 0x1000, df.len() as u64, true, 0, &bases, 0x4010).unwrap();
        assert_eq!((fde.start_ip, fde.end_ip), (0x4000, 0x4040));

        // In .eh_frame, a short record still returns BadFrame.
        let mut eh = std::vec::Vec::new();
        eh.extend_from_slice(&2u32.to_le_bytes());
        eh.extend_from_slice(&[0, 0]);
        let eh_mem = SliceMemory::new(0x1000, &eh);
        assert_eq!(
            visit_section_fdes(&eh_mem, 0x1000, eh.len() as u64, false, 0, &bases, |_| true),
            Err(UnwindError::BadFrame)
        );
    }
}
