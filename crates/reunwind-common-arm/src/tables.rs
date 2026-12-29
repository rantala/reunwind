// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! C ABI lookup of Arm ELF32 DWARF and EHABI tables.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::Ordering;

use crate::{
    CURSOR_WORDS, UnwAddrSpacePtr, UnwDynInfo, UnwElfDynInfo, UnwFpreg, UnwProcInfo,
    UnwTdepProcInfo, UnwWord,
};
use reunwind_arch_arm::ehabi::IndexTable;
use reunwind_cabi_common::addr_space::AccessorMemory;
use reunwind_cabi_common::dwarf::UNW_PI_FLAG_SIGNAL_FRAME;
use reunwind_cabi_common::dwarf32;
use reunwind_core::{
    MemoryAccess, SliceMemory, UnwDynInfoFormat, UnwDynInfoUnion, UnwDynRemoteTableInfo,
    UnwindError,
};
use reunwind_dwarf::{FdeInfo, PointerBases, TableFormat, parse_fde, search_remote_unwind_table};
use reunwind_elf::Elf32File;
use reunwind_os::maps::MappedElf;

use super::{METHOD_DWARF, METHOD_EXIDX};

/// Target memory accessed through the Arm C callback table.
pub type TargetMemory = AccessorMemory<CURSOR_WORDS, UnwWord, UnwFpreg>;

const ADDR_SIZE: u8 = size_of::<UnwWord>() as u8;
const EXIDX_FORMAT: c_int = UnwDynInfoFormat::ArmExidx as c_int;
const DWARF_FORMAT: c_int = UnwDynInfoFormat::RemoteTable as c_int;

fn pointer_bases(data_base: u64) -> PointerBases {
    PointerBases {
        addr_size: ADDR_SIZE,
        data_base: Some(data_base),
        text_base: None,
        func_base: None,
    }
}

fn lookup_fde(
    memory: &dyn MemoryAccess,
    table_addr: u64,
    count: u64,
    start_base: u64,
    data_base: u64,
    format: TableFormat,
    ip: u64,
) -> Result<FdeInfo, UnwindError> {
    let covering = |fde_addr: u64| -> Result<FdeInfo, UnwindError> {
        let fde = parse_fde(memory, fde_addr, None, &pointer_bases(data_base))?;
        if ip < fde.start_ip || ip >= fde.end_ip {
            return Err(UnwindError::NoInfo);
        }
        Ok(fde)
    };
    search_remote_unwind_table(
        memory, table_addr, count, start_base, format, ip, ADDR_SIZE, covering,
    )
}

/// Translate a decoded FDE to the Arm procedure descriptor, retaining its address if requested.
///
/// FDE fields above the 32-bit target width fail with `NoInfo` instead of truncating,
/// matching the i386 metadata translation (`libunwind` man page, `unw_get_proc_info(3)`).
pub fn dwarf_info(fde: FdeInfo, base: UnwWord, need: c_int) -> Result<UnwProcInfo, UnwindError> {
    let word = |v: u64| UnwWord::try_from(v).map_err(|_| UnwindError::NoInfo);
    Ok(UnwProcInfo {
        start_ip: word(fde.start_ip)?,
        end_ip: word(fde.end_ip)?,
        lsda: word(fde.lsda)?,
        handler: word(fde.cie.handler)?,
        gp: base,
        flags: if fde.cie.is_signal_frame {
            UNW_PI_FLAG_SIGNAL_FRAME as UnwWord
        } else {
            0
        },
        format: if need == 0 {
            UnwDynInfoFormat::Table as c_int
        } else {
            DWARF_FORMAT
        },
        unwind_info_size: 0,
        unwind_info: if need == 0 {
            ptr::null_mut()
        } else {
            fde.fde_addr as usize as *mut c_void
        },
        extra: UnwTdepProcInfo::default(),
    })
}

// DEVIATION(arm-invalid-exidx-fallback, EHABI32 §6): Require a non-null
// table containing complete index pairs inside the target address space.
// Otherwise allow the supplied DWARF table to describe the procedure.
// Why: libunwind (commit 80cf9885) can miss valid DWARF with empty,
// partial or wrapping EXIDX descriptors in the same range request.
fn valid_exidx(addr: u32, len: u32) -> bool {
    addr != 0 && len != 0 && len.is_multiple_of(8) && addr.checked_add(len - 1).is_some()
}

/// Find the EHABI entry for an instruction and return the C ABI’s inclusive address range.
pub fn exidx_info(
    memory: &dyn MemoryAccess,
    ip: UnwWord,
    start_ip: UnwWord,
    end_ip: UnwWord,
    table_addr: UnwWord,
    table_len: UnwWord,
    need: c_int,
) -> Result<UnwProcInfo, UnwindError> {
    if ip < start_ip || ip >= end_ip || !valid_exidx(table_addr, table_len) {
        return Err(UnwindError::NoInfo);
    }
    let table = IndexTable {
        addr: u64::from(table_addr),
        len: u64::from(table_len),
    };
    let entry = table.lookup(memory, u64::from(ip))?;
    // The last index entry has no end of its own, so it runs to the end of the caller's code
    // range. See docs/intended-behaviour.md.
    let end = entry
        .end_ip
        .unwrap_or(u64::from(end_ip))
        .checked_sub(1)
        .filter(|&end| end >= u64::from(ip))
        .ok_or(UnwindError::BadFrame)?;
    // DEVIATION(arm-exidx-lsda, unw_get_proc_info man page): Report the handler data after the
    // unwinding instructions, where GNU personality routines look for their LSDA.
    // Why: libunwind (commit 80cf9885) returns the address of the `.ARM.extab` entry itself,
    // which holds the offset to the personality routine and the instructions (EHABI32 §7.2).
    let (handler, lsda) = match entry.generic_personality(memory) {
        Ok(found) => found.unwrap_or_default(),
        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
        // The range is known. A step reports the damaged entry.
        Err(_) => (0, 0),
    };
    Ok(UnwProcInfo {
        start_ip: entry.start_ip as UnwWord,
        // The ARM libunwind EXIDX ABI reports the inclusive upper bound.
        end_ip: end as UnwWord,
        lsda: lsda as UnwWord,
        handler: handler as UnwWord,
        gp: 0,
        flags: 0,
        format: EXIDX_FORMAT,
        unwind_info_size: if need == 0 {
            0
        } else {
            (2 * size_of::<UnwWord>()) as c_int
        },
        unwind_info: if need == 0 {
            ptr::null_mut()
        } else {
            entry.addr as usize as *mut c_void
        },
        extra: UnwTdepProcInfo::default(),
    })
}

/// Look up a registered or discovered Arm remote-format index.
///
/// # Safety
/// The descriptor's format must identify the initialized union member.
/// The caller keeps the referenced index and FDEs live during lookup.
pub unsafe fn dwarf_table_info(
    memory: &dyn MemoryAccess,
    ip: UnwWord,
    di: &UnwDynInfo,
    need: c_int,
) -> Result<UnwProcInfo, UnwindError> {
    // DEVIATION(arm-dwarf-got, LSB 5.0 §10.5.1): Use the descriptor's
    // gp for data-relative FDE fields and retain it for row evaluation.
    // The index remains relative to the header (LSB Core §10.6.2).
    // Why: libunwind (commit 80cf9885) returns zero for gp even with
    // distinct index and GOT addresses on the hosted Arm backend.
    let (format, words) = match di.format {
        x if x == UnwDynInfoFormat::RemoteTable as c_int => (TableFormat::Sdata4Segbase, 2),
        x if x == UnwDynInfoFormat::RemoteTable64 as c_int => (TableFormat::Sdata8Segbase, 4),
        x if x == UnwDynInfoFormat::IpOffset as c_int => (TableFormat::Sdata4IpOffset, 2),
        _ => return Err(UnwindError::Invalid),
    };
    if di.end_ip > di.start_ip && (ip < di.start_ip || ip >= di.end_ip) {
        return Err(UnwindError::NoInfo);
    }
    // SAFETY: The three formats above all designate the remote table union member.
    let table = unsafe { di.u.rti };
    let base = if matches!(format, TableFormat::Sdata4IpOffset) {
        di.start_ip
    } else {
        table.segbase
    };
    let fde = lookup_fde(
        memory,
        u64::from(table.table_data),
        u64::from(table.table_len / words),
        u64::from(base),
        u64::from(di.gp),
        format,
        u64::from(ip),
    )?;
    dwarf_info(fde, di.gp, need)
}

/// Look up an FDE for the instruction pointer in a remote DWARF table.
///
/// # Safety
/// Supply a live address space and callback argument, a readable table descriptor and writable
/// procedure info.
pub unsafe fn dwarf_search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: Forward to the shared DWARF table search, which supports host-side
    // UNW_INFO_FORMAT_TABLE (including separate .debug_frame) as well as remote indices
    // with 32-bit di.gp data bases.
    let rc = unsafe {
        reunwind_cabi_common::dwarf::dwarf_search_unwind_table(as_ptr, ip, di, pi, need, arg)
    };
    if rc == 0 && need == 0 && !pi.is_null() {
        // SAFETY: Successful lookup initialized `*pi`; normalize format for range-only queries.
        unsafe { (*pi).format = UnwDynInfoFormat::Table as c_int };
    }
    rc
}

/// Look up procedure metadata in an EHABI or DWARF table according to its descriptor.
///
/// # Safety
/// Supply a live address space and callback argument, a readable table descriptor and writable
/// procedure info.
pub unsafe fn search_unwind_table(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    di: *mut UnwDynInfo,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    if di.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies a readable descriptor.
    let descriptor = unsafe { &*di };
    if descriptor.format != EXIDX_FORMAT {
        // SAFETY: Forward the valid C arguments to the DWARF search.
        return unsafe { dwarf_search_unwind_table(as_ptr, ip, di, pi, need, arg) };
    }
    // SAFETY: The ARM EXIDX format designates the remote table descriptor.
    let table = unsafe { descriptor.u.rti };
    // SAFETY: The C caller supplies a valid address space and callback argument.
    let result = unsafe { TargetMemory::from_addr_space(as_ptr, arg) }.and_then(|memory| {
        exidx_info(
            &memory,
            ip,
            descriptor.start_ip,
            descriptor.end_ip,
            table.table_data,
            table.table_len,
            need,
        )
    });
    // SAFETY: The C caller supplies a writable descriptor.
    unsafe { write_info(pi, result) }
}

/// Decode an isolated range header (LSB Core 5.0 §10.6.2). The C range
/// API has no object or GOT parameter. Only that API uses the header
/// address as its implicit data base. Loaded images use DT_PLTGOT.
pub fn header_info(
    memory: &dyn MemoryAccess,
    address: u32,
    len: u32,
    object: Option<(u32, u32)>,
    ip: u32,
    need: c_int,
) -> Result<UnwProcInfo, UnwindError> {
    dwarf32::find_fde(memory, address, len, object, address, ip)
        .and_then(|fde| dwarf_info(fde, address, need))
}

/// Look up an instruction in the supplied executable range and its EHABI or DWARF tables.
///
/// # Safety
/// Supply a live address space and callback argument, and writable procedure info. Table
/// addresses and lengths must use the target address space.
#[allow(clippy::too_many_arguments)]
pub unsafe fn get_proc_info_in_range(
    method: &core::sync::atomic::AtomicI32,
    start: UnwWord,
    end: UnwWord,
    eh_frame_header: UnwWord,
    eh_frame_len: UnwWord,
    exidx_table: UnwWord,
    exidx_len: UnwWord,
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    if ip < start || ip >= end {
        return UnwindError::NoInfo.to_c_return();
    }
    // SAFETY: The C caller supplies a valid address space and callback argument.
    let memory = match unsafe { TargetMemory::from_addr_space(as_ptr, arg) } {
        Ok(memory) => memory,
        Err(e) => return e.to_c_return(),
    };
    #[cfg(target_arch = "arm")]
    // SAFETY: TargetMemory validated the caller's live address space above.
    let method = unsafe { (*as_ptr).arm_unwind_method }.unwrap_or(method);
    let methods = method.load(Ordering::Relaxed);
    if methods & METHOD_EXIDX != 0 && exidx_len != 0 {
        // DEVIATION(arm-exidx-last-byte, EHABI32 §5.2): The pinned in-range
        // lookup returns -UNW_ENOINFO for the inclusive last byte of an EXIDX
        // entry. We return its recipe, so an LR at the next function boundary
        // can still unwind the caller at the preceding call site.
        // Why: Issue #757 and PR #1002 cover Arm stops following CANTUNWIND.
        // The range API introduced by commit 4640cd26 can encounter this final
        // byte after LR fallback. EHABI indices are ordered by function start.
        let result = exidx_info(&memory, ip, start, end, exidx_table, exidx_len, need);
        if !matches!(result, Err(UnwindError::NoInfo)) {
            // SAFETY: The C caller supplies a writable descriptor.
            return unsafe { write_info(pi, result) };
        }
    }
    if methods & METHOD_DWARF == 0 || eh_frame_header == 0 || eh_frame_len == 0 {
        return UnwindError::NoInfo.to_c_return();
    }
    let result = header_info(&memory, eh_frame_header, eh_frame_len, None, ip, need);
    // SAFETY: The C caller supplies a writable descriptor.
    unsafe { write_info(pi, result) }
}

/// Copy a successful lookup into the C output or return the negated libunwind error.
///
/// # Safety
/// On success the output must point to writable storage for one procedure descriptor.
pub unsafe fn write_info(pi: *mut UnwProcInfo, result: Result<UnwProcInfo, UnwindError>) -> c_int {
    match result {
        Ok(metadata) => {
            // SAFETY: The caller guarantees a writable descriptor.
            unsafe { pi.write(metadata) };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

fn table_descriptor(
    start: UnwWord,
    end: UnwWord,
    format: c_int,
    table: UnwDynRemoteTableInfo<UnwWord>,
) -> UnwDynInfo {
    UnwDynInfo {
        next: ptr::null_mut(),
        prev: ptr::null_mut(),
        start_ip: start,
        end_ip: end,
        gp: 0,
        format,
        pad: 0,
        u: UnwDynInfoUnion { rti: table },
    }
}

/// Populate unwind table descriptors from an Arm ELF image.
///
/// # Safety
/// Supply a writable ELF image descriptor and a readable NUL-terminated pathname when provided.
/// Any borrowed image must remain valid throughout the call.
pub unsafe fn dwarf_find_unwind_table(
    edi: *mut UnwElfDynInfo,
    _as_ptr: UnwAddrSpacePtr,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    if edi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies an initialized, writable ELF descriptor.
    let edi = unsafe { &mut *edi };
    if edi.ei.image.is_null() || edi.ei.size == 0 {
        if path.is_null() {
            return UnwindError::Invalid.to_c_return();
        }
        // SAFETY: The C caller supplied a NUL-terminated pathname.
        let Some(image) = (unsafe { MappedElf::open_cstr(path) }) else {
            return UnwindError::NoInfo.to_c_return();
        };
        (edi.ei.image, edi.ei.size) = image.into_raw_parts();
    }
    if edi.ei.size > isize::MAX as usize {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The ELF descriptor holds the supplied or mapped byte range.
    let bytes = unsafe { core::slice::from_raw_parts(edi.ei.image.cast::<u8>(), edi.ei.size) };
    let result = (|| {
        let elf = Elf32File::parse(bytes)?;
        let offset = elf.load_offset(segbase, mapoff, ip)?;
        let (start, end) = elf.runtime_load_bounds(offset)?;
        // Elf32File represents a negative load bias modulo the target word width.
        let exidx = elf.arm_exidx_range().and_then(|range| {
            let addr = offset.wrapping_add(UnwWord::try_from(range.vaddr).ok()?);
            let len = UnwWord::try_from(range.size).ok()?;
            if !valid_exidx(addr, len) || addr < start || addr.checked_add(len)? > end {
                return None;
            }
            Some(table_descriptor(
                start,
                end,
                EXIDX_FORMAT,
                UnwDynRemoteTableInfo {
                    name_ptr: 0,
                    segbase: 0,
                    table_len: len,
                    table_data: addr,
                },
            ))
        });
        let dwarf = elf.eh_frame_hdr_range().and_then(|range| {
            let addr = offset.wrapping_add(UnwWord::try_from(range.vaddr).ok()?);
            let start_file = usize::try_from(range.file_offset).ok()?;
            let end_file = start_file.checked_add(usize::try_from(range.size).ok()?)?;
            let memory = SliceMemory::new(u64::from(addr), bytes.get(start_file..end_file)?);
            let (table, count, fmt) =
                dwarf32::header_table(&memory, u64::from(addr), range.size).ok()?;
            let (format, words) = match fmt {
                TableFormat::Sdata4Segbase => (DWARF_FORMAT, 2),
                TableFormat::Sdata8Segbase => (UnwDynInfoFormat::RemoteTable64 as c_int, 4),
                TableFormat::Sdata4IpOffset => return None,
            };
            let table_len = UnwWord::try_from(count.checked_mul(words)?).ok()?;
            Some(table_descriptor(
                start,
                end,
                format,
                UnwDynRemoteTableInfo {
                    name_ptr: 0,
                    segbase: addr,
                    table_len,
                    table_data: UnwWord::try_from(table).ok()?,
                },
            ))
        });
        if let Some(exidx) = exidx {
            edi.di_arm = exidx;
        } else {
            // SAFETY: `UnwDynInfo` is a plain-old-data descriptor; zeroing
            // clears any stale cache from an earlier descriptor, and `-1`
            // preserves libunwind's absent-table sentinel (format 0 is TABLE).
            edi.di_arm = unsafe { core::mem::zeroed() };
            edi.di_arm.format = -1;
        }
        if let Some(mut dwarf) = dwarf {
            // DEVIATION(arm-dwarf-got, LSB 5.0 §10.5.1): Relocate
            // the file's DT_PLTGOT (gABI Ch. 8) for subsequent FDE lookup.
            // Why: The hosted libunwind (commit 80cf9885) loses the GOT base.
            dwarf.gp = elf.pltgot().map_or(0, |got| offset.wrapping_add(got));
            edi.di_cache = dwarf;
        } else {
            // SAFETY: `UnwDynInfo` is a plain-old-data descriptor; zeroing
            // clears any stale cache from an earlier descriptor, and `-1`
            // preserves libunwind's absent-table sentinel (format 0 is TABLE).
            edi.di_cache = unsafe { core::mem::zeroed() };
            edi.di_cache.format = -1;
        }
        Some(exidx.is_some() || dwarf.is_some())
    })();
    // The discovery ABI reports 1 for a populated descriptor. A valid image
    // without an EHABI or DWARF table returns 0 so native callers can still
    // look for separate debug info.
    result.map_or(UnwindError::NoInfo.to_c_return(), c_int::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_skips_unusable_indices_and_relocates_dwarf_gp() {
        use reunwind_elf::{
            ELF_MAGIC, ELFCLASS32, ELFDATA2LSB, EV_CURRENT, PT_ARM_EXIDX, PT_DYNAMIC,
            PT_GNU_EH_FRAME, PT_LOAD,
        };
        // ELF32 gABI Ch. 4–5 and Ch. 8. Four headers followed by a
        // dynamic array and one LSB §10.6.2 index entry.
        for (addr, size) in [(0x30e0, 0), (0x30e0, 7), (0x1ffc, 8), (0x2000, 8)] {
            let mut bytes = [0u8; 256];
            bytes[..4].copy_from_slice(&ELF_MAGIC);
            bytes[4..7].copy_from_slice(&[ELFCLASS32, ELFDATA2LSB, EV_CURRENT]);
            bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
            bytes[44..46].copy_from_slice(&4u16.to_le_bytes());
            for (field, value) in [
                (28, 52u32),
                (52, PT_LOAD),
                (60, 0x3000),
                (68, 256),
                (72, 256),
                (84, PT_ARM_EXIDX),
                (88, 224),
                (92, addr),
                (100, size),
                (104, size),
                (116, PT_DYNAMIC),
                (120, 180),
                (124, 0x30b4),
                (132, 16),
                (136, 16),
                (148, PT_GNU_EH_FRAME),
                (152, 196),
                (156, 0x30c4),
                (164, 20),
                (168, 20),
                (180, 3),
                (184, 0x30f0), // DT_PLTGOT
                (196, 0x3b031b01),
                (200, 32),
                (204, 1),
            ] {
                bytes[field..field + 4].copy_from_slice(&value.to_le_bytes());
            }
            // SAFETY: Null pointers and zero fields form an empty descriptor.
            let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
            edi.ei.image = bytes.as_mut_ptr().cast();
            edi.ei.size = bytes.len();
            // SAFETY: The descriptor and its image remain live for the call.
            let rc = unsafe {
                dwarf_find_unwind_table(
                    &raw mut edi,
                    ptr::null_mut(),
                    ptr::null(),
                    0x1000,
                    0,
                    0x1001,
                )
            };
            assert_eq!(rc, 1);
            assert_eq!(edi.di_arm.format, -1);
            assert_eq!(edi.di_cache.format, DWARF_FORMAT);
            assert_eq!(edi.di_cache.gp, 0x10f0);
        }
    }

    #[test]
    fn discovery_reports_a_relocated_ehabi_table_as_found() {
        use reunwind_elf::{ELF_MAGIC, ELFCLASS32, ELFDATA2LSB, EV_CURRENT, PT_ARM_EXIDX, PT_LOAD};

        // ELF32 header and two program headers (gABI Ch. 4–5), followed by an
        // eight-byte exception-index entry (EHABI32 §6).
        let mut bytes = [0u8; 124];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[4..7].copy_from_slice(&[ELFCLASS32, ELFDATA2LSB, EV_CURRENT]);
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&2u16.to_le_bytes());
        for (field, value) in [
            (28, 52u32),
            (52, PT_LOAD),
            (60, 0x3000),
            (68, 124),
            (72, 124),
            (84, PT_ARM_EXIDX),
            (88, 116),
            (92, 0x3074),
            (100, 8),
            (104, 8),
        ] {
            bytes[field..field + 4].copy_from_slice(&value.to_le_bytes());
        }
        // SAFETY: All descriptor fields admit zero, including the null pointers.
        let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
        edi.ei.image = bytes.as_mut_ptr().cast();
        edi.ei.size = bytes.len();
        // SAFETY: The descriptor is writable and its borrowed image remains live.
        let rc = unsafe {
            dwarf_find_unwind_table(
                &raw mut edi,
                ptr::null_mut(),
                ptr::null(),
                0x1000,
                0,
                0x1001,
            )
        };
        assert_eq!(rc, 1);
        assert_eq!(edi.di_arm.format, EXIDX_FORMAT);
        assert_eq!(edi.di_cache.format, -1);
        // SAFETY: Successful EXIDX discovery initializes the remote-table union member.
        assert_eq!(unsafe { edi.di_arm.u.rti.table_data }, 0x1074);
    }
}
