// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Remote DWARF table discovery for ELF32 images.

use core::ffi::{c_char, c_int};

use reunwind_core::{MemoryAccess, SliceMemory, UnwDynInfoFormat, UnwDynInfoUnion, UnwindError};
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8};
use reunwind_dwarf::{
    FdeInfo, PointerBases, TableFormat, find_fde_in_eh_frame_hdr, parse_eh_frame_hdr,
};
use reunwind_os_linux::maps::MappedElf;

use crate::abi::UnwAddrSpacePtr;

/// Search an ELF32 header directly when the CIE and FDE are accessible.
/// Only a loaded object supplies record bounds. A range API caller gives
/// the exact index length and no permission to scan surrounding records.
pub fn find_fde(
    memory: &dyn MemoryAccess,
    addr: u32,
    len: u32,
    object: Option<(u32, u32)>,
    data_base: u32,
    ip: u32,
) -> Result<FdeInfo, UnwindError> {
    let bases = PointerBases {
        addr_size: size_of::<u32>() as u8,
        ..PointerBases::new_64(Some(u64::from(data_base)))
    };
    find_fde_in_eh_frame_hdr(
        memory,
        u64::from(addr),
        u64::from(addr) + u64::from(len),
        object.map(|(start, end)| (u64::from(start), u64::from(end))),
        &bases,
        u64::from(ip),
    )
}

/// Decode the LSB Core 5.0 §10.6.2 EH frame header and locate its search
/// table. Only the data-relative table forms the dyn-info ABI can express
/// are returned; the shared parser clamps an over-long count to the
/// entries that fit inside the 32-bit header extent.
pub fn header_table(
    memory: &dyn MemoryAccess,
    addr: u64,
    len: u64,
) -> Result<(u64, u64, TableFormat), UnwindError> {
    let limit = addr.checked_add(len).ok_or(UnwindError::BadFrame)?;
    let bases = PointerBases {
        addr_size: size_of::<u32>() as u8,
        ..PointerBases::new_64(Some(addr))
    };
    let parsed = parse_eh_frame_hdr(memory, addr, limit, &bases)?;
    let table = parsed.table.ok_or(UnwindError::NoInfo)?;
    if table.lost_all_pairs() {
        return Err(UnwindError::BadFrame);
    }
    let format = match table.encoding {
        x if x == DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 => TableFormat::Sdata4Segbase,
        x if x == DW_EH_PE_DATAREL | DW_EH_PE_SDATA8 => TableFormat::Sdata8Segbase,
        _ => return Err(UnwindError::NoInfo),
    };
    Ok((table.addr, table.count, format))
}

/// Find the remote DWARF table for an ELF32 image; the mapping and descriptors are host-side.
///
/// # Safety
/// `edi` must be a live ELF descriptor; `path`, when used, must be a valid C string.
pub unsafe fn find_unwind_table<const N: usize, F: Copy>(
    edi: *mut reunwind_core::ElfDynInfo<u32>,
    _as_ptr: UnwAddrSpacePtr<N, u32, F>,
    path: *const c_char,
    segbase: u32,
    mapoff: u32,
    ip: u32,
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
        let elf = reunwind_elf::Elf32File::parse(bytes)?;
        let offset = elf.load_offset(segbase, mapoff, ip)?;
        let (start, end) = elf.runtime_load_bounds(offset)?;
        let range = elf.eh_frame_hdr_range()?;
        let addr = offset.wrapping_add(u32::try_from(range.vaddr).ok()?);
        let start_file = usize::try_from(range.file_offset).ok()?;
        let end_file = start_file.checked_add(usize::try_from(range.size).ok()?)?;
        let memory = SliceMemory::new(u64::from(addr), bytes.get(start_file..end_file)?);
        let (table, count, fmt) = header_table(&memory, u64::from(addr), range.size).ok()?;
        let (format, words) = match fmt {
            TableFormat::Sdata4Segbase => (UnwDynInfoFormat::RemoteTable as c_int, 2),
            TableFormat::Sdata8Segbase => (UnwDynInfoFormat::RemoteTable64 as c_int, 4),
            TableFormat::Sdata4IpOffset => return None,
        };
        let table_len = u32::try_from(count.checked_mul(words)?).ok()?;
        edi.di_cache = reunwind_core::UnwDynInfo {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
            start_ip: start,
            end_ip: end,
            // System V gABI, Dynamic Section: DT_PLTGOT in this file is unrelocated.
            gp: elf.pltgot().map_or(0, |got| offset.wrapping_add(got)),
            format,
            pad: 0,
            u: UnwDynInfoUnion {
                rti: reunwind_core::UnwDynRemoteTableInfo {
                    name_ptr: 0,
                    segbase: addr,
                    table_len,
                    table_data: u32::try_from(table).ok()?,
                },
            },
        };
        Some(())
    })();
    result.map_or(0, |()| 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf32_discovery_clamps_only_to_complete_target_entries() {
        // LSB Core 5.0 §10.6.2. Absolute .eh_frame pointer, udata4
        // count of two and space for one complete data-relative pair.
        for (encoding, stride, format) in [
            (DW_EH_PE_SDATA4, 8, TableFormat::Sdata4Segbase),
            (DW_EH_PE_SDATA8, 16, TableFormat::Sdata8Segbase),
        ] {
            let mut bytes = [0u8; 44];
            bytes[..4].copy_from_slice(&[1, 0, 3, DW_EH_PE_DATAREL | encoding]);
            bytes[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
            bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
            let len = 12 + 2 * stride - 1;
            let addr = (1u64 << 32) - len;
            let mem = SliceMemory::new(addr, &bytes);
            assert_eq!(header_table(&mem, addr, len), Ok((addr + 12, 1, format)));
            assert_eq!(
                header_table(&mem, addr, len + 1),
                Err(UnwindError::BadFrame)
            );
            assert_eq!(
                header_table(&mem, addr, 12 + stride - 1),
                Err(UnwindError::BadFrame)
            );
        }
    }
}
