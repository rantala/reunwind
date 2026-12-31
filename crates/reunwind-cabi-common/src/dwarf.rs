// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF table lookup and row evaluation for ELF64 remote address spaces.

use core::ffi::{CStr, c_char, c_int, c_void};

use reunwind_core::{
    ByteOrder, FrameSource, MemoryAccess, SliceMemory, UNW_PI_FLAG_DEBUG_FRAME,
    UNW_PI_FLAG_FIRST_TDEP_BIT, UnwDynInfoFormat, UnwDynInfoUnion, UnwDynRemoteTableInfo,
    UnwDynTableInfo, UnwindError,
};
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8};
use reunwind_dwarf::{
    CfiRegState, DebugFrameSection, FdeInfo, PointerBases, TableFormat, evaluate_cfi,
    evaluate_cfi_ranges, parse_eh_frame_hdr, parse_fde, scan_section_for_fde,
    search_remote_unwind_table, search_unwind_table_sized_with,
};
use reunwind_elf::Elf64File;
use reunwind_os::{maps::MappedElf, mem_validate};

use crate::abi::{
    CAbiWord, UnwAddrSpace, UnwAddrSpacePtr, UnwDynInfo, UnwElfDynInfo, UnwProcInfo,
    UnwRegStatesCallback, UnwTdepProcInfo, UnwWord,
};
use crate::addr_space::{AccessorMemory, lookup_error};

mod registration;
#[cfg(any(target_arch = "arm", target_arch = "x86"))]
pub(crate) use registration::local_list_proc_info;
pub use registration::{TableSearch, local_list_covers, remote_dyn_proc_name, remote_proc_info};

#[cfg(target_pointer_width = "64")]
mod text;
#[cfg(target_pointer_width = "64")]
pub use text::TextFrames;

mod saved;
pub use saved::{apply_saved_state, emit_saved_state};

#[cfg(test)]
mod tests;

/// Internal `unw_proc_info_t::flags` bit marking a signal-trampoline frame
/// (starts at `UNW_PI_FLAG_FIRST_TDEP_BIT = 16`, `libunwind` C ABI).
pub const UNW_PI_FLAG_SIGNAL_FRAME: u64 = 1u64 << UNW_PI_FLAG_FIRST_TDEP_BIT;

/// Private tag for the ELF32 DWARF template behind a local UNW_DYN_ALIAS.
/// libunwind-common.h reserves flags starting at UNW_PI_FLAG_FIRST_TDEP_BIT.
#[cfg(target_pointer_width = "32")]
pub const UNW_PI_FLAG_DEBUG_ALIAS: u32 = 1 << (UNW_PI_FLAG_FIRST_TDEP_BIT + 1);

#[cfg(target_pointer_width = "32")]
fn local_alias<W: CAbiWord>(pi: &UnwProcInfo<W>, local: bool) -> bool {
    local && size_of::<W>() == 4 && pi.flags.into() & u64::from(UNW_PI_FLAG_DEBUG_ALIAS) != 0
}

/// Bounded stack read-ahead window for local fault-checked memory reads.
const HOST_CACHE_LINE: usize = 64;
/// Minimum Linux page size across all supported targets (4 KiB). Every kernel
/// page size (4/16/64 KiB) is a multiple of this, so clamping read-ahead to a
/// 4 KiB boundary never crosses into an adjacent unmapped or guard page.
const MIN_LINUX_PAGE: u64 = 4096;

#[derive(Clone, Copy)]
struct CachedLine {
    base: u64,
    len: u8,
    bytes: [u8; HOST_CACHE_LINE],
}

/// A local JIT can retire its table immediately after _U_dyn_cancel(3).
/// Never borrow it, even for the duration of a lookup. A remote provider
/// owns its host-side section until put_unwind_info and can use a slice.
/// FDEs outside an index and expression operands always use checked copies,
/// buffered in a small page-bounded stack cache to avoid one syscall per byte.
struct HostMemory<'a> {
    range: core::ops::Range<u64>,
    stable: Option<&'a [u8]>,
    cache: core::cell::Cell<Option<CachedLine>>,
    byte_order: ByteOrder,
}

impl<'a> HostMemory<'a> {
    fn new(byte_order: ByteOrder) -> Self {
        Self {
            range: 0..u64::MAX,
            stable: None,
            cache: core::cell::Cell::new(None),
            byte_order,
        }
    }

    // SAFETY: For a remote provider, the caller guarantees that the host
    // table stays readable and immutable for 'a. Local tables may disappear.
    unsafe fn table(
        start: u64,
        len: u64,
        byte_order: ByteOrder,
        local: bool,
    ) -> Result<Self, UnwindError> {
        let end = start.checked_add(len).ok_or(UnwindError::Invalid)?;
        if start == 0 || len > isize::MAX as u64 || end > usize::MAX as u64 {
            return Err(UnwindError::Invalid);
        }
        let stable = if local {
            None
        } else {
            // SAFETY: The provider owns the non-wrapping range for 'a.
            Some(unsafe { core::slice::from_raw_parts(start as *const u8, len as usize) })
        };
        Ok(Self {
            range: start..end,
            stable,
            cache: core::cell::Cell::new(None),
            byte_order,
        })
    }

    fn read<const N: usize>(&self, addr: u64) -> Result<[u8; N], UnwindError> {
        let mut bytes = [0; N];
        self.read_bytes(addr, &mut bytes)?;
        Ok(bytes)
    }
}

impl MemoryAccess for HostMemory<'_> {
    fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = addr
            .checked_add(buf.len() as u64)
            .ok_or(UnwindError::Invalid)?;
        if addr < self.range.start || end > self.range.end {
            return Err(UnwindError::Invalid);
        }
        if let Some(bytes) = self.stable {
            buf.copy_from_slice(
                &bytes[(addr - self.range.start) as usize..(end - self.range.start) as usize],
            );
            return Ok(());
        }
        if let Some(line) = self.cache.get()
            && addr >= line.base
            && end <= line.base.saturating_add(u64::from(line.len))
        {
            let off = (addr - line.base) as usize;
            buf.copy_from_slice(&line.bytes[off..off + buf.len()]);
            return Ok(());
        }
        let page_end = (addr & !(MIN_LINUX_PAGE - 1)).saturating_add(MIN_LINUX_PAGE);
        let limit = page_end.min(self.range.end);
        let chunk = (limit - addr).min(HOST_CACHE_LINE as u64) as usize;
        if buf.len() <= chunk {
            let mut bytes = [0u8; HOST_CACHE_LINE];
            if mem_validate::read(addr, &mut bytes[..chunk]) {
                buf.copy_from_slice(&bytes[..buf.len()]);
                self.cache.set(Some(CachedLine {
                    base: addr,
                    len: chunk as u8,
                    bytes,
                }));
                return Ok(());
            }
            return Err(UnwindError::Invalid);
        }
        mem_validate::LocalMemory.read_bytes(addr, buf)
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        Ok(u8::from_ne_bytes(self.read(addr)?))
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.byte_order
            .u16(&self.read::<2>(addr)?, 0)
            .ok_or(UnwindError::Invalid)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.byte_order
            .u32(&self.read::<4>(addr)?, 0)
            .ok_or(UnwindError::Invalid)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.byte_order
            .u64(&self.read::<8>(addr)?, 0)
            .ok_or(UnwindError::Invalid)
    }
}

/// Search an unwind table described by `di` for an FDE covering `ip`
///
/// # Safety
///
/// `as_ptr`, `di`, and `pi` must be valid pointers obeying the `libunwind` C ABI.
pub unsafe fn dwarf_search_unwind_table<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    di: *mut reunwind_core::UnwDynInfo<W>,
    pi: *mut UnwProcInfo<W>,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    if as_ptr.is_null() || di.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }

    // SAFETY: Validated non-null above.
    let di_ref = unsafe { &*di };

    let format = di_ref.format;
    // SAFETY: The address space and descriptor are live. A remote provider owns its host table.
    let res = unsafe { lookup_table_fde(as_ptr, ip, di_ref, arg) };
    // SAFETY: The caller supplied writable output, checked for null above.
    unsafe { write_table_proc_info(pi, format, need_unwind_info, res) }
}

/// Publish the FDE and bases selected by a table lookup in `unw_proc_info_t`.
///
/// # Safety
/// SAFETY: `pi` must be writable and the provider must keep the reported
/// FDE accessible until the caller releases the procedure information.
pub unsafe fn write_table_proc_info<W: CAbiWord>(
    pi: *mut UnwProcInfo<W>,
    format: c_int,
    need_unwind_info: c_int,
    res: Result<(FdeInfo, u64, c_int), UnwindError>,
) -> c_int {
    match res {
        Ok((fde, segbase, debug_frame_len)) => {
            // DWARF 5 §6.4.1: a .debug_frame CIE pointer is section-relative.
            // Keep the host FDE pointer in unwind_info. On a wider host, gp
            // can hold the FDE's section offset, but not the section address.
            let gp = if debug_frame_len != 0 && size_of::<W>() < size_of::<usize>() {
                let Some(offset) = fde.fde_addr.checked_sub(segbase) else {
                    return UnwindError::NoInfo.to_c_return();
                };
                offset
            } else {
                segbase
            };
            // Every narrowed field must fit the word width; a truncated lsda or
            // handler would silently point at the wrong exception data.
            let fits = gp <= W::MAX_ADDRESS
                && fde.start_ip <= W::MAX_ADDRESS
                && fde.end_ip <= W::MAX_ADDRESS
                && fde.lsda <= W::MAX_ADDRESS
                && fde.cie.handler <= W::MAX_ADDRESS
                && (need_unwind_info == 0 || fde.fde_addr <= usize::MAX as u64);
            if !fits {
                return UnwindError::NoInfo.to_c_return();
            }
            let mut flags = 0u64;
            if fde.cie.is_signal_frame {
                flags |= UNW_PI_FLAG_SIGNAL_FRAME;
            }
            if debug_frame_len != 0 {
                flags |= UNW_PI_FLAG_DEBUG_FRAME;
            }
            // Store the FDE address directly in `unwind_info` without heap allocation so
            // callers with no-op `put_unwind_info` (such as Linux `perf`) never leak memory.
            // For a `.debug_frame` match, `gp` and `unwind_info_size` give the section, which
            // bounds the FDE's CIE pointer when the FDE is parsed again to step.
            let unwind_info = if need_unwind_info != 0 {
                fde.fde_addr as usize as *mut c_void
            } else {
                core::ptr::null_mut()
            };
            // SAFETY: The caller supplied writable output.
            unsafe {
                *pi = UnwProcInfo {
                    start_ip: W::from_u64(fde.start_ip),
                    end_ip: W::from_u64(fde.end_ip),
                    lsda: W::from_u64(fde.lsda),
                    handler: W::from_u64(fde.cie.handler),
                    gp: W::from_u64(gp),
                    flags: W::from_u64(flags),
                    format,
                    unwind_info_size: debug_frame_len,
                    unwind_info,
                    extra: UnwTdepProcInfo::default(),
                };
            }
            UnwindError::Success.to_c_return()
        }
        Err(e) => e.to_c_return(),
    }
}

/// Find the FDE and table bases used by the local and generic C ABI searches.
///
/// # Safety
/// SAFETY: The address space and its accessor argument must be live. The active
/// table in `di_ref` must satisfy the libunwind-dynamic(3) storage contract.
pub unsafe fn lookup_table_fde<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    di_ref: &reunwind_core::UnwDynInfo<W>,
    arg: *mut c_void,
) -> Result<(FdeInfo, u64, c_int), UnwindError> {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Search no
    // table through a foreign space.
    // Byte order and locality are private fields; a foreign space's tables
    // are searched by its owner's implementation.
    //
    // SAFETY: The caller keeps the address space live for the call.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return Err(UnwindError::Invalid);
    }
    // SAFETY: `as_ptr` is this implementation's own space, and the caller
    // keeps it, the argument and any remote host table live.
    unsafe {
        lookup_table_fde_ordered(
            ip,
            di_ref,
            (*as_ptr).byte_order,
            (*as_ptr).is_local,
            None,
            || AccessorMemory::from_addr_space(as_ptr, arg),
        )
    }
}

/// Search a registered table using the supplied memory reader for target addresses.
///
/// # Safety
/// SAFETY: The registration must keep the active table storage valid for the call.
pub unsafe fn lookup_table_fde_with<W: CAbiWord, M: MemoryAccess>(
    ip: W,
    di_ref: &reunwind_core::UnwDynInfo<W>,
    memory: impl FnOnce() -> Result<M, UnwindError>,
) -> Result<(FdeInfo, u64, c_int), UnwindError> {
    // SAFETY: This entry handles native registrations, whose tables use native byte order.
    unsafe { lookup_table_fde_ordered(ip, di_ref, ByteOrder::NATIVE, true, None, memory) }
}

// SAFETY: A remote provider must keep its host-side table live through this call.
unsafe fn lookup_table_fde_ordered<W: CAbiWord, M: MemoryAccess>(
    ip: W,
    di_ref: &reunwind_core::UnwDynInfo<W>,
    byte_order: ByteOrder,
    local: bool,
    text_base: Option<u64>,
    memory: impl FnOnce() -> Result<M, UnwindError>,
) -> Result<(FdeInfo, u64, c_int), UnwindError> {
    let (start, end, ip) = (di_ref.start_ip.into(), di_ref.end_ip.into(), ip.into());
    if end > start && (ip < start || ip >= end) {
        return Err(UnwindError::NoInfo);
    }

    let format = di_ref.format;
    if format == UnwDynInfoFormat::RemoteTable as i32
        || format == UnwDynInfoFormat::RemoteTable64 as i32
        || format == UnwDynInfoFormat::IpOffset as i32
    {
        // SAFETY: `di.format` selects the `rti` union field.
        let rti = unsafe { di_ref.u.rti };
        let (table_fmt, entry_bytes, base) = if format == UnwDynInfoFormat::RemoteTable64 as i32 {
            (TableFormat::Sdata8Segbase, 16, rti.segbase.into())
        } else if format == UnwDynInfoFormat::IpOffset as i32 {
            (TableFormat::Sdata4IpOffset, 8, start)
        } else {
            (TableFormat::Sdata4Segbase, 8, rti.segbase.into())
        };

        let mem = memory()?;

        let word_bytes = size_of::<W>() as u64;
        let entry_count = rti.table_len.into() / (entry_bytes / word_bytes);
        // LSB Core 5.0 §§10.5.1, 10.6.2. The index and record have
        // different origins. Retain the ELF64 header fallback when the
        // provider supplies only a table (no GOT).
        let gp = di_ref.gp.into();
        let data_base = if word_bytes == 8 && gp == 0 {
            rti.segbase.into()
        } else {
            gp
        };
        search_and_parse_fde(
            &mem,
            &mem,
            rti.table_data.into(),
            entry_count,
            base,
            PointerBases {
                text_base,
                addr_size: word_bytes as u8,
                ..PointerBases::new_64(Some(data_base))
            },
            table_fmt,
            ip,
            true,
        )
        .map(|fde| (fde, data_base, 0))
    } else if format == UnwDynInfoFormat::Table as i32 {
        // SAFETY: The caller provides the initialized ti member for UNW_INFO_FORMAT_TABLE.
        let ti = unsafe { &di_ref.u.ti };
        #[cfg(target_arch = "x86_64")]
        if let Some(result) = crate::debug_frame::lookup(ti, ip) {
            return result;
        }
        // SAFETY: `di.format == UNW_INFO_FORMAT_TABLE` selects the `ti` union field, and
        // `libunwind-dynamic(3)` requires such a table to be in local memory, `table_len`
        // words long.
        unsafe { search_local_table(ti, ip, byte_order, local, di_ref.gp.into()) }
    } else {
        Err(UnwindError::Invalid)
    }
}

fn is_raw_debug_frame_section<M: MemoryAccess + ?Sized>(
    mem: &M,
    table_addr: u64,
    table_len: u64,
) -> bool {
    if table_addr == 0 || table_len < 12 {
        return false;
    }
    let Ok(first_len) = mem.read_u32(table_addr) else {
        return false;
    };
    if first_len == 0xffff_ffff {
        table_len >= 20 && mem.read_u64(table_addr + 12) == Ok(0xffff_ffff_ffff_ffff)
    } else {
        first_len >= 4 && mem.read_u32(table_addr + 4) == Ok(0xffff_ffff)
    }
}

/// Search a local `UNW_INFO_FORMAT_TABLE` for the FDE covering `ip`, returning the FDE, the
/// `gp` to report, and for a `.debug_frame` match the section size (`0` otherwise).
///
/// The table is either a raw `.debug_frame` section, which `dwarf_find_unwind_table` stores
/// in `di_debug` with `table_len` in bytes, or `table_len` words of `.eh_frame_hdr`-style
/// `(start_ip, fde)` offsets from `segbase` (LSB Core 5.0 §10.6.2). The table and section are
/// read within their advertised bounds. FDEs pointed to by the index can lie outside it.
///
/// # Safety
///
/// For a remote provider, the host table must remain readable through lookup.
unsafe fn search_local_table<W: CAbiWord>(
    ti: &UnwDynTableInfo<W>,
    ip: u64,
    byte_order: ByteOrder,
    local: bool,
    gp: u64,
) -> Result<(FdeInfo, u64, c_int), UnwindError> {
    let (table_len, segbase) = (ti.table_len.into(), ti.segbase.into());
    let addr_size = size_of::<W>() as u8;
    let table_addr = ti.table_data as usize as u64;
    // SAFETY: Remote providers keep the section live. Local reads copy
    // through the kernel even if cancellation races the first probe.
    let section = unsafe { HostMemory::table(table_addr, table_len, byte_order, local)? };
    if is_raw_debug_frame_section(&section, table_addr, table_len) {
        // `unw_proc_info_t::unwind_info_size` carries the section size, so a section of
        // 2 GiB or more cannot be described.
        let section_len = c_int::try_from(table_len).map_err(|_| UnwindError::NoInfo)?;
        let bases = PointerBases {
            addr_size,
            ..PointerBases::new_64(None)
        };
        let fde = scan_section_for_fde(&section, table_addr, table_len, true, segbase, &bases, ip)?;
        return Ok((fde, table_addr, section_len));
    }

    let table_bytes = table_len
        .checked_mul(u64::from(addr_size))
        .ok_or(UnwindError::Invalid)?;
    // SAFETY: As above. A binary search table measures its length in words.
    let table = unsafe { HostMemory::table(table_addr, table_bytes, byte_order, local)? };
    // Use the same GOT convention as a remote index.
    let data_base = if addr_size == 8 && gp == 0 {
        segbase
    } else {
        gp
    };
    let fde = search_and_parse_fde(
        &table,
        &HostMemory::new(byte_order),
        table_addr,
        table_bytes / 8,
        segbase,
        PointerBases {
            addr_size,
            ..PointerBases::new_64(Some(data_base))
        },
        TableFormat::Sdata4Segbase,
        ip,
        false,
    )?;
    Ok((fde, data_base, 0))
}

/// Discover `.eh_frame_hdr` and/or `.debug_frame` unwind tables inside an ELF image
/// `segbase` and `mapoff` describe the mapping that holds `ip`, which together give the load
/// bias.
///
/// Returns `1` when at least one unwind table is populated in `edi`, `0` when none is
/// found, or a negated `UnwindError` on invalid input.
///
/// # Safety
///
/// `edi` must point to a valid `UnwElfDynInfo`. A non-null `path` must
/// point to a valid NUL-terminated C path string for the duration of the call.
pub unsafe fn dwarf_find_unwind_table<const N: usize, F: Copy>(
    edi: *mut UnwElfDynInfo,
    _as_ptr: UnwAddrSpacePtr<N, UnwWord, F>,
    path: *const c_char,
    segbase: UnwWord,
    mapoff: UnwWord,
    ip: UnwWord,
) -> c_int {
    if edi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `edi` validated non-null above.
    let edi_ref = unsafe { &mut *edi };

    if edi_ref.ei.image.is_null() || edi_ref.ei.size == 0 {
        if path.is_null() {
            return UnwindError::Invalid.to_c_return();
        }
        // SAFETY: `path` validated non-null above.
        let Some(mapped) = (unsafe { MappedElf::open_cstr(path) }) else {
            return UnwindError::NoInfo.to_c_return();
        };
        let (image, size) = mapped.into_raw_parts();
        edi_ref.ei.image = image;
        edi_ref.ei.size = size;
    }

    if edi_ref.ei.size > isize::MAX as usize {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `edi_ref.ei.image` points to `edi_ref.ei.size` readable ELF bytes.
    let bytes =
        unsafe { core::slice::from_raw_parts(edi_ref.ei.image.cast::<u8>(), edi_ref.ei.size) };
    let Some(elf) = Elf64File::parse(bytes) else {
        return UnwindError::NoInfo.to_c_return();
    };
    let Some(load_off) = elf.load_offset(segbase, mapoff, ip) else {
        return UnwindError::NoInfo.to_c_return();
    };
    let (start_ip, end_ip) = elf
        .runtime_load_bounds(load_off)
        .unwrap_or((segbase, segbase));

    let mut found = false;

    // 1. Parse `.eh_frame_hdr` (LSB Core 5.0 §10.6.2) for O(log N) remote/local lookup.
    // The dyn-info ABI can only express a data-relative table, so a header
    // in any other form yields no di_cache here; the shared parser still
    // applies, including its clamping of an over-long fde_count to the
    // entries that fit the header bytes.
    if let Some(hdr) = elf.eh_frame_hdr_range()
        && let Ok(off) = usize::try_from(hdr.file_offset)
        && let Ok(sz) = usize::try_from(hdr.size)
        && let Some(hdr_bytes) = bytes.get(off..off.saturating_add(sz))
        && let Some(hdr_end) = load_off.wrapping_add(hdr.vaddr).checked_add(hdr.size)
    {
        let hdr_vaddr = load_off.wrapping_add(hdr.vaddr);
        let mem = SliceMemory::with_byte_order(hdr_vaddr, hdr_bytes, elf.byte_order());
        let bases = PointerBases {
            #[cfg(target_pointer_width = "64")]
            text_base: reunwind_os::local_dwarf::elf_pointer_bases(&elf, load_off).text_base,
            ..PointerBases::new_64(Some(hdr_vaddr))
        };
        if let Ok(parsed) = parse_eh_frame_hdr(&mem, hdr_vaddr, hdr_end, &bases)
            && let Some(table) = parsed.table
            && !table.lost_all_pairs()
            && let Some(is_64) = match table.encoding {
                encoding if encoding == DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 => Some(false),
                encoding if encoding == DW_EH_PE_DATAREL | DW_EH_PE_SDATA8 => Some(true),
                _ => None,
            }
        {
            let (format, table_len) = if is_64 {
                (
                    UnwDynInfoFormat::RemoteTable64 as i32,
                    table.count.saturating_mul(2),
                )
            } else {
                (UnwDynInfoFormat::RemoteTable as i32, table.count)
            };
            edi_ref.di_cache = UnwDynInfo {
                next: core::ptr::null_mut(),
                prev: core::ptr::null_mut(),
                start_ip,
                end_ip,
                // Intended: libunwind leaves `di_cache.gp` as the link-time `DT_PLTGOT`
                // without adding `load_off`. See docs/intended-behaviour.md.
                gp: elf.pltgot().unwrap_or(0),
                format,
                pad: 0,
                u: UnwDynInfoUnion {
                    rti: UnwDynRemoteTableInfo {
                        name_ptr: 0,
                        segbase: hdr_vaddr,
                        table_len,
                        table_data: table.addr,
                    },
                },
            };
            found = true;
        }
    }

    let section = frame_bytes(&elf).or_else(|| {
        if path.is_null() {
            return None;
        }
        // SAFETY: The caller supplies a terminated filename. Companions
        // supply an empty name and own the second image themselves.
        let name = unsafe { CStr::from_ptr(path) }.to_bytes();
        if name.is_empty() {
            return None;
        }
        reunwind_os::maps::open_separate_debuginfo(name, &elf)
            .and_then(|debug| crate::debug_frame::kept_section(&debug))
            .or_else(|| crate::decoded::embedded_debug_frame(elf.gnu_debugdata()?))
    });
    if let Some(section) = section {
        edi_ref.di_debug = frame_table(section, start_ip, end_ip, load_off);
        found = true;
    }

    c_int::from(found)
}

fn frame_bytes<'a>(elf: &Elf64File<'a>) -> Option<&'a [u8]> {
    let Some(range) = elf.debug_frame_range() else {
        return crate::debug_frame::compressed_contents(elf.compressed_debug_frame());
    };
    let off = usize::try_from(range.file_offset).ok()?;
    let size = usize::try_from(range.size).ok()?;
    elf.bytes().get(off..off.checked_add(size)?)
}

/// The ELF class of the native companion libraries.
#[cfg(target_pointer_width = "64")]
pub(crate) type NativeElf<'a> = Elf64File<'a>;
#[cfg(target_pointer_width = "32")]
pub(crate) type NativeElf<'a> = reunwind_elf::Elf32File<'a>;
#[cfg(target_pointer_width = "64")]
pub(crate) type NativeWord = u64;
#[cfg(target_pointer_width = "32")]
pub(crate) type NativeWord = u32;

/// Build a borrowed table for companion lookups. The module must keep
/// `debug` mapped through consumption of any returned FDE. Use the original
/// program headers for bias and bounds, since objcopy can empty PT_LOADs.
pub fn separate_frame_table(
    main: &NativeElf<'_>,
    debug: &MappedElf,
    base: NativeWord,
    offset: NativeWord,
    ip: NativeWord,
) -> Option<reunwind_core::UnwDynInfo<NativeWord>> {
    let bias = main.load_offset(base, offset, ip)?;
    let (start, end) = main.runtime_load_bounds(bias)?;
    let section = crate::debug_frame::any_section(debug)?;
    Some(frame_table(section, start, end, bias))
}

fn frame_table<W: CAbiWord>(
    section: &[u8],
    start_ip: W,
    end_ip: W,
    bias: W,
) -> reunwind_core::UnwDynInfo<W> {
    reunwind_core::UnwDynInfo {
        next: core::ptr::null_mut(),
        prev: core::ptr::null_mut(),
        start_ip,
        end_ip,
        gp: W::from_u64(0),
        format: UnwDynInfoFormat::Table as i32,
        pad: 0,
        u: UnwDynInfoUnion {
            ti: UnwDynTableInfo {
                name_ptr: W::from_u64(0),
                segbase: bias,
                table_len: W::from_u64(section.len() as u64),
                table_data: section.as_ptr().cast_mut().cast(),
            },
        },
    }
}

/// Whether `unw_proc_info_t::format` says `unwind_info` points at a DWARF FDE: the table
/// formats `dwarf_search_unwind_table` handles (`libunwind-dynamic(3)`, `libunwind` 1.11 ABI).
/// `UNW_INFO_FORMAT_DYNAMIC` points at a `unw_dyn_info_t` and `UNW_INFO_FORMAT_ARM_EXIDX` at
/// an EHABI entry, so like libunwind on x86-64 they yield no DWARF CFI and `unw_step` falls
/// back to the frame-pointer chain.
fn is_dwarf_unwind_info(format: c_int) -> bool {
    format == UnwDynInfoFormat::Table as c_int
        || format == UnwDynInfoFormat::RemoteTable as c_int
        || format == UnwDynInfoFormat::RemoteTable64 as c_int
        || format == UnwDynInfoFormat::IpOffset as c_int
}

/// Binary-search a sorted `(start_ip, fde)` table in `table_mem` and parse the `.eh_frame`
/// FDE it selects from `fde_mem` (LSB Core 5.0 §10.6.2). A table that is `in_target` can follow
/// its `.eh_frame_hdr` header there.
#[allow(clippy::too_many_arguments)]
fn search_and_parse_fde<T, F>(
    table_mem: &T,
    fde_mem: &F,
    table_data: u64,
    entry_count: u64,
    base: u64,
    bases: PointerBases,
    table_fmt: TableFormat,
    ip: u64,
    in_target: bool,
) -> Result<FdeInfo, UnwindError>
where
    T: MemoryAccess + ?Sized,
    F: MemoryAccess + ?Sized,
{
    let addr_size = bases.addr_size;
    let covering = |fde_addr: u64| -> Result<FdeInfo, UnwindError> {
        let fde = parse_fde(fde_mem, fde_addr, None, &bases)?;
        if ip < fde.start_ip || ip >= fde.end_ip {
            return Err(UnwindError::NoInfo);
        }
        Ok(fde)
    };
    if in_target {
        search_remote_unwind_table(
            table_mem,
            table_data,
            entry_count,
            base,
            table_fmt,
            ip,
            addr_size,
            covering,
        )
    } else {
        search_unwind_table_sized_with(
            table_mem,
            table_data,
            entry_count,
            base,
            table_fmt,
            ip,
            addr_size,
            covering,
        )
    }
}

/// Parse the FDE that a successful `find_proc_info` call described in `pi`, and evaluate it
/// with `eval`, which also receives the memory holding the FDE's CFI instructions.
///
/// Returns `UnwindError::NoInfo` when `pi` carries no DWARF unwind info.
///
/// # Safety
/// `as_ptr` must be a live address space whose accessors accept `arg`. Remote providers
/// must keep host sections referenced by `pi` readable for the call.
pub unsafe fn eval_proc_info_fde<const N: usize, W: CAbiWord, F: Copy, R>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    pi: &UnwProcInfo<W>,
    eval: impl FnOnce(&dyn MemoryAccess, &FdeInfo, &PointerBases) -> Result<R, UnwindError>,
) -> Result<R, UnwindError> {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Read no FDE
    // through a foreign space.
    //
    // SAFETY: The caller keeps the address space live; byte order and
    // locality below are private to this implementation's spaces.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return Err(UnwindError::Invalid);
    }
    let fde_addr = pi.unwind_info as usize as u64;
    if fde_addr == 0 || !is_dwarf_unwind_info(pi.format) {
        return Err(UnwindError::NoInfo);
    }
    // `.debug_frame` FDEs hold link-time addresses that `dwarf_search_unwind_table` biased by
    // the load offset, and `UNW_DYN_ALIAS` copies move a template function's range.
    let gp: u64 = pi.gp.into();
    let start_ip: u64 = pi.start_ip.into();
    let end_ip: u64 = pi.end_ip.into();
    let pointer_bases = |data_base| PointerBases {
        addr_size: size_of::<W>() as u8,
        ..PointerBases::new_64(data_base)
    };
    #[cfg(target_pointer_width = "32")]
    // SAFETY: The caller keeps this owned address space live.
    let alias = local_alias(pi, unsafe { (*as_ptr).is_local });
    let relocate = |fde: &mut FdeInfo| -> Result<(), UnwindError> {
        #[cfg(target_pointer_width = "32")]
        if alias {
            // DWARF 5 §6.4.1. Validate transitions against the full
            // template, even if the JIT copied only a prefix.
            fde.end_ip = start_ip
                .checked_add(fde.end_ip - fde.start_ip)
                .ok_or(UnwindError::BadFrame)?;
            fde.start_ip = start_ip;
            return Ok(());
        }
        if start_ip != 0 && start_ip != fde.start_ip {
            fde.start_ip = start_ip;
            fde.end_ip = end_ip;
        }
        Ok(())
    };

    // SAFETY: The caller holds a live address space with immutable target byte order.
    let byte_order = unsafe { (*as_ptr).byte_order };
    if (pi.flags.into() & UNW_PI_FLAG_DEBUG_FRAME) != 0 {
        // Undo the section-relative representation used by dwarf_search_unwind_table
        // when the host pointer is wider than unw_word_t.
        let len = u64::try_from(pi.unwind_info_size)
            .ok()
            .filter(|&len| len > 0)
            .ok_or(UnwindError::NoInfo)?;
        let start = if size_of::<W>() < size_of::<usize>() {
            fde_addr
                .checked_sub(gp)
                .filter(|_| gp < len)
                .ok_or(UnwindError::BadFrame)?
        } else {
            gp
        };
        let section = DebugFrameSection { start, len };
        // SAFETY: The address space is live. Only remote providers promise
        // a stable section until put_unwind_info. Local callbacks may cancel it.
        let mem = unsafe { HostMemory::table(start, len, byte_order, (*as_ptr).is_local)? };
        let bases = pointer_bases(None);
        let mut fde = parse_fde(&mem, fde_addr, Some(section), &bases)?;
        // unw_get_proc_info(3) permits an unknown start_ip of zero. Derive
        // the bias from the effective range so an omitted start leaves the
        // link-time addresses intact (DWARF 5 §§6.4.1 and 7.3.1).
        relocate(&mut fde)?;
        fde.expression_bias = fde.start_ip.wrapping_sub(fde.initial_location);
        // DWARF 5 §2.5.1.1. Moving a template changes set_loc PCs, but
        // DW_OP_addr still refers to the object containing the template.
        #[cfg(target_pointer_width = "32")]
        if alias {
            fde.expression_bias = crate::debug_frame::alias_bias(start)?;
        }
        eval(&mem, &fde, &bases)
    } else if pi.format == UnwDynInfoFormat::Table as c_int {
        let mem = HostMemory::new(byte_order);
        let bases = pointer_bases(Some(gp));
        let mut fde = parse_fde(&mem, fde_addr, None, &bases)?;
        relocate(&mut fde)?;
        eval(&mem, &fde, &bases)
    } else {
        // SAFETY: `as_ptr` is valid and non-null.
        let mem = unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }?;
        let bases = pointer_bases(Some(gp));
        #[cfg(target_pointer_width = "64")]
        let (fde_addr, bases) = text::resolve(pi, fde_addr, bases)?;
        let parsed = parse_fde(&mem, fde_addr, None, &bases);
        #[cfg(target_pointer_width = "64")]
        // SAFETY: The address space was validated above and is still live.
        let (parsed, bases) = if matches!(parsed, Err(UnwindError::Invalid))
            && unsafe { (*as_ptr).is_local }
            && let Ok(mapped) = unsafe {
                let hook = crate::addr_space::iterate_phdr_function(as_ptr);
                reunwind_os::local_dwarf::local_pointer_bases(start_ip, hook, None)
            }
            && mapped.text_base.is_some()
        {
            // The public procedure record has no .text field. Recover
            // it from the same local image on a text-relative reparse.
            let mut bases = bases;
            bases.text_base = mapped.text_base;
            (parse_fde(&mem, fde_addr, None, &bases), bases)
        } else {
            (parsed, bases)
        };
        let mut fde = parsed?;
        relocate(&mut fde)?;
        eval(&mem, &fde, &bases)
    }
}

/// Search a supplied frame index or a raw `.eh_frame` section for the procedure covering `ip`
/// (`unw_get_proc_info_in_range`).
///
/// # Safety
///
/// `as_ptr` and `pi` must be valid pointers.
#[allow(clippy::too_many_arguments)]
pub unsafe fn get_proc_info_in_range<const N: usize, W: CAbiWord, F: Copy>(
    start_ip: W,
    end_ip: W,
    eh_frame_table: W,
    eh_frame_table_len: W,
    _exidx_frame_table: W,
    _exidx_frame_table_len: W,
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ip: W,
    pi: *mut UnwProcInfo<W>,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    if as_ptr.is_null() || pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    let (start_ip, end_ip, ip) = (start_ip.into(), end_ip.into(), ip.into());
    let (eh_frame_table, eh_frame_table_len) = (eh_frame_table.into(), eh_frame_table_len.into());
    if ip < start_ip || ip >= end_ip || eh_frame_table == 0 || eh_frame_table_len == 0 {
        return UnwindError::NoInfo.to_c_return();
    }
    // SAFETY: `as_ptr` validated non-null above.
    let mem = match unsafe { AccessorMemory::from_addr_space(as_ptr, arg) } {
        Ok(m) => m,
        Err(e) => return e.to_c_return(),
    };
    let bases = PointerBases {
        addr_size: size_of::<W>() as u8,
        // Intel386 psABI §2.5. No GOT was supplied, so match the native
        // range API and the gp returned to the later FDE evaluator.
        ..PointerBases::new_64((size_of::<W>() == 4).then_some(0))
    };
    let find_fde = || {
        let raw_scan = || {
            scan_section_for_fde(
                &mem,
                eh_frame_table,
                eh_frame_table_len,
                false,
                0,
                &bases,
                ip,
            )
        };
        // LSB Core 5.0 §10.6.2: a version-one header is decoded with its
        // stated encodings. Foreign callers can also pass a raw
        // .eh_frame section. A raw section whose first length byte is 1
        // can look like a header (for example, a 0x101-byte CIE starts
        // 01 01 00 00), so if the header interpretation yields no
        // covering FDE, let a successful raw-section scan decide; if it
        // also fails, preserve the header interpretation's error.
        // A 32-bit range may end exactly at 2^32. Reject overflow before
        // either interpretation can accept a readable prefix.
        let hdr_end = eh_frame_table
            .checked_add(eh_frame_table_len)
            .filter(|&end| end - 1 <= W::MAX_ADDRESS)
            .ok_or(UnwindError::BadFrame)?;
        let hdr_bases = PointerBases {
            data_base: Some(eh_frame_table),
            ..bases
        };
        let parsed = match parse_eh_frame_hdr(&mem, eh_frame_table, hdr_end, &hdr_bases) {
            Ok(parsed) => parsed,
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Err(UnwindError::BadVersion) => return raw_scan().map(|fde| (fde, 0)),
            Err(error) => {
                return match raw_scan() {
                    Ok(fde) => Ok((fde, 0)),
                    Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
                    Err(_) => Err(error),
                };
            }
        };
        let indexed = if parsed.eh_frame_ptr == 0 {
            Err(UnwindError::NoInfo)
        } else {
            let (record_bases, gp) = if size_of::<W>() == 4 {
                (&bases, 0)
            } else {
                (&hdr_bases, eh_frame_table)
            };
            parsed
                .find_fde(&mem, None, record_bases, ip)
                .map(|fde| (fde, gp))
        };
        match indexed {
            Ok(found) => Ok(found),
            Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
            Err(error) => match raw_scan() {
                Ok(fde) => Ok((fde, 0)),
                Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
                Err(_) => Err(error),
            },
        }
    };
    let result = find_fde().map(|(fde, gp)| (fde, gp, 0));
    // SAFETY: `pi` was validated non-null above, and `write_table_proc_info` checks every
    // target-width field before writing `*pi`.
    unsafe {
        write_table_proc_info(
            pi,
            UnwDynInfoFormat::RemoteTable as c_int,
            need_unwind_info,
            result,
        )
    }
}

/// Use a DWARF row while the provider still owns its backing storage.
/// Set `skip_registered` to keep the row of a registered local procedure
/// out of the cache ([`crate::registry::DynListState::cancels_silently`]).
///
/// DWARF 5 §6.4.1 expression rules hold addresses in the CIE or FDE. The
/// consumer must finish reading those bytes before returning. The
/// consumer receives a reader for host expressions or None for target
/// memory. Keeping lookup errors separate lets backends distinguish
/// missing CFI from errors applying a valid row.
///
/// # Safety
/// `as_ptr` must be a live address space whose accessors accept `arg`.
pub unsafe fn with_frame_cfi<const N: usize, W: CAbiWord, F: Copy, R>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    lookup_ip: u64,
    skip_registered: bool,
    consume: impl FnOnce(UnwProcInfo, &CfiRegState, Option<&dyn MemoryAccess>) -> R,
) -> Result<R, UnwindError> {
    // SAFETY: The caller upholds the same contract.
    unsafe { with_located_cfi(as_ptr, arg, lookup_ip, skip_registered, &mut false, consume) }
}

/// The diagnostic name of the section that holds a DWARF row.
pub fn frame_source(registered: bool, info: &UnwProcInfo) -> FrameSource {
    if registered {
        FrameSource::Dynamic
    } else if info.flags & UNW_PI_FLAG_DEBUG_FRAME != 0 {
        FrameSource::DebugFrame
    } else {
        FrameSource::EhFrame
    }
}

/// Like [`with_frame_cfi`], and set `located` once an FDE for the address is known.
///
/// An `Err(NoInfo)` with `located` set means that reading the FDE failed with that code, not
/// that the frame has no CFI.
///
/// # Safety
/// As for [`with_frame_cfi`].
pub unsafe fn with_located_cfi<const N: usize, W: CAbiWord, F: Copy, R>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    lookup_ip: u64,
    skip_registered: bool,
    located: &mut bool,
    consume: impl FnOnce(UnwProcInfo, &CfiRegState, Option<&dyn MemoryAccess>) -> R,
) -> Result<R, UnwindError> {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Evaluate no
    // CFI through a foreign space.
    //
    // SAFETY: The caller guarantees that `as_ptr` is live; the policy and
    // register-state cache below exist only in this implementation's spaces.
    if !unsafe { UnwAddrSpace::is_own(as_ptr) } {
        return Err(UnwindError::Invalid);
    }
    // SAFETY: `as_ptr` is this implementation's own space.
    let (policy, cache, target) = unsafe {
        (
            &(*as_ptr).caching_policy,
            UnwAddrSpace::cache(as_ptr),
            (*as_ptr).cache_target(arg),
        )
    };
    // unw_create_addr_space(3) requires the same pi pointer for find and put.
    let mut release = None;
    let mut pi = UnwProcInfo {
        start_ip: W::default(),
        end_ip: W::default(),
        lsda: W::default(),
        handler: W::default(),
        gp: W::default(),
        flags: W::default(),
        format: 0,
        unwind_info_size: 0,
        unwind_info: core::ptr::null_mut(),
        extra: UnwTdepProcInfo::default(),
    };

    let ip = W::from_u64(lookup_ip);
    // SAFETY: The cursor keeps the address space and callback argument live.
    let registered = unsafe { remote_proc_info(as_ptr, ip, 1, arg, dwarf_search_unwind_table) }?;
    let mut fetch = || {
        // Look before the provider does. An entry that it finds and this
        // check misses is linked in between, which moves the list head.
        //
        // SAFETY: The caller supplies a live address space and accessor argument.
        let keep = !skip_registered || !unsafe { local_list_covers(as_ptr, arg, ip) }?;
        if let Some(info) = registered {
            pi = info;
        } else {
            // SAFETY: The caller supplies a live address space and accessor argument.
            let acc = unsafe { (*as_ptr).accessors };
            let find = acc.find_proc_info.ok_or(UnwindError::NoInfo)?;
            // SAFETY: The provider receives writable procedure info and its original argument.
            let rc = unsafe { find(as_ptr, ip, &mut pi, 1, arg) };
            // unw_create_addr_space(3): only zero is success, as for access_mem reads.
            if rc != 0 {
                return Err(lookup_error(rc));
            }
            release = acc.put_unwind_info;
        }

        *located = !pi.unwind_info.is_null() && is_dwarf_unwind_info(pi.format);
        // SAFETY: Remote providers keep their host sections readable until release.
        let row = unsafe {
            eval_proc_info_fde(as_ptr, arg, &pi, |mem, fde, bases| {
                evaluate_cfi(mem, fde, lookup_ip, bases)
            })
        }?;
        // Only metadata can outlive the provider, just as on a cache hit.
        let metadata = UnwProcInfo {
            start_ip: pi.start_ip.into(),
            end_ip: pi.end_ip.into(),
            lsda: pi.lsda.into(),
            handler: pi.handler.into(),
            gp: pi.gp.into(),
            #[cfg(target_pointer_width = "64")]
            flags: pi.flags.into() & !text::TEXT_FRAME,
            #[cfg(target_pointer_width = "32")]
            flags: pi.flags.into(),
            format: pi.format,
            unwind_info_size: 0,
            unwind_info: core::ptr::null_mut(),
            extra: pi.extra,
        };
        Ok((metadata, row, keep))
    };
    let consume = |metadata: UnwProcInfo, row: &CfiRegState| {
        frame_source(registered.is_some(), &metadata).note();
        if metadata.format == UnwDynInfoFormat::Table as c_int
            || metadata.flags & UNW_PI_FLAG_DEBUG_FRAME != 0
        {
            // SAFETY: The cursor keeps the address space live. Always copy
            // expression operands through the kernel, including after lookup.
            let host = HostMemory::new(unsafe { (*as_ptr).byte_order });
            consume(metadata, row, Some(&host))
        } else {
            consume(metadata, row, None)
        }
    };
    let result = if registered.is_some() {
        fetch().map(|(metadata, row, _)| consume(metadata, &row))
    } else {
        cache.lookup_or_fetch(policy, target, lookup_ip, fetch, consume)
    };
    if let Some(put) = release {
        // SAFETY: Only a successful find arms release. Pair it even on parse or step errors.
        unsafe { put(as_ptr, &mut pi, arg) };
    }
    result
}

/// Iterate over the DWARF rows of the FDE covering the given IP.
///
/// # Safety
/// `as_ptr` must be a live address space whose accessors accept `arg`, and the callback
/// must accept `token` and an opaque DWARF row through the `unw_reg_states_iterate(3)` ABI.
pub unsafe fn reg_states_iterate<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    lookup_ip: W,
    need: c_int,
    callback: UnwRegStatesCallback<W>,
    token: *mut c_void,
) -> c_int {
    if as_ptr.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    let Some(callback) = callback else {
        return UnwindError::Invalid.to_c_return();
    };
    // SAFETY: The caller guarantees a live address space and callback.
    let acc = unsafe { (*as_ptr).accessors };
    let mut pi = UnwProcInfo::default();
    // SAFETY: The caller supplies a live address space and callback argument.
    let registered = match unsafe {
        registration::remote_proc_info_with_guard(
            as_ptr,
            lookup_ip,
            need,
            arg,
            dwarf_search_unwind_table,
        )
    } {
        Ok(registered) => registered,
        Err(e) => return e.to_c_return(),
    };
    let mut local_guard = None;
    if let Some((info, _)) = registered {
        pi = info;
    } else {
        // SAFETY: Snapshot a local dynamic registration before lookup so
        // cancellation before or during callbacks halts CFI iteration.
        local_guard = match unsafe { registration::local_dyn_guard(as_ptr, arg, lookup_ip) } {
            Ok(guard) => guard,
            Err(e) => return e.to_c_return(),
        };
        let Some(find_pi) = acc.find_proc_info else {
            return UnwindError::NoInfo.to_c_return();
        };
        // SAFETY: Invokes find_proc_info with writable procedure info.
        let rc = unsafe { find_pi(as_ptr, lookup_ip, &mut pi, need, arg) };
        if rc != 0 {
            if local_guard.is_some_and(|guard| !guard.is_current()) {
                return UnwindError::NoInfo.to_c_return();
            }
            return UnwindError::from_c_code(rc)
                .unwrap_or(UnwindError::Unspecified)
                .to_c_return();
        }
        // A registration could have appeared between the membership check
        // and find_pi. Keep a stale guard so iteration rejects that result
        // while still pairing the successful lookup with put_unwind_info.
        local_guard = local_guard.filter(|guard| !guard.stable_miss());
    }

    let current = || {
        if let Some((_, guard)) = registered {
            // SAFETY: The address space and argument remain live through iteration.
            return unsafe { AccessorMemory::from_addr_space(as_ptr, arg) }
                .is_ok_and(|memory| guard.is_current::<W>(&memory));
        }
        if let Some(ref guard) = local_guard {
            return guard.is_current();
        }
        true
    };

    // SAFETY: Remote providers retain their sections until put, and dynamic
    // registrations are guarded by their link and generation. The caller
    // supplies a callback accepting the opaque payload and its original token.
    let rc =
        unsafe { reg_states_iterate_from_info(as_ptr, arg, &pi, Some(callback), token, current) };

    if registered.is_none()
        && need != 0
        && let Some(put_ui) = acc.put_unwind_info
    {
        // SAFETY: Releases unwind info obtained from successful `find_proc_info`.
        unsafe { put_ui(as_ptr, &mut pi, arg) };
    }

    rc
}

/// Iterate a resolved FDE. A local JIT owner may retire the table inside
/// the callback. Stop before reading the next row if its generation changed.
///
/// # Safety
/// The caller satisfies [`reg_states_iterate`] and [`eval_proc_info_fde`]
/// and retains responsibility for releasing provider-owned info.
pub unsafe fn reg_states_iterate_from_info<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    arg: *mut c_void,
    pi: &UnwProcInfo<W>,
    callback: UnwRegStatesCallback<W>,
    token: *mut c_void,
    current: impl Fn() -> bool,
) -> c_int {
    let Some(callback) = callback else {
        return UnwindError::Invalid.to_c_return();
    };
    if !current() {
        return UnwindError::NoInfo.to_c_return();
    }
    // SAFETY: The caller keeps the address space, provider data and callback
    // live. Local table reads use fault-checked copies throughout.
    let res = unsafe {
        eval_proc_info_fde(as_ptr, arg, pi, |mem, fde, bases| {
            // Only a local ELF32 alias can have a shortened public
            // range. Keep an omitted provider start_ip out of this path.
            let limit = fde.end_ip;
            #[cfg(target_pointer_width = "32")]
            let limit = if local_alias(pi, (*as_ptr).is_local) {
                limit.min(pi.end_ip.into())
            } else {
                limit
            };
            Ok(iterate_saved_states_until(
                mem,
                fde,
                limit,
                bases,
                pi.format,
                &current,
                |data, size, start, end| {
                    callback(token, data, size, W::from_u64(start), W::from_u64(end))
                },
            ))
        })
    };
    match res {
        Ok(rc) => rc,
        Err(_) if !current() => UnwindError::NoInfo.to_c_return(),
        Err(e) => e.to_c_return(),
    }
}

/// Interpret a resolved FDE and pass self-contained rows to `callback`.
/// The row pointer is valid only during the call. A retired table can
/// cause a read or decoding error before a row reaches the callback.
pub fn iterate_saved_states(
    mem: &dyn MemoryAccess,
    fde: &FdeInfo,
    bases: &PointerBases,
    format: c_int,
    current: impl Fn() -> bool,
    callback: impl FnMut(*mut c_void, usize, u64, u64) -> c_int,
) -> c_int {
    iterate_saved_states_until(mem, fde, fde.end_ip, bases, format, current, callback)
}

fn iterate_saved_states_until(
    mem: &dyn MemoryAccess,
    fde: &FdeInfo,
    limit: u64,
    bases: &PointerBases,
    format: c_int,
    current: impl Fn() -> bool,
    mut callback: impl FnMut(*mut c_void, usize, u64, u64) -> c_int,
) -> c_int {
    let retired = UnwindError::NoInfo.to_c_return();
    if !current() {
        return retired;
    }
    let mut stop = None;
    let result = evaluate_cfi_ranges(mem, fde, bases, |start, end, row| {
        if !current() {
            return retired;
        }
        emit_saved_state(mem, format, row, |data, size| {
            if !current() {
                return retired;
            }
            let rc = callback(data, size, start, end.min(limit));
            if rc != 0 {
                // A user stop takes precedence even if that callback cancelled.
                stop = Some(rc);
                return rc;
            }
            // Do not decode rows beyond the alias or read a retired
            // table after delivery of its final row.
            if limit < fde.end_ip && end >= limit {
                stop = Some(0);
                return retired;
            }
            if current() {
                return 0;
            }
            if end == fde.end_ip {
                stop = Some(0);
            }
            retired
        })
    });
    if let Some(rc) = stop {
        return rc;
    }
    match result {
        Ok(0) => 0,
        // CFI decoding returns Err, expression copying returns a C error.
        _ if !current() => retired,
        Ok(rc) => rc,
        Err(e) => e.to_c_return(),
    }
}
