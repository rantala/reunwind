// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Program header lookup for the object that contains an address.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod dl_find_object;
#[cfg(target_pointer_width = "64")]
pub(crate) mod live;

use core::ffi::{c_int, c_void};

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::parse_eh_frame_hdr;
use reunwind_dwarf::pe::{DW_EH_PE_DATAREL, DW_EH_PE_SDATA4, DW_EH_PE_SDATA8, PointerBases};
use reunwind_elf::{PT_DYNAMIC, PT_GNU_EH_FRAME, PT_LOAD};

/// `struct dl_phdr_info` (`dl_iterate_phdr(3)`, `<link.h>`). Its `dlpi_phdr`
/// points to native ELF program headers (`ElfW(Phdr)`, System V gABI, ELF Ch. 5);
/// `libc` selects the 32-bit or 64-bit form, and `ElfW(Addr)` is pointer-sized.
type DlPhdrInfo = libc::dl_phdr_info;

/// Size of the original record, which ends with `dlpi_phnum`. `dl_iterate_phdr(3)`: later
/// fields exist only when the size passed to the callback covers them.
const DL_PHDR_INFO_PREFIX: usize =
    core::mem::offset_of!(DlPhdrInfo, dlpi_phnum) + size_of::<libc::Elf64_Half>();

/// A segment of the loaded object that contains an address in the current process.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ObjectSegment {
    /// Runtime load bias (dlpi_addr).
    pub load_bias: u64,
    /// Runtime address and byte size of PT_DYNAMIC, if present.
    pub dynamic: Option<(u64, u64)>,
    /// Optional loaded EH frame header and exception index (LSB Core §10.6 and AAELF32 §6).
    #[cfg(any(target_arch = "arm", target_arch = "x86"))]
    pub eh_frame_hdr: Option<(u64, u64)>,
    #[cfg(target_arch = "arm")]
    pub arm_exidx: Option<(u64, u64)>,
    /// Lowest mapped `PT_LOAD` runtime address of the object.
    pub start_ip: u64,
    /// Highest mapped `PT_LOAD` runtime end address of the object.
    pub end_ip: u64,
    /// Runtime address of the segment (`dlpi_addr + p_vaddr`).
    pub vaddr: u64,
    /// Size of the segment in memory (`p_memsz`).
    pub memsz: u64,
}

impl ObjectSegment {
    /// Whether the loader already added the bias to a `DT_PLTGOT` read from memory.
    ///
    /// glibc relocates a writable dynamic section in place (System V gABI Ch. 5, Dynamic
    /// Section, leaves this open). musl keeps the link-time address, which can also fall inside
    /// the mapping when the bias is smaller than the object. So does FreeBSD (`digest_dynamic`
    /// in its rtld only reads the entry).
    pub fn pltgot_is_relocated(&self, got: u64) -> bool {
        !cfg!(any(target_env = "musl", target_os = "freebsd"))
            && (self.start_ip..self.end_ip).contains(&got)
    }
}

/// A search for the segment of type `p_type` in the object holding `ip`. `inspect` runs inside
/// the `dl_iterate_phdr` callback, while the loader keeps the object mapped.
struct SegmentSearch<T> {
    ip: u64,
    p_type: u32,
    inspect: fn(ObjectSegment) -> Option<T>,
    result: Option<T>,
}

// SAFETY: Both iterators supply a dl_phdr_info prefix of size bytes and
// pass back the exclusive SegmentSearch<T> pointer for the synchronous call.
unsafe extern "C" fn segment_search_cb<T>(
    info: *mut DlPhdrInfo,
    size: usize,
    data: *mut c_void,
) -> c_int {
    if info.is_null() || data.is_null() || size < DL_PHDR_INFO_PREFIX {
        return 0;
    }
    // SAFETY: `data` points to `SegmentSearch<T>`. The record holds the prefix, but a reference
    // to it could cover fields that a custom iterator did not supply.
    let (ctx, load_addr, phdr, phnum) = unsafe {
        (
            &mut *data.cast::<SegmentSearch<T>>(),
            (&raw const (*info).dlpi_addr).read(),
            (&raw const (*info).dlpi_phdr).read(),
            (&raw const (*info).dlpi_phnum).read(),
        )
    };
    if phdr.is_null() || phnum == 0 {
        return 0;
    }
    // SAFETY: `dlpi_phdr` points to an array of `dlpi_phnum` native program headers.
    let phdrs = unsafe { core::slice::from_raw_parts(phdr, usize::from(phnum)) };

    #[allow(
        clippy::unnecessary_cast,
        reason = "`dlpi_addr` is `u32` on 32-bit targets"
    )]
    let base = load_addr as u64;
    let mut dynamic = None;
    #[cfg(any(target_arch = "arm", target_arch = "x86"))]
    let mut eh_frame_hdr = None;
    #[cfg(target_arch = "arm")]
    let mut arm_exidx = None;
    let mut ip_in_obj = false;
    let mut seg_start = u64::MAX;
    let mut seg_end = 0u64;
    let mut segment: Option<(u64, u64)> = None;
    for phdr in phdrs {
        #[allow(
            clippy::useless_conversion,
            reason = "the fields are `u32` on 32-bit targets"
        )]
        let memsz = u64::from(if phdr.p_type == PT_GNU_EH_FRAME {
            // LSB Core 5.0 §10.6.2. Only file-backed bytes in the
            // loaded segment can hold search table entries.
            phdr.p_memsz.min(phdr.p_filesz)
        } else {
            phdr.p_memsz
        });
        // System V gABI Ch. 5, Base Address. Apply the bias before
        // widening ELF32 addresses, just as Elf32File::runtime_load_bounds
        // does. For ELF64 a negative bias is encoded in dlpi_addr.
        #[cfg(target_pointer_width = "32")]
        let vaddr = u64::from(load_addr.wrapping_add(phdr.p_vaddr));
        #[cfg(target_pointer_width = "64")]
        let Some(vaddr) = phdr.p_vaddr.checked_add_signed(base as i64) else {
            continue;
        };
        #[cfg(any(target_arch = "arm", target_arch = "x86"))]
        if phdr.p_type == PT_GNU_EH_FRAME {
            eh_frame_hdr = Some((vaddr, memsz));
        }
        #[cfg(target_arch = "arm")]
        if phdr.p_type == reunwind_elf::PT_ARM_EXIDX {
            arm_exidx = Some((vaddr, memsz));
        }
        if phdr.p_type == PT_DYNAMIC {
            dynamic = Some((vaddr, memsz));
        }
        if phdr.p_type == PT_LOAD && memsz != 0 {
            // An end address past `u64::MAX` wraps to a low address; such a segment
            // cannot contain `ip`, so it contributes no range.
            if let Some(hi) = vaddr.checked_add(memsz) {
                seg_start = seg_start.min(vaddr);
                seg_end = seg_end.max(hi);
                ip_in_obj |= ctx.ip >= vaddr && ctx.ip < hi;
            }
        }
        if phdr.p_type == ctx.p_type && segment.is_none() {
            segment = Some((vaddr, memsz));
        }
    }
    let (true, Some((vaddr, memsz))) = (ip_in_obj, segment) else {
        return 0;
    };
    ctx.result = (ctx.inspect)(ObjectSegment {
        load_bias: base,
        dynamic,
        #[cfg(any(target_arch = "arm", target_arch = "x86"))]
        eh_frame_hdr,
        #[cfg(target_arch = "arm")]
        arm_exidx,
        start_ip: seg_start,
        end_ip: seg_end,
        vaddr,
        memsz,
    });
    c_int::from(ctx.result.is_some())
}

// SAFETY: unw_set_iterate_phdr_function(3) uses an opaque pointer for
// dl_phdr_info. The hook must follow dl_iterate_phdr(3) and forward data.
unsafe extern "C" fn raw_segment_search_cb<T>(
    info: *mut c_void,
    size: usize,
    data: *mut c_void,
) -> c_int {
    // SAFETY: The hook supplies the same record and context as the native
    // iterator. Only the declared type of its first argument differs.
    unsafe { segment_search_cb::<T>(info.cast(), size, data) }
}

// SAFETY: A supplied iterator must meet the contract of RawIteratePhdrFunc.
unsafe fn search_segment<T>(
    ip: u64,
    p_type: u32,
    custom_iter: Option<RawIteratePhdrFunc>,
    inspect: fn(ObjectSegment) -> Option<T>,
) -> Option<T> {
    let mut ctx = SegmentSearch {
        ip,
        p_type,
        inspect,
        result: None,
    };
    if let Some(iter_fn) = custom_iter {
        // SAFETY: The caller guarantees a synchronous hook. Its typed adapter
        // receives the live stack context for this exact T.
        unsafe {
            iter_fn(Some(raw_segment_search_cb::<T>), (&raw mut ctx).cast());
        }
    } else {
        // SAFETY: `segment_search_cb` and `&mut ctx` remain valid for the duration of
        // `dl_iterate_phdr`.
        unsafe {
            libc::dl_iterate_phdr(
                Some(segment_search_cb::<T>),
                (&raw mut ctx).cast::<c_void>(),
            );
        }
    }
    ctx.result
}

/// Locate the segment of type `p_type` (for example `PT_GNU_EH_FRAME`) in the object that
/// contains `ip` in the current process, optionally using a caller-supplied `dl_iterate_phdr`
/// hook (`unw_set_iterate_phdr_function`). [`find_segment_for_ip`] needs no hook.
///
/// ```compile_fail,E0133
/// reunwind_os::phdr::find_segment_for_ip_with(0, 1, None);
/// ```
///
/// # Safety
/// SAFETY: A supplied iterator must meet the contract of [`RawIteratePhdrFunc`].
pub unsafe fn find_segment_for_ip_with(
    ip: u64,
    p_type: u32,
    custom_iter: Option<RawIteratePhdrFunc>,
) -> Option<ObjectSegment> {
    // SAFETY: Forwards the caller's iterator.
    unsafe { search_segment(ip, p_type, custom_iter, Some) }
}

/// Locate the segment of type `p_type` in the object that contains `ip` in the current process.
pub fn find_segment_for_ip(ip: u64, p_type: u32) -> Option<ObjectSegment> {
    // SAFETY: There is no custom iterator.
    unsafe { find_segment_for_ip_with(ip, p_type, None) }
}

/// `.eh_frame_hdr` binary search table located for an instruction pointer in the current process.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EhFrameHdrMatch {
    /// Lowest mapped `PT_LOAD` runtime address of the containing ELF object.
    pub start_ip: u64,
    /// Highest mapped `PT_LOAD` runtime end address of the containing ELF object.
    pub end_ip: u64,
    /// Runtime address of `.eh_frame_hdr` (`segbase` for `DW_EH_PE_datarel`).
    pub segbase: u64,
    /// Runtime address of the sorted FDE lookup table immediately following the header.
    pub table_data: u64,
    /// Number of FDE entries in the lookup table.
    pub fde_count: u64,
    /// Whether the declared pairs fill the header. Duplicate starts can
    /// be absent even from an index with no spare slots.
    pub is_complete: bool,
    /// `true` for 64-bit `sdata8` entries (`DW_EH_PE_datarel | DW_EH_PE_sdata8`),
    /// `false` for standard 32-bit `sdata4` entries (`DW_EH_PE_datarel | DW_EH_PE_sdata4`).
    pub is_64bit_table: bool,
}

/// Bounded, fault-free reader for parsing `.eh_frame_hdr` inside the current process.
///
/// Reads are confined to `[start, end)` (the segment's `p_memsz` range) and delegated to
/// [`crate::mem_validate::LocalMemory`], so a short or crafted `PT_GNU_EH_FRAME` segment
/// yields an error instead of faulting the host process.
struct LocalHdrMem {
    start: u64,
    end: u64,
    inner: crate::mem_validate::BufferedLocalMemory,
}

impl LocalHdrMem {
    fn new(start: u64, memsz: u64) -> Option<Self> {
        Some(Self {
            start,
            end: start.checked_add(memsz)?,
            inner: crate::mem_validate::BufferedLocalMemory::new(),
        })
    }

    fn in_bounds(&self, addr: u64, size: u64) -> bool {
        addr >= self.start && addr.checked_add(size).is_some_and(|end| end <= self.end)
    }
}

impl MemoryAccess for LocalHdrMem {
    fn byte_order(&self) -> reunwind_core::ByteOrder {
        self.inner.byte_order()
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        if !self.in_bounds(addr, 1) {
            return Err(UnwindError::Invalid);
        }
        self.inner.read_u8(addr)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        if !self.in_bounds(addr, 2) {
            return Err(UnwindError::Invalid);
        }
        self.inner.read_u16(addr)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        if !self.in_bounds(addr, 4) {
            return Err(UnwindError::Invalid);
        }
        self.inner.read_u32(addr)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        if !self.in_bounds(addr, 8) {
            return Err(UnwindError::Invalid);
        }
        self.inner.read_u64(addr)
    }
}

/// Parse the `.eh_frame_hdr` segment in local memory into its search table.
fn parse_eh_frame_segment(segment: ObjectSegment) -> Option<EhFrameHdrMatch> {
    parse_table(
        segment.start_ip,
        segment.end_ip,
        segment.vaddr,
        segment.memsz,
    )
}

fn parse_table(start_ip: u64, end_ip: u64, eh_hdr_addr: u64, size: u64) -> Option<EhFrameHdrMatch> {
    let mem = LocalHdrMem::new(eh_hdr_addr, size)?;
    let mut bases = PointerBases::new_64(Some(eh_hdr_addr));
    // `DW_EH_PE_absptr` is a native pointer (LSB Core 5.0 §10.5.1).
    bases.addr_size = size_of::<usize>() as u8;
    // The shared parser clamps an over-long count to the segment, so the
    // entries it reports are always in bounds for LocalHdrMem reads.
    let parsed = parse_eh_frame_hdr(&mem, eh_hdr_addr, mem.end, &bases).ok()?;
    let table = parsed.table.filter(|table| !table.lost_all_pairs())?;
    // EhFrameHdrMatch feeds the RemoteTable dyn-info ABI, which expresses
    // only data-relative tables.
    let is_64bit_table = match table.encoding {
        encoding if encoding == DW_EH_PE_DATAREL | DW_EH_PE_SDATA4 => false,
        encoding if encoding == DW_EH_PE_DATAREL | DW_EH_PE_SDATA8 => true,
        _ => return None,
    };
    Some(EhFrameHdrMatch {
        start_ip,
        end_ip,
        segbase: eh_hdr_addr,
        table_data: table.addr,
        fde_count: table.count,
        is_complete: table.is_complete(),
        is_64bit_table,
    })
}

/// Custom `dl_iterate_phdr`-compatible iterator callback function pointer type
/// matching `unw_iterate_phdr_func_t` (`libunwind-common.h`).
///
/// As with `dl_iterate_phdr(3)`, the function must call `cb` only before it returns, on the
/// calling thread and with the `data` it received. Each record must be valid for the size passed
/// with it. The headers it names, and the segments they describe, must stay mapped during that
/// call.
pub type RawIteratePhdrFunc = unsafe extern "C" fn(
    cb: Option<unsafe extern "C" fn(*mut c_void, usize, *mut c_void) -> c_int>,
    data: *mut c_void,
) -> c_int;

/// Locate the `PT_GNU_EH_FRAME` segment covering `ip` without taking the loader lock or
/// opening the backing file on disk.
#[cfg(target_pointer_width = "64")]
pub(crate) fn live_eh_frame_segment(ip: u64) -> Option<ObjectSegment> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    return dl_find_object::find_segment(ip);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return live::find(ip);
}

/// Locate the `.eh_frame_hdr` binary search table covering `ip` in the current process,
/// optionally using a caller-supplied `dl_iterate_phdr` hook (`unw_set_iterate_phdr_function`).
/// [`find_eh_frame_hdr_for_ip`] needs no hook.
///
/// ```compile_fail,E0133
/// reunwind_os::phdr::find_eh_frame_hdr_for_ip_with(0, None);
/// ```
///
/// # Safety
/// SAFETY: A supplied iterator must meet the contract of [`RawIteratePhdrFunc`].
pub unsafe fn find_eh_frame_hdr_for_ip_with(
    ip: u64,
    custom_iter: Option<RawIteratePhdrFunc>,
) -> Option<EhFrameHdrMatch> {
    // glibc and FreeBSD's rtld hold loader locks across dl_iterate_phdr callbacks. A
    // signal handler must be able to unwind meanwhile.
    #[cfg(target_pointer_width = "64")]
    if custom_iter.is_none() {
        return parse_eh_frame_segment(live_eh_frame_segment(ip)?);
    }
    // SAFETY: Forwards the caller's iterator.
    unsafe { search_segment(ip, PT_GNU_EH_FRAME, custom_iter, parse_eh_frame_segment) }
}

/// Locate the `.eh_frame_hdr` binary search table covering `ip` in the current process.
pub fn find_eh_frame_hdr_for_ip(ip: u64) -> Option<EhFrameHdrMatch> {
    // SAFETY: There is no custom iterator.
    unsafe { find_eh_frame_hdr_for_ip_with(ip, None) }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    #[cfg(target_pointer_width = "64")]
    type NativePhdr = libc::Elf64_Phdr;
    #[cfg(target_pointer_width = "32")]
    type NativePhdr = libc::Elf32_Phdr;

    #[cfg(not(target_arch = "arm"))]
    #[test]
    fn finds_eh_frame_hdr_for_own_function() {
        let addr = find_eh_frame_hdr_for_ip as *const () as usize as u64;
        let found = find_eh_frame_hdr_for_ip(addr).expect("expected PT_GNU_EH_FRAME for test bin");
        assert!(found.start_ip <= addr && addr < found.end_ip);
        assert!(found.fde_count > 0);
    }

    #[test]
    fn empty_reads_outside_the_mapping_succeed() {
        // LocalHdrMem uses the default MemoryAccess::read_bytes implementation.
        let header = LocalHdrMem::new(1, 8).unwrap();
        let slice = reunwind_core::SliceMemory::new(1, &[0; 8]);
        for addr in [0, u64::MAX] {
            assert_eq!(header.read_bytes(addr, &mut []), Ok(()));
            assert_eq!(header.inner.read_bytes(addr, &mut []), Ok(()));
            assert_eq!(slice.read_bytes(addr, &mut []), Ok(()));
        }
    }

    /// LSB Core 5.0 §10.6.2 header: version, udata4 pointers, then a table.
    fn indexed_header(table_enc: u8, count: u32, entry_bytes: usize) -> Vec<u8> {
        let mut bytes = std::vec![
            1,
            reunwind_dwarf::pe::DW_EH_PE_UDATA4,
            reunwind_dwarf::pe::DW_EH_PE_UDATA4,
            table_enc,
        ];
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.resize(bytes.len() + entry_bytes, 0);
        bytes
    }

    struct Mapped {
        ptr: *mut u8,
        len: usize,
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            if !self.ptr.is_null() && self.len != 0 {
                // SAFETY: `ptr` came from mmap of `len` bytes.
                unsafe { libc::munmap(self.ptr.cast(), self.len) };
            }
        }
    }

    fn map_bytes(bytes: &[u8]) -> Mapped {
        // SAFETY: Anonymous private mapping. Nothing else aliases it until the copy.
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                bytes.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(!ptr.is_null() && ptr != libc::MAP_FAILED);
        // SAFETY: The mapping is writable and exactly `bytes.len()` long.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast(), bytes.len()) };
        Mapped {
            ptr: ptr.cast(),
            len: bytes.len(),
        }
    }

    #[test]
    fn table_count_clamps_to_sdata4_and_sdata8_entries() {
        // The page stays mapped past the declared segment so a missing
        // bounds check would still be able to read the extra entries.
        let page = 4096usize;
        let mut image = std::vec![0u8; page];
        let cases = [
            (DW_EH_PE_DATAREL | DW_EH_PE_SDATA4, 8u64, false),
            (DW_EH_PE_DATAREL | DW_EH_PE_SDATA8, 16, true),
        ];
        for (encoding, stride, is_64) in cases {
            let count = 2u32;
            let exact = 12 + count as usize * stride as usize;
            let header = indexed_header(encoding, count, exact - 12);
            image[..header.len()].copy_from_slice(&header);
            let mapped = map_bytes(&image);
            let addr = mapped.ptr as u64;
            let found = parse_table(0, 1, addr, exact as u64).expect("exact table");
            assert_eq!(found.fde_count, u64::from(count));
            assert_eq!(found.table_data, addr + 12);
            assert_eq!(found.is_64bit_table, is_64);
            // One byte short of the second entry: the count clamps to the
            // entries inside the segment instead of reading past them or
            // rejecting the table outright (the eh-hdr-long fixture).
            let found = parse_table(0, 1, addr, exact as u64 - 1).expect("clamped table");
            assert_eq!(found.fde_count, 1);
            // A count that fits the page but not the declared segment.
            let huge = indexed_header(encoding, 100, exact - 12);
            image[..huge.len()].copy_from_slice(&huge);
            let mapped = map_bytes(&image);
            let found = parse_table(0, 1, mapped.ptr as u64, exact as u64).expect("clamped table");
            assert_eq!(found.fde_count, u64::from(count));
        }
        let empty = indexed_header(DW_EH_PE_DATAREL | DW_EH_PE_SDATA4, 0, 0);
        image[..empty.len()].copy_from_slice(&empty);
        let mapped = map_bytes(&image);
        let found = parse_table(0, 1, mapped.ptr as u64, empty.len() as u64).unwrap();
        assert_eq!(found.fde_count, 0);
    }

    #[test]
    fn hdr_reader_rejects_out_of_bounds_and_overflow() {
        // Zero-size segment: no read is in bounds, so parsing fails instead of faulting.
        let seg = ObjectSegment {
            load_bias: 0,
            dynamic: None,
            #[cfg(any(target_arch = "arm", target_arch = "x86"))]
            eh_frame_hdr: None,
            #[cfg(target_arch = "arm")]
            arm_exidx: None,
            start_ip: 0,
            end_ip: 0,
            vaddr: 0x1000,
            memsz: 0,
        };
        assert!(parse_eh_frame_segment(seg).is_none());
        let mem = LocalHdrMem::new(0x1000, 4).expect("small segment");
        assert!(mem.read_u8(0x0fff).is_err());
        assert!(mem.read_u32(0x1002).is_err());
        // Segment end past `u64::MAX` is rejected at construction.
        assert!(LocalHdrMem::new(u64::MAX - 1, 4).is_none());
    }

    /// Allocate only the record prefix, so Miri rejects any access past `dlpi_phnum`.
    #[test]
    fn search_cb_accepts_the_original_record() {
        // SAFETY: Zero is valid for every field of the C structures.
        let mut phdrs: [NativePhdr; 2] = unsafe { core::mem::zeroed() };
        for (phdr, (kind, vaddr)) in phdrs
            .iter_mut()
            .zip([(PT_LOAD, 0), (PT_GNU_EH_FRAME, 0x40)])
        {
            phdr.p_type = kind;
            phdr.p_vaddr = vaddr;
            phdr.p_filesz = 0x80;
            phdr.p_memsz = 0x80;
        }
        for (size, found) in [
            (DL_PHDR_INFO_PREFIX, true),
            (DL_PHDR_INFO_PREFIX - 1, false),
        ] {
            let layout =
                std::alloc::Layout::from_size_align(size, align_of::<DlPhdrInfo>()).unwrap();
            let mut ctx = SegmentSearch {
                ip: 0x1010,
                p_type: PT_GNU_EH_FRAME,
                inspect: Some,
                result: None,
            };
            // SAFETY: The complete record is written only when it fits. The callback checks the
            // size before it reads a field, and the allocation is released once.
            let rc = unsafe {
                let info = std::alloc::alloc_zeroed(layout).cast::<DlPhdrInfo>();
                assert!(!info.is_null());
                if found {
                    (&raw mut (*info).dlpi_addr).write(0x1000);
                    (&raw mut (*info).dlpi_phdr).write(phdrs.as_ptr());
                    (&raw mut (*info).dlpi_phnum).write(2);
                }
                let rc = segment_search_cb::<ObjectSegment>(info, size, (&raw mut ctx).cast());
                std::alloc::dealloc(info.cast(), layout);
                rc
            };
            assert_eq!(rc, c_int::from(found));
            assert_eq!(ctx.result.map(|s| s.vaddr), found.then_some(0x1040));
        }
    }

    #[test]
    fn search_cb_rejects_short_info() {
        let mut ctx = SegmentSearch::<Option<()>> {
            ip: 0,
            p_type: 0,
            inspect: |_| None,
            result: None,
        };
        let byte = 0u8;
        // SAFETY: the callback must return before dereferencing `info` when `size` is short.
        let rc = unsafe {
            segment_search_cb::<Option<()>>(
                (&raw const byte).cast_mut().cast::<DlPhdrInfo>(),
                0,
                (&raw mut ctx).cast::<c_void>(),
            )
        };
        assert_eq!(rc, 0);
    }

    #[cfg(target_arch = "arm")]
    #[test]
    fn finds_arm_exidx_for_own_function() {
        let addr = find_segment_for_ip as *const () as usize as u64;
        let found = find_segment_for_ip(addr, reunwind_elf::PT_ARM_EXIDX).expect("PT_ARM_EXIDX");
        assert!(found.start_ip <= addr && addr < found.end_ip);
        // Each `.ARM.exidx` entry is two words (EHABI32 §5).
        assert!(found.memsz >= 8 && found.memsz.is_multiple_of(8));
    }
}
