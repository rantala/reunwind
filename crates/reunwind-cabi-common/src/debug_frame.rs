// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Process-lifetime storage for native, indexed DWARF debug-frame tables.

use core::ffi::{CStr, c_char, c_int};
use core::sync::atomic::{AtomicPtr, Ordering};
use core::{ptr, slice};

use crate::abi::CAbiWord;

#[cfg(target_pointer_width = "32")]
type UnwWord = u32;
#[cfg(target_pointer_width = "64")]
type UnwWord = u64;
type UnwDynInfo = reunwind_core::UnwDynInfo<UnwWord>;

use reunwind_core::{SliceMemory, UnwDynInfoFormat, UnwDynInfoUnion, UnwDynTableInfo, UnwindError};
use reunwind_dwarf::eh_frame::{search_entries, visit_section_fdes};
use reunwind_dwarf::{DebugFrameSection, FdeInfo, PointerBases, parse_fde};
use reunwind_elf::CompressedSection;
use reunwind_os_linux::maps::{FileId, MappedElf};
use reunwind_os_linux::mmap_pool;

// Arm and AArch64 libunwind.abi: unw_debug_frame_list and its eight-byte table_entry.
#[repr(C)]
struct Descriptor {
    start: UnwWord,
    end: UnwWord,
    frame: *mut u8,
    size: usize,
    index: *mut [u32; 2],
    index_size: usize,
    next: *mut Descriptor,
    // Outside the public descriptor. The kept section that this one was made from, if any.
    source: *const u8,
    // On i386 and Arm, UNW_DYN_ALIAS can
    // replace both runtime PCs before the generic library parses the FDE.
    #[cfg(target_pointer_width = "32")]
    bias: u32,
}

// The public list ends with next, including for ELF32 with private storage.
const TABLE_WORDS: usize =
    (core::mem::offset_of!(Descriptor, next) + size_of::<*mut Descriptor>()) / size_of::<UnwWord>();

/// Read the retained template's load bias across the local/generic library
/// boundary. The registry itself is private to the library that published it.
#[cfg(target_pointer_width = "32")]
pub(crate) fn alias_bias(section: u64) -> Result<u64, UnwindError> {
    let offset = size_of::<Descriptor>() - core::mem::offset_of!(Descriptor, bias);
    let at = section
        .checked_sub(offset as u64)
        .ok_or(UnwindError::BadFrame)?;
    reunwind_os_linux::mem_validate::read_u32(at)
        .map(u64::from)
        .ok_or(UnwindError::BadFrame)
}

static HEAD: AtomicPtr<Descriptor> = AtomicPtr::new(ptr::null_mut());

impl Descriptor {
    fn bytes(&self) -> &[u8] {
        // SAFETY: Each descriptor owns its adjacent immutable section bytes.
        unsafe { slice::from_raw_parts(self.frame, self.size) }
    }

    fn lookup(&self, ip: u64, bias: u64) -> Result<(FdeInfo, u64, c_int), UnwindError> {
        let base = self.frame as usize as u64;
        if self.index_size == 0 {
            // Fixed-address ELF64 executables may place code above 4 GiB.
            // Only private local lookups retain sections without a public index.
            let fde = reunwind_dwarf::eh_frame::scan_section_for_fde(
                &SliceMemory::new(base, self.bytes()),
                base,
                self.size as u64,
                true,
                bias,
                &PointerBases::new_64(None),
                ip,
            )?;
            return Ok((fde, base, self.size as c_int));
        }
        // System V gABI Ch. 5, Base Address. The index stores link-time
        // PCs. Widen the subtraction so even the most negative ELF64 bias
        // can be removed without negating it in a signed word.
        let relative = if cfg!(target_pointer_width = "32") {
            u64::from((ip as u32).wrapping_sub(bias as u32))
        } else {
            u64::try_from(i128::from(ip) - i128::from(bias as i64))
                .map_err(|_| UnwindError::NoInfo)?
        };
        // SAFETY: Publication follows initialization and sorting of every index entry.
        let index = unsafe { slice::from_raw_parts(self.index, self.index_size / 8) };
        let section = DebugFrameSection {
            start: base,
            len: self.size as u64,
        };
        let relocate = |addr: u64| {
            if cfg!(target_pointer_width = "32") {
                Ok(u64::from((addr as u32).wrapping_add(bias as u32)))
            } else {
                addr.checked_add_signed(bias as i64)
                    .ok_or(UnwindError::BadFrame)
            }
        };
        let fde = search_entries(
            index.len() as u64,
            relative,
            // Every FDE of the section was indexed.
            true,
            |at| {
                let [start, offset] = index
                    .get(at as usize)
                    .copied()
                    .ok_or(UnwindError::BadFrame)?;
                Ok((start.into(), base + u64::from(offset)))
            },
            |addr| {
                let mut fde = parse_fde(
                    &SliceMemory::new(base, self.bytes()),
                    addr,
                    Some(section),
                    &PointerBases {
                        addr_size: size_of::<UnwWord>() as u8,
                        ..PointerBases::new_64(None)
                    },
                )?;
                fde.expression_bias = bias;
                fde.start_ip = relocate(fde.start_ip)?;
                fde.end_ip = relocate(fde.end_ip)?;
                (fde.start_ip..fde.end_ip)
                    .contains(&ip)
                    .then_some(fde)
                    .ok_or(UnwindError::NoInfo)
            },
        )?;
        Ok((fde, base, self.size as c_int))
    }
}

fn descriptors(head: *mut Descriptor) -> impl Iterator<Item = &'static Descriptor> {
    // SAFETY: Published nodes are immutable and kept for the process lifetime.
    core::iter::successors(unsafe { head.as_ref() }, |node| unsafe {
        node.next.as_ref()
    })
}

#[derive(PartialEq)]
enum Index {
    Required,
    #[cfg(target_arch = "loongarch64")]
    Optional,
    Raw,
}

/// The public ELF discovery ABI has no release callback for a second
/// mapping. Share identical immutable sections across loads and biases.
/// The target may have a different byte order, so leave parsing to search.
pub(crate) fn retain_raw(bytes: &[u8]) -> Option<&'static [u8]> {
    let node = retain(bytes, 0, 0, 0, Index::Raw)?;
    // SAFETY: Published descriptors and their adjacent bytes are immortal.
    Some(unsafe { &*node }.bytes())
}

/// The sections that perf-style discovery has found, by file. It names the file again for
/// each frame, and the ABI has no handle to keep instead.
struct FileSection {
    next: *mut Self,
    file: FileId,
    section: &'static [u8],
}

static FILES: AtomicPtr<FileSection> = AtomicPtr::new(ptr::null_mut());

fn known_section(file: FileId) -> Option<&'static [u8]> {
    let head = FILES.load(Ordering::Acquire);
    // SAFETY: Published nodes are immutable and kept for the process lifetime.
    core::iter::successors(unsafe { head.as_ref() }, |node| unsafe {
        node.next.as_ref()
    })
    .find(|node| node.file == file)
    .map(|node| node.section)
}

/// Return a kept copy of the `.debug_frame` in `image` itself, decompressed if needed.
pub(crate) fn kept_section(image: &MappedElf) -> Option<&'static [u8]> {
    let file = image.file_id();
    if let Some(section) = file.and_then(known_section) {
        return Some(section);
    }
    let section = match section(image) {
        Some(bytes) => retain_raw(bytes)?,
        None => decompressed_section(image)?,
    };
    if let Some(file) = file
        && let Some(node) = mmap_pool::alloc_zeroed::<FileSection>()
    {
        let mut next = FILES.load(Ordering::Acquire);
        loop {
            // SAFETY: This call owns the node until its publication. Another thread may
            // publish the same file, which is harmless.
            unsafe {
                node.write(FileSection {
                    next,
                    file,
                    section,
                });
            }
            match FILES.compare_exchange(next, node, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(head) => next = head,
            }
        }
    }
    Some(section)
}

fn retain(
    bytes: &[u8],
    start: UnwWord,
    end: UnwWord,
    bias: UnwWord,
    mode: Index,
) -> Option<*mut Descriptor> {
    retain_from(bytes, ptr::null(), start, end, bias, mode)
}

/// Publish a descriptor of `bytes`. A non-null `source` is their address, and tells that they
/// are kept for the process lifetime, so equal contents need no comparison.
fn retain_from(
    bytes: &[u8],
    source: *const u8,
    start: UnwWord,
    end: UnwWord,
    _bias: UnwWord,
    mode: Index,
) -> Option<*mut Descriptor> {
    if bytes.is_empty() || bytes.len() > c_int::MAX as usize {
        return None;
    }
    let mut head = HEAD.load(Ordering::Acquire);
    let same = |d: &&Descriptor| {
        #[cfg(target_pointer_width = "32")]
        if d.bias != _bias {
            return false;
        }
        (mode != Index::Required || d.index_size != 0)
            && d.start == start
            && d.end == end
            && d.source == source
            && (!source.is_null() || d.bytes() == bytes)
    };
    if let Some(node) = descriptors(head).find(same) {
        return Some(ptr::from_ref(node).cast_mut());
    }
    // On 32-bit targets, alias_bias expects the section behind the descriptor.
    let share = cfg!(target_pointer_width = "64") && !source.is_null();
    let copied = if share { 0 } else { bytes.len() };
    // Another load of the same section has the same index of link-time addresses.
    let indexed = descriptors(head).find(|d| share && d.source == source && d.index_size != 0);
    // Each DWARF FDE contains at least its length and CIE pointer (DWARF 5 §6.4.1).
    let capacity = if mode == Index::Raw || indexed.is_some() {
        0
    } else {
        bytes.len() / 8
    };
    let index_at = size_of::<Descriptor>().checked_add(copied.next_multiple_of(8))?;
    let total = index_at.checked_add(capacity * 8)?;
    if total > isize::MAX as usize {
        return None;
    }
    let allocation = mmap_pool::alloc_bytes(total)?;
    let node = allocation.cast::<Descriptor>();
    // SAFETY: Section and index occupy disjoint, aligned extents of the new mapping.
    let (frame, index) = unsafe {
        let frame = if share {
            source
        } else {
            let frame = node.add(1).cast::<u8>();
            ptr::copy_nonoverlapping(bytes.as_ptr(), frame, bytes.len());
            frame.cast_const()
        };
        (
            slice::from_raw_parts(frame, bytes.len()),
            slice::from_raw_parts_mut(allocation.add(index_at).cast::<[u32; 2]>(), capacity),
        )
    };
    let mut count = 0;
    if mode != Index::Raw && indexed.is_none() {
        let mut representable = true;
        let result = visit_section_fdes(
            &SliceMemory::new(0, frame),
            0,
            bytes.len() as u64,
            true,
            0,
            &PointerBases {
                addr_size: size_of::<UnwWord>() as u8,
                ..PointerBases::new_64(None)
            },
            |fde| {
                // An empty range covers no PC (DWARF 5 §6.4.1). Leave it out
                // so that it cannot displace an enclosing function.
                if fde.start_ip >= fde.end_ip {
                    return true;
                }
                if count >= capacity {
                    representable = false;
                    return false;
                }
                if let Ok(ip) = u32::try_from(fde.start_ip) {
                    index[count] = [ip, fde.fde_addr as u32];
                    count += 1;
                    true
                } else {
                    representable = false;
                    false
                }
            },
        );
        if !representable && mode != Index::Required {
            count = 0;
        } else if !representable || count == 0 || result.is_err() {
            // SAFETY: The unpublished allocation is exclusively owned by this call.
            unsafe { mmap_pool::free_bytes(allocation, total) };
            return None;
        }
        // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): Prefer the first record of a start.
        // The search takes the last of equal starts, so sort the first record there.
        index[..count].sort_unstable_by_key(|&[ip, offset]| (ip, core::cmp::Reverse(offset)));
    }
    // SAFETY: The descriptor header is separate from the initialized data.
    unsafe {
        node.write(Descriptor {
            start,
            end,
            frame: frame.as_ptr().cast_mut(),
            size: bytes.len(),
            index: indexed.map_or(index.as_mut_ptr(), |d| d.index),
            index_size: indexed.map_or(count * 8, |d| d.index_size),
            next: head,
            source,
            #[cfg(target_pointer_width = "32")]
            bias: _bias,
        })
    };
    loop {
        match HEAD.compare_exchange(head, node, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(node),
            Err(new_head) => {
                if let Some(existing) = descriptors(new_head)
                    .take_while(|d| !ptr::eq(*d, head))
                    .find(same)
                {
                    // SAFETY: A competing caller published its copy first. Ours is still private.
                    unsafe { mmap_pool::free_bytes(allocation, total) };
                    return Some(ptr::from_ref(existing).cast_mut());
                }
                head = new_head;
                // SAFETY: Failed publication left this node exclusively owned.
                unsafe { (*node).next = head };
            }
        }
    }
}

pub(crate) fn section(image: &MappedElf) -> Option<&[u8]> {
    #[cfg(target_pointer_width = "32")]
    let range = image.elf32()?.debug_frame_range()?;
    #[cfg(target_pointer_width = "64")]
    let range = image.elf()?.debug_frame_range()?;
    image
        .as_slice()
        .get(range.file_offset as usize..range.file_offset.checked_add(range.size)? as usize)
}

/// Like [`section`], and decompress the section if needed. Not for a local step.
pub(crate) fn any_section(image: &MappedElf) -> Option<&[u8]> {
    section(image).or_else(|| decompressed_section(image))
}

fn decompressed_section(image: &MappedElf) -> Option<&'static [u8]> {
    #[cfg(target_pointer_width = "32")]
    let elf = image.elf32()?;
    #[cfg(target_pointer_width = "64")]
    let elf = image.elf()?;
    compressed_contents(elf.compressed_debug_frame())
}

/// The `.debug_frame` of the MiniDebugInfo in `image`, for a file without separate debuginfo.
fn embedded_section(image: &MappedElf) -> Option<&'static [u8]> {
    // DEVIATION(minidebuginfo-cfi, GDB Manual §18.4): Search a .debug_frame in MiniDebugInfo,
    // except in local steps.
    // Why: The pinned lookup (commit 7980a47f) takes only procedure names from it. A file
    // stripped of .debug_frame can keep it there.
    #[cfg(target_pointer_width = "32")]
    let stream = image.elf32()?.gnu_debugdata();
    #[cfg(target_pointer_width = "64")]
    let stream = image.elf()?.gnu_debugdata();
    crate::decoded::embedded_debug_frame(stream?)
}

/// The contents of a compressed `.debug_frame`, kept for the process lifetime.
pub fn compressed_contents(section: Option<CompressedSection<'_>>) -> Option<&'static [u8]> {
    // DEVIATION(compressed-debug-frame, SysV gABI Ch. 4): Decompress a zlib or
    // zstd .debug_frame in remote and explicit table discovery. Local steps skip it, as they
    // must not take the time and memory in a signal handler.
    // Why: The pinned lookup (commit 7980a47f) does not use a compressed section. Go
    // compresses .debug_frame and has no other CFI, so callers of a Go main were missing.
    crate::decoded::contents(&section?)
}

/// Discover a native debug-frame table in an ELF file or its separate debug file.
/// Returns the incoming `found` value when discovery fails.
///
/// # Safety
/// SAFETY: A non-null name is a C string and `di` points to writable table storage.
pub unsafe fn find_debug_frame(
    found: c_int,
    di: *mut UnwDynInfo,
    _ip: UnwWord,
    segbase: UnwWord,
    name: *const c_char,
    start: UnwWord,
    end: UnwWord,
) -> c_int {
    if di.is_null() || name.is_null() {
        return found;
    }
    // SAFETY: The caller supplies a readable path, which remains valid for this call.
    let path = unsafe { CStr::from_ptr(name) };
    let section = FileId::of_path(path).and_then(known_section).or_else(|| {
        // SAFETY: As above.
        let image = unsafe { MappedElf::open_cstr(name) }?;
        kept_section(&image)
            .or_else(|| kept_section(&separate_debuginfo(path.to_bytes(), &image)?))
            .or_else(|| embedded_section(&image))
    });
    let node = section.and_then(|section| {
        let source = section.as_ptr();
        retain_from(section, source, start, end, segbase, Index::Required)
    });
    // SAFETY: The caller provides writable descriptor storage.
    node.map_or(found, |node| unsafe { fill(di, node, segbase, start, end) })
}

fn separate_debuginfo(path: &[u8], image: &MappedElf) -> Option<MappedElf> {
    #[cfg(target_pointer_width = "64")]
    return reunwind_os_linux::maps::open_separate_debuginfo(path, &image.elf()?);
    #[cfg(target_pointer_width = "32")]
    reunwind_os_linux::maps::open_separate_debuginfo32(path, &image.elf32()?)
}

/// Populate a table from a mapped ELF image or its separate debug file, for a local step.
/// This skips a compressed section.
///
/// # Safety
/// SAFETY: `di` points to writable table storage throughout the lookup.
pub unsafe fn fill_from_image(
    found: c_int,
    di: *mut UnwDynInfo,
    segbase: UnwWord,
    start: UnwWord,
    end: UnwWord,
    path: &[u8],
    image: &MappedElf,
) -> c_int {
    with_section(path, image, |bytes| {
        // SAFETY: The caller provides writable descriptor storage.
        unsafe { fill_from_section(found, di, segbase, start, end, bytes) }
    })
    .unwrap_or(found)
}

fn with_section<R>(path: &[u8], image: &MappedElf, visit: impl FnOnce(&[u8]) -> R) -> Option<R> {
    let separate;
    let bytes = if let Some(bytes) = section(image) {
        bytes
    } else {
        separate = separate_debuginfo(path, image);
        separate.as_ref().and_then(section)?
    };
    Some(visit(bytes))
}

/// Index an in-memory section and retain it for subsequent table searches.
///
/// # Safety
/// SAFETY: The caller provides a writable registration. The section is copied before return.
pub unsafe fn fill_from_section(
    found: c_int,
    di: *mut UnwDynInfo,
    segbase: UnwWord,
    start: UnwWord,
    end: UnwWord,
    bytes: &[u8],
) -> c_int {
    let Some(node) = retain(bytes, start, end, segbase, Index::Required) else {
        return found;
    };
    // SAFETY: Forward the writable registration.
    unsafe { fill(di, node, segbase, start, end) }
}

// SAFETY: `di` points to writable table storage, and `node` is published.
unsafe fn fill(
    di: *mut UnwDynInfo,
    node: *mut Descriptor,
    segbase: UnwWord,
    start: UnwWord,
    end: UnwWord,
) -> c_int {
    // SAFETY: Update the table fields of the caller's descriptor. Published data outlives it.
    unsafe {
        (*di).start_ip = start;
        (*di).end_ip = end;
        (*di).format = UnwDynInfoFormat::Table as c_int;
        (*di).u = UnwDynInfoUnion {
            ti: UnwDynTableInfo {
                name_ptr: 0,
                segbase,
                table_len: TABLE_WORDS as UnwWord,
                table_data: node.cast(),
            },
        };
    }
    1
}

/// Look up an FDE if the table was published by this descriptor registry.
pub fn lookup<W: CAbiWord>(
    ti: &UnwDynTableInfo<W>,
    ip: u64,
) -> Option<Result<(FdeInfo, u64, c_int), UnwindError>> {
    if ti.table_len.into() != TABLE_WORDS as u64 {
        return None;
    }
    let node =
        descriptors(HEAD.load(Ordering::Acquire)).find(|d| ptr::eq(*d, ti.table_data.cast()))?;
    Some(node.lookup(ip, ti.segbase.into()))
}

/// Local native fallback for GCC objects containing only file-backed DWARF CFI.
/// The section copy outlives cached CFI expressions and accessor callbacks.
///
/// # Safety
/// SAFETY: A supplied hook must honor dl_iterate_phdr(3)'s callback and lifetime contract.
#[cfg(target_arch = "loongarch64")]
pub unsafe fn local_fde(
    ip: u64,
    hook: Option<reunwind_os_linux::phdr::RawIteratePhdrFunc>,
) -> Result<(FdeInfo, u64, c_int, u64), UnwindError> {
    if hook.is_some()
        // SAFETY: Forwards the caller's hook.
        && unsafe { reunwind_os_linux::phdr::find_segment_for_ip_with(ip, reunwind_elf::PT_LOAD, hook) }
            .is_none()
    {
        return Err(UnwindError::NoInfo);
    }
    reunwind_os_linux::maps::with_local_image(ip, |path, image, mapping, mapoff| {
        let elf = image.elf()?;
        let bias = elf.load_offset(mapping.segbase, mapoff, ip)?;
        let (start, end) = elf.runtime_load_bounds(bias)?;
        let gp = elf
            .pltgot()
            .and_then(|got| got.checked_add_signed(bias as i64))
            .unwrap_or(0);
        with_section(path, image, |bytes| {
            let node =
                retain(bytes, start, end, bias, Index::Optional).ok_or(UnwindError::NoInfo)?;
            // SAFETY: retain publishes immutable, process-lifetime descriptors.
            let (fde, base, size) = unsafe { &*node }.lookup(ip, bias)?;
            Ok((fde, base, size, gp))
        })
    })
    .map_err(|_| UnwindError::NoInfo)?
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    const WORD: usize = size_of::<UnwWord>();

    #[test]
    fn index_keeps_enclosing_and_first_duplicate_records() {
        // overlapping-fdes, DWARF 5 §6.4.1. One DWARF 3 CIE, then FDEs at the
        // native address width. An empty range must not hide its neighbors.
        let mut section = std::vec![9, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 3, 0, 1, 0x78, 16];
        let records = [
            (0x1000, 0x100),
            (0x1040, 0x10),
            (0x1060, 0),
            (0x2000, 0x40),
            (0x2000, 8),
            (0x3000, 6),
            (0x3000, 0x20),
        ];
        let mut offsets = std::vec::Vec::new();
        for (start, len) in records {
            offsets.push(section.len() as u64);
            section.extend((4 + 2 * WORD as u32).to_ne_bytes());
            section.extend(0u32.to_ne_bytes());
            section.extend((start as UnwWord).to_ne_bytes());
            section.extend((len as UnwWord).to_ne_bytes());
        }
        if cfg!(target_endian = "big") {
            return; // The hand-written CIE header is little-endian.
        }
        let bias = 0x40_0000;
        let mut di = core::mem::MaybeUninit::<UnwDynInfo>::zeroed();
        // SAFETY: di is writable storage and a zeroed descriptor is valid.
        let ti = unsafe {
            assert_eq!(
                fill_from_section(0, di.as_mut_ptr(), bias, bias, bias + 0x4000, &section),
                1
            );
            core::ptr::read(&raw const (*di.as_ptr()).u.ti)
        };
        for (ip, expected) in [
            (0x1040, Some(1)),
            (0x1050, Some(0)),
            (0x1060, Some(0)),
            (0x10ff, Some(0)),
            (0x1100, None),
            (0x2000, Some(3)),
            (0x2010, Some(3)),
            (0x3005, Some(5)),
            (0x3006, Some(6)),
        ] {
            #[allow(
                clippy::useless_conversion,
                reason = "`UnwWord` is `u32` on 32-bit targets"
            )]
            let ip = ip + u64::from(bias);
            let found = lookup(&ti, ip)
                .unwrap()
                .map(|(fde, base, _)| fde.fde_addr - base);
            assert_eq!(
                found,
                expected
                    .map(|i: usize| offsets[i])
                    .ok_or(UnwindError::NoInfo),
                "{ip:#x}"
            );
        }
    }

    /// One CIE and one FDE for `0x1000..0x1000 + len`, in an ELF file with only that section.
    #[cfg(all(target_pointer_width = "64", target_endian = "little"))]
    fn debug_frame_file(len: u64) -> std::vec::Vec<u8> {
        let mut frame = std::vec![9, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 3, 0, 1, 0x78, 16];
        frame.extend(20u32.to_le_bytes());
        frame.extend(0u32.to_le_bytes());
        frame.extend(0x1000u64.to_le_bytes());
        frame.extend(len.to_le_bytes());
        let names = b"\0.debug_frame\0.shstrtab\0";
        let names_at = 64 + frame.len() as u64;
        let headers_at = (names_at + names.len() as u64).next_multiple_of(8);
        // System V gABI Ch. 4: ELF header with three section headers.
        let mut file = std::vec![0x7f, b'E', b'L', b'F', 2, 1, 1];
        file.resize(16, 0);
        file.extend(3u16.to_le_bytes());
        file.extend(62u16.to_le_bytes());
        file.extend(1u32.to_le_bytes());
        for word in [0, 0, headers_at] {
            file.extend(word.to_le_bytes());
        }
        file.extend(0u32.to_le_bytes());
        for half in [64u16, 56, 0, 64, 3, 2] {
            file.extend(half.to_le_bytes());
        }
        file.extend(&frame);
        file.extend(names);
        file.resize(headers_at as usize + 64, 0);
        for (name, kind, at, size) in [
            (1u32, 1u32, 64, frame.len() as u64),
            (14, 3, names_at, names.len() as u64),
        ] {
            file.extend(name.to_le_bytes());
            file.extend(kind.to_le_bytes());
            for word in [0, 0, at, size, 0, 1, 0] {
                file.extend(word.to_le_bytes());
            }
        }
        file
    }

    #[test]
    #[cfg(all(target_pointer_width = "64", target_endian = "little"))]
    #[cfg_attr(miri, ignore = "maps a file")]
    fn repeated_file_lookups_reuse_the_section_until_the_file_changes() {
        let path = std::env::temp_dir().join(std::format!("debug-frame-{}", std::process::id()));
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // The descriptor and the end of the FDE that covers its first PC.
        let find = |base: u64| {
            let mut di = core::mem::MaybeUninit::<UnwDynInfo>::zeroed();
            // SAFETY: di is writable storage, a zeroed descriptor is valid and name is a string.
            let (found, ti) = unsafe {
                let end = base + 0x4000;
                let ip = base + 0x1000;
                let found =
                    find_debug_frame(-7, di.as_mut_ptr(), ip, base, name.as_ptr(), base, end);
                (found, core::ptr::read(&raw const (*di.as_ptr()).u.ti))
            };
            (found == 1).then(|| {
                let (fde, ..) = lookup(&ti, base + 0x1000).unwrap().unwrap();
                // SAFETY: The successful lookup returned a published descriptor.
                let node = unsafe { &*(ti.table_data as *const Descriptor) };
                (node, fde.end_ip - base)
            })
        };
        assert!(find(0).is_none(), "the file does not exist yet");

        std::fs::write(&path, debug_frame_file(0x10)).unwrap();
        assert!(FileId::of_path(&name).and_then(known_section).is_none());
        let (first, end) = find(0x10_0000).unwrap();
        assert_eq!(end, 0x1010);
        assert!(FileId::of_path(&name).and_then(known_section).is_some());
        let (again, _) = find(0x10_0000).unwrap();
        assert!(ptr::eq(first, again));
        // Another process loads the file elsewhere: a new descriptor, but no new data.
        let (moved, end) = find(0x50_0000).unwrap();
        assert_eq!(end, 0x1010);
        assert!(!ptr::eq(first, moved));
        assert_eq!((first.frame, first.index), (moved.frame, moved.index));

        // A package upgrade renames a new file to the old path.
        let new = path.with_extension("new");
        std::fs::write(&new, debug_frame_file(0x20)).unwrap();
        std::fs::rename(&new, &path).unwrap();
        assert_eq!(find(0x10_0000).unwrap().1, 0x1020);
        std::fs::remove_file(&path).unwrap();
        assert!(find(0x10_0000).is_none());
    }
}
