// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Async-signal-safe process mapping lookup and read-only ELF `mmap` loader.
//!
//! The mappings come from `/proc/<pid>/maps` on Linux and from the `KERN_PROC_VMMAP` sysctl on
//! FreeBSD. Uses only async-signal-safe syscalls (`open`, `read`, `fstat`, `close`, `mmap`,
//! `munmap`, `sysctl`) with stack buffers or private pages, never `malloc` or `stdio`.

#[cfg(target_os = "linux")]
mod deleted;
mod embedded;
mod open;
#[cfg(target_os = "linux")]
mod procfs;
#[cfg(target_os = "freebsd")]
mod sysctl;

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

pub use embedded::{closer_symbol, open_embedded_debuginfo};
use open::Fd;
#[cfg(target_os = "linux")]
use procfs as system;
#[cfg(target_os = "linux")]
pub use procfs::{MapEntry, SELF_EXE_PATH, parse_maps_line};
use reunwind_elf::{ELF_MAGIC, ELFCLASS32, gnu_debuglink_crc32};
pub use reunwind_elf::{Elf32File, Elf64File, GnuDebugLink};
#[cfg(target_os = "freebsd")]
use sysctl as system;
#[cfg(target_os = "freebsd")]
pub use sysctl::executable_path;
pub use system::{
    PROC_ROOT_MAX, find_mapping_for_ip, find_mapping_for_ip_raw, open_mapping_file,
    open_remote_file, proc_root_dir, remote_mapping,
};

/// Largest anonymous mapping that [`MappedElf::copy_from_memory`] copies: eight 4 KiB pages.
/// libunwind copies a mapping of up to eight pages from memory when no file backs it.
/// A larger padded ELF was rejected in review, so this cap stays fixed.
pub const MEMORY_IMAGE_MAX: u64 = 8 * 4096;

/// Largest `[vdso]` image copied from memory. One 64 KiB page exceeds
/// [`MEMORY_IMAGE_MAX`]; the vDSO is still a single kernel mapping, not an
/// arbitrary anonymous ELF.
pub const VDSO_IMAGE_MAX: u64 = 64 * 1024;

/// Byte limit for copying the mapping named `path` out of process memory.
pub fn memory_image_limit(path: &[u8]) -> u64 {
    if path == b"[vdso]" {
        VDSO_IMAGE_MAX
    } else {
        MEMORY_IMAGE_MAX
    }
}

/// Size of a buffer that holds any pathname the kernel reports, including its NUL terminator
/// (POSIX `<limits.h>`: 4096 in Linux `uapi/linux/limits.h`, 1024 in FreeBSD
/// `<sys/syslimits.h>`).
pub const PATH_MAX: usize = libc::PATH_MAX as usize;

/// File identity from the device and inode columns of proc_pid_maps(5), or from
/// `kve_vn_fsid` and `kve_vn_fileid` of FreeBSD's `struct kinfo_vmentry`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MapFileId {
    major: u64,
    minor: u64,
    inode: u64,
}

/// Owned mapping result returned by [`find_mapping_for_ip`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MapMatch {
    pub file: MapFileId,
    /// Runtime start address of the matching VMA (`segbase`).
    pub segbase: u64,
    /// Runtime end address of the matching VMA.
    pub end: u64,
    /// File offset corresponding to `segbase` (`mapoff`).
    pub mapoff: u64,
    /// Whether the kernel marks the region executable.
    pub executable: bool,
    /// Number of pathname bytes stored in the caller's path buffer (excluding the NUL).
    pub path_len: usize,
    /// The pathname did not fit in the caller's path buffer, which holds only a prefix of it.
    pub path_truncated: bool,
}

/// File offset of the mapping `m`, named `path`, for an image copied from memory with
/// [`MappedElf::copy_from_memory`]. Kernels that reported an anonymous mapping's address as its
/// offset made the vDSO look like it was mapped from far into a file; like libunwind, take the
/// offset to be 0 when it equals the address of the vDSO or of a mapping without a name.
pub fn memory_image_mapoff(m: &MapMatch, path: &[u8]) -> u64 {
    if m.segbase == m.mapoff && (path.is_empty() || path == b"[vdso]") {
        0
    } else {
        m.mapoff
    }
}

/// `mmap`-backed ELF image, mapped from a file or copied from memory, that unmaps itself on
/// drop unless converted via `into_raw_parts`.
#[derive(Debug)]
pub struct MappedElf {
    ptr: *mut c_void,
    size: usize,
    embedded: bool,
    id: Option<FileId>,
}

mod stat {
    // stat(2): use the large-file layout on 32-bit glibc as well as musl.
    #[cfg(target_os = "linux")]
    pub(super) use libc::{fstat64 as by_descriptor, stat64 as by_path, stat64 as Stat};
    // FreeBSD has only 64-bit file offsets.
    #[cfg(target_os = "freebsd")]
    pub(super) use libc::{fstat as by_descriptor, stat as by_path, stat as Stat};
}

/// Identity and state of a regular file, from inode(7). A file that is written, replaced or
/// restored from a copy gets another one, since ctime cannot be set.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FileId {
    device: u64,
    inode: u64,
    size: usize,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileId {
    /// Identify the file that `path` names now.
    pub fn of_path(path: &CStr) -> Option<Self> {
        // SAFETY: The path is terminated and the callback forwards writable storage.
        Self::read(|stat| unsafe { stat::by_path(path.as_ptr(), stat) })
    }

    /// Check the descriptor we will map, even if its pathname has been replaced.
    fn of_descriptor(fd: c_int) -> Option<Self> {
        // SAFETY: The callback forwards writable storage.
        Self::read(|stat| unsafe { stat::by_descriptor(fd, stat) })
    }

    /// Return the identity of a mappable regular file that a stat(2) call describes.
    #[allow(
        clippy::unnecessary_cast,
        clippy::useless_conversion,
        reason = "the C library decides the field types"
    )]
    fn read(call: impl FnOnce(*mut stat::Stat) -> c_int) -> Option<Self> {
        let mut stat = MaybeUninit::<stat::Stat>::zeroed();
        if call(stat.as_mut_ptr()) != 0 {
            return None;
        }
        // SAFETY: The structure holds integers only, and all of them are initialized.
        let stat = unsafe { stat.assume_init() };
        // inode(7): S_IFMT masks the file type, S_IFREG denotes a regular file.
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return None;
        }
        let size = usize::try_from(stat.st_size).ok()?;
        (size != 0 && size <= isize::MAX as usize).then_some(Self {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
            size,
            modified: (stat.st_mtime as i64, stat.st_mtime_nsec as i64),
            changed: (stat.st_ctime as i64, stat.st_ctime_nsec as i64),
        })
    }
}

/// The checksum of one debug file, kept for the process lifetime.
struct Checksum {
    next: *mut Self,
    file: FileId,
    crc32: u32,
}

static CHECKSUMS: AtomicPtr<Checksum> = AtomicPtr::new(null_mut());

/// Return the `.gnu_debuglink` checksum of a mapped file. perf looks a separate file up again
/// for each frame, so do not read all of it every time.
fn debuglink_crc32(mapped: &MappedElf) -> u32 {
    let mut head = CHECKSUMS.load(Ordering::Acquire);
    // SAFETY: Published nodes are immutable and never unmapped.
    let mut nodes = core::iter::successors(unsafe { head.as_ref() }, |node| unsafe {
        node.next.as_ref()
    });
    if let Some(known) = nodes.find(|node| Some(node.file) == mapped.id) {
        return known.crc32;
    }
    let crc32 = gnu_debuglink_crc32(mapped.as_slice());
    if let Some(file) = mapped.id
        && let Some(node) = crate::mmap_pool::alloc_zeroed::<Checksum>()
    {
        loop {
            // SAFETY: This call owns the node until its publication. Another thread may
            // publish the same file, which is harmless.
            unsafe {
                node.write(Checksum {
                    next: head,
                    file,
                    crc32,
                });
            }
            match CHECKSUMS.compare_exchange(head, node, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(new_head) => head = new_head,
            }
        }
    }
    crc32
}

impl MappedElf {
    /// Map a regular file at NUL-terminated `path` read-only and validate its ELF header.
    ///
    /// # Safety
    ///
    /// `path` must point to a valid NUL-terminated C string.
    pub unsafe fn open_cstr(path: *const c_char) -> Option<Self> {
        // SAFETY: path is a NUL-terminated filename.
        let mapped = unsafe { Self::open_file(path) }?;
        (mapped.elf().is_some() || mapped.elf32().is_some()).then_some(mapped)
    }

    /// Map file bytes, including non-ELF data referenced by a core's NT_FILE.
    ///
    /// # Safety
    /// SAFETY: path must be a valid NUL-terminated filename.
    pub unsafe fn open_file(path: *const c_char) -> Option<Self> {
        if path.is_null() {
            return None;
        }
        // SAFETY: The caller guarantees a valid NUL-terminated path.
        let path = unsafe { CStr::from_ptr(path) };
        Self::map_file(Fd::open(path)?)
    }

    fn map_file(fd: Fd) -> Option<Self> {
        let _errno = crate::errno::ErrnoGuard::save();
        let id = FileId::of_descriptor(fd.raw())?;
        let size = id.size;
        // File-backed MAP_PRIVATE matches libunwind and avoids copying large
        // binaries/debuginfo into RAM; assumes files are replaced atomically,
        // not truncated in place. See docs/intended-behaviour.md.
        // SAFETY: fd holds the checked regular file through mmap(2).
        // The mapping keeps its own reference after the descriptor closes.
        let ptr = unsafe {
            libc::mmap(
                null_mut(),
                size,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd.raw(),
                0,
            )
        };
        if ptr.is_null() || ptr == libc::MAP_FAILED {
            return None;
        }

        Some(Self {
            ptr,
            size,
            embedded: false,
            id: Some(id),
        })
    }

    /// Copy the `len`-byte ELF image at `addr`, such as the vDSO, which no file backs, into
    /// a private anonymous mapping, filled by `read(addr, dst)`, which returns `false` if any
    /// byte cannot be read.
    ///
    /// Returns `None` unless `len` is a non-zero multiple of the ELF class's word width,
    /// no larger than [`MEMORY_IMAGE_MAX`], and every byte is readable. The ELF magic is
    /// checked before anything is mapped.
    pub fn copy_from_memory(
        addr: u64,
        len: u64,
        read: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Option<Self> {
        Self::copy_from_memory_limited(addr, len, MEMORY_IMAGE_MAX, read)
    }

    /// Like [`Self::copy_from_memory`], with an explicit size cap.
    ///
    /// [`memory_image_limit`] allows a 64 KiB `[vdso]` and keeps every other
    /// image at [`MEMORY_IMAGE_MAX`].
    pub fn copy_from_memory_limited(
        addr: u64,
        len: u64,
        limit: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Option<Self> {
        if len == 0 || !len.is_multiple_of(size_of::<u32>() as u64) || len > limit {
            return None;
        }
        // `slice::from_raw_parts{,_mut}` requires length <= `isize::MAX`.
        let size = isize::try_from(len).ok()? as usize;
        let _errno = crate::errno::ErrnoGuard::save();
        let mut magic = [0u8; ELF_MAGIC.len()];
        if !read(addr, &mut magic) || magic != ELF_MAGIC {
            return None;
        }
        let requires_elf32 = !len.is_multiple_of(size_of::<u64>() as u64);
        if requires_elf32 {
            // System V gABI, ELF Ch. 4: EI_CLASS immediately follows the magic bytes.
            let mut class = [0];
            if !read(addr.checked_add(ELF_MAGIC.len() as u64)?, &mut class)
                || class[0] != ELFCLASS32
            {
                return None;
            }
        }
        // SAFETY: A new private anonymous mapping of `size` bytes; no existing memory is touched.
        let ptr = unsafe {
            libc::mmap(
                null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr.is_null() || ptr == libc::MAP_FAILED {
            return None;
        }
        // Unmapped on drop if the copy fails.
        let mapped = Self {
            ptr,
            size,
            embedded: false,
            id: None,
        };
        // SAFETY: The new mapping is writable, `size` bytes long, and not otherwise referenced
        // while `dst` lives.
        let dst = unsafe { core::slice::from_raw_parts_mut(ptr.cast::<u8>(), size) };
        if !read(addr, dst) {
            return None;
        }
        ((!requires_elf32 && mapped.elf().is_some()) || mapped.elf32().is_some()).then_some(mapped)
    }

    /// The identity of the mapped file when it was opened, or `None` for a copy.
    #[inline]
    pub fn file_id(&self) -> Option<FileId> {
        self.id
    }

    /// Borrow the mapped ELF bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` is a valid readable `mmap` region of `self.size` bytes.
        unsafe { core::slice::from_raw_parts(self.ptr.cast::<u8>(), self.size) }
    }

    /// Parse the mapped bytes as an [`Elf64File`].
    #[inline]
    pub fn elf(&self) -> Option<Elf64File<'_>> {
        Elf64File::parse(self.as_slice())
    }

    /// Parse the mapped bytes as an [`Elf32File`].
    #[inline]
    pub fn elf32(&self) -> Option<Elf32File<'_>> {
        Elf32File::parse(self.as_slice())
    }

    /// Release ownership of the mapping without calling `munmap` (for C callers owning `struct elf_image`).
    #[inline]
    pub fn into_raw_parts(self) -> (*mut c_void, usize) {
        let parts = (self.ptr, self.size);
        core::mem::forget(self);
        parts
    }
}

fn matching_file(fd: Fd, id: MapFileId) -> Option<MappedElf> {
    let file = MappedElf::map_file(fd)?;
    // Compare two proc_pid_maps(5) identities before reading the ELF. On
    // Btrfs, fstat(2) reports a subvolume device while maps uses the
    // superblock device. Overlayfs can also translate the device and inode.
    // FreeBSD's nullfs(4) reports the mapped file of the lower file system.
    let addr = file.ptr as u64;
    let mapped = local_mapping(addr)?;
    (mapped.file == id && (file.elf().is_some() || file.elf32().is_some())).then_some(file)
}

// proc_pid_maps(5) represents a newline with the four bytes "\012".
// The spelling is ambiguous, so callers first try the path as reported.
fn unescape_maps_name<'a>(mut name: &[u8], dst: &'a mut [u8]) -> Option<&'a [u8]> {
    if !name.windows(4).any(|s| s == br"\012") {
        return None;
    }
    let mut at = 0;
    while let Some((&byte, tail)) = name.split_first() {
        let (byte, tail) = name
            .strip_prefix(br"\012")
            .map_or((byte, tail), |s| (b'\n', s));
        *dst.get_mut(at)? = byte;
        at += 1;
        name = tail;
    }
    *dst.get_mut(at)? = 0;
    Some(&dst[..at])
}

/// Resolve an ELF in a stopped process, copying anonymous images through
/// the caller's memory accessor when no identity-checked file is available.
pub fn remote_image(
    pid: i32,
    ip: u64,
    path: &mut [u8],
    read: impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<(MappedElf, MapMatch), reunwind_core::UnwindError> {
    remote_image_cached(pid, ip, path, None, read).map(|(image, m, _)| (image, m))
}

/// Reuse an open file only after observing the same identity in the tracee's
/// current mapping. Memory copies belong to the supplied accessor and stop.
pub fn remote_image_cached(
    pid: i32,
    ip: u64,
    path: &mut [u8],
    cached: Option<(MapFileId, MappedElf)>,
    read: impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<(MappedElf, MapMatch, bool), reunwind_core::UnwindError> {
    resolve_remote_image(
        pid,
        ip,
        path,
        |id| cached.filter(|entry| entry.0 == id).map(|(_, file)| file),
        read,
    )
}

/// Idle, identity-checked ELF images for one stopped-thread handle.
/// Checked-out images can outlive a lookup when a cursor borrows a table.
#[derive(Debug)]
pub struct RemoteImageCache<T = MappedElf> {
    entries: core::cell::RefCell<[Option<(MapFileId, T)>; 4]>,
}

impl<T> Default for RemoteImageCache<T> {
    fn default() -> Self {
        Self {
            entries: Default::default(),
        }
    }
}

impl<T: From<MappedElf>> RemoteImageCache<T> {
    /// Return a file-backed image for reuse. Never associate memory-only
    /// snapshots (such as the vDSO) with an anonymous mapping's zero inode.
    pub fn remember(&self, id: MapFileId, file: T) {
        if id.inode == 0 {
            return;
        }
        let mut entries = self.entries.borrow_mut();
        let slot = entries
            .iter()
            .position(|e| e.as_ref().is_some_and(|e| e.0 == id))
            .or_else(|| entries.iter().position(Option::is_none))
            .unwrap_or(entries.len() - 1);
        entries[..=slot].rotate_right(1);
        entries[0] = Some((id, file));
    }

    pub fn image(
        &self,
        pid: i32,
        ip: u64,
        path: &mut [u8],
        read: impl FnMut(u64, &mut [u8]) -> bool,
    ) -> Result<(T, MapMatch, bool), reunwind_core::UnwindError> {
        resolve_remote_image(
            pid,
            ip,
            path,
            |id| {
                let mut entries = self.entries.borrow_mut();
                let entry = entries
                    .iter_mut()
                    .find(|e| e.as_ref().is_some_and(|e| e.0 == id))?;
                entry.take().map(|(_, file)| file)
            },
            read,
        )
    }
}

fn resolve_remote_image<T: From<MappedElf>>(
    pid: i32,
    ip: u64,
    path: &mut [u8],
    reuse: impl FnOnce(MapFileId) -> Option<T>,
    read: impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<(T, MapMatch, bool), reunwind_core::UnwindError> {
    use reunwind_core::UnwindError;
    if pid <= 0 {
        return Err(UnwindError::Invalid);
    }
    let mut m = remote_mapping(pid, ip, path).ok_or(UnwindError::NoInfo)?;
    if m.path_truncated {
        return Err(UnwindError::NoMem);
    }
    let name = &path[..m.path_len];
    if m.file.inode != 0
        && let Some(file) = reuse(m.file)
    {
        return Ok((file, m, true));
    }
    if let Some(file) = open_remote_file(pid, &m, name) {
        return Ok((T::from(file), m, true));
    }
    // A single executable mapping can still contain the original ELF
    // header and unwind table. Keep those bytes as the main image so
    // separate symbol files cannot displace the live .eh_frame_hdr.
    if let Some(copy) = MappedElf::copy_from_memory_limited(
        m.segbase,
        m.end - m.segbase,
        memory_image_limit(name),
        read,
    ) {
        m.mapoff = memory_image_mapoff(&m, name);
        return Ok((T::from(copy), m, false));
    }
    // Only stopped remote lookups pay for a possibly faulting build-ID
    // query. A separate file is never reusable under the main inode.
    let debug = system::deleted_image(pid, ip, &m).ok_or(UnwindError::NoInfo)?;
    Ok((T::from(debug), m, false))
}

/// Visit the image containing a local address and its load mapping. The image and
/// its pathname stay live throughout the callback, including for anonymous vDSO images.
pub fn with_local_image<R>(
    ip: u64,
    visit: impl FnOnce(&[u8], &MappedElf, MapMatch, u64) -> Option<R>,
) -> Result<R, reunwind_core::UnwindError> {
    use reunwind_core::UnwindError;

    let _errno = crate::errno::ErrnoGuard::save();
    // The maps reader avoids taking the dynamic loader's lock from a signal handler.
    let mut buffer = [0; PATH_MAX];
    let mapping =
        system::local_mapping_with_path(ip, &mut buffer).ok_or(UnwindError::Unspecified)?;
    if mapping.path_truncated {
        return Err(UnwindError::NoMem);
    }
    let path = &buffer[..mapping.path_len];
    let file = open_mapping_file(-1, &mapping, &buffer);
    let (image, mapoff) = match file {
        Some(image) => (image, mapping.mapoff),
        None => (
            MappedElf::copy_from_memory_limited(
                mapping.segbase,
                mapping.end - mapping.segbase,
                memory_image_limit(path),
                crate::mem_validate::read,
            )
            .ok_or(UnwindError::NoInfo)?,
            memory_image_mapoff(&mapping, path),
        ),
    };
    visit(path, &image, mapping, mapoff).ok_or(UnwindError::NoInfo)
}

impl Drop for MappedElf {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.size > 0 {
            // SAFETY: `self.ptr` was mapped by `mmap` with length `self.size`.
            unsafe { unmap_raw(self.ptr, self.size) };
        }
    }
}

/// Unmap a raw `(image, size)` pair previously obtained from [`MappedElf::into_raw_parts`].
///
/// # Safety
///
/// SAFETY: The caller owns an active unwind mapping without live
/// references or libc synchronization objects.
pub unsafe fn unmap_raw(ptr: *mut c_void, size: usize) {
    if !ptr.is_null() && size > 0 {
        // musl's munmap waits for __vm_unlock, which the interrupted
        // thread can hold during a process-shared mutex unlock. No libc
        // synchronization object can live in these private unwind images.
        let _errno = crate::errno::ErrnoGuard::save();
        // SAFETY: Caller owns the entire live mapping (munmap(2)).
        unsafe { crate::sys::munmap(ptr, size) };
    }
}

/// Join slices into `dst` with a trailing NUL byte, returning `Some(len)` if all parts fit.
fn join_path_nul(parts: &[&[u8]], dst: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    for part in parts {
        let next = pos.checked_add(part.len())?;
        if next >= dst.len() {
            return None;
        }
        dst[pos..next].copy_from_slice(part);
        pos = next;
    }
    dst[pos] = 0;
    Some(pos)
}

/// Global debug directory of the build-ID method (GDB Manual §18.3, default
/// `debug-file-directory`).
const BUILD_ID_DEBUG_DIR: &[u8] = b"/usr/lib/debug/.build-id/";

/// Map the separate debuginfo ELF named by GNU build ID `build_id` (GDB Manual §18.3):
/// `/usr/lib/debug/.build-id/<nn>/<rest>.debug`, where `<nn>` is the first byte of the
/// ID and `<rest>` the remaining bytes, both in lowercase hex.
pub fn open_build_id_debug_elf(build_id: &[u8]) -> Option<MappedElf> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let (&first, rest) = build_id.split_first()?;
    // An ID too long for a `PATH_MAX` path names no file that `open(2)` could reach.
    let mut path = [0u8; PATH_MAX];
    let mut pos = BUILD_ID_DEBUG_DIR.len();
    path[..pos].copy_from_slice(BUILD_ID_DEBUG_DIR);
    let mut push = |b: u8| -> Option<()> {
        *path.get_mut(pos)? = b;
        pos += 1;
        Some(())
    };
    push(HEX[usize::from(first >> 4)])?;
    push(HEX[usize::from(first & 0xf)])?;
    push(b'/')?;
    for &byte in rest {
        push(HEX[usize::from(byte >> 4)])?;
        push(HEX[usize::from(byte & 0xf)])?;
    }
    for &b in b".debug\0" {
        push(b)?;
    }
    // SAFETY: `path` holds a NUL-terminated string written above.
    let mapped = unsafe { MappedElf::open_cstr(path.as_ptr().cast::<c_char>()) }?;
    // DEVIATION(build-id-debug-file-match, GDB Manual §18.3): libunwind reads symbols from any
    // ELF file at the build-ID path; reunwind, like gdb, requires an exact build ID
    // match and goes on to the `.gnu_debuglink` candidates. Interop impact: a stale debug
    // file left from another build supplies no names here, where libunwind reports its
    // names for the wrong code.
    // Why: PR #605 (commit ca855cb4), written for issue #600, added the build-ID lookup
    // without reading the build ID of the file it finds.
    let matches = mapped
        .elf()
        .and_then(|elf| elf.gnu_build_id())
        .or_else(|| mapped.elf32()?.gnu_build_id())
        == Some(build_id);
    matches.then_some(mapped)
}

/// Map the separate debuginfo file of `elf`, which was loaded from `binary_path`, trying
/// its build ID first and then its `.gnu_debuglink`, in the order of GDB Manual §18.3.
/// libunwind searches in the same order and also reads symbols only from the debug file,
/// but its global-directory candidate differs (`debuglink-global-dir`).
pub fn open_separate_debuginfo(binary_path: &[u8], elf: &Elf64File<'_>) -> Option<MappedElf> {
    if let Some(found) = elf.gnu_build_id().and_then(open_build_id_debug_elf) {
        return Some(found);
    }
    open_debuglink_elf(binary_path, elf.gnu_debuglink()?)
}

/// Resolve separate symbols for a remote ELF (GDB Manual §18.3). Look for
/// adjacent files via the tracee's root and global debug files on the tracer.
pub fn open_remote_debuginfo(pid: i32, path: &[u8], elf: &Elf64File<'_>) -> Option<MappedElf> {
    remote_debug(pid, path, elf.gnu_build_id(), elf.gnu_debuglink())
}

/// Look up separate debuginfo relative to the stopped ELF32 process's root.
pub fn open_remote_debuginfo32(pid: i32, path: &[u8], elf: &Elf32File<'_>) -> Option<MappedElf> {
    remote_debug(pid, path, elf.gnu_build_id(), elf.gnu_debuglink())
}

fn remote_debug(
    pid: i32,
    path: &[u8],
    id: Option<&[u8]>,
    link: Option<GnuDebugLink<'_>>,
) -> Option<MappedElf> {
    if pid <= 0 {
        return None;
    }
    if let Some(debug) = id.and_then(open_build_id_debug_elf) {
        return Some(debug);
    }
    let link = link?;
    if !path.starts_with(b"/") {
        return None;
    }
    let mut root = [0; PROC_ROOT_MAX];
    // Failure to open the tracee root must still allow the tracer's
    // global candidate. Never substitute the tracer's adjacent files.
    let len = proc_root_dir(pid, &mut root);
    open_debuglink_in_root(len.map(|n| &root[..n]), path, link)
}

/// Look up GNU separate debuginfo for an ELF32 binary (GDB Manual §18.3).
pub fn open_separate_debuginfo32(binary_path: &[u8], elf: &Elf32File<'_>) -> Option<MappedElf> {
    elf.gnu_build_id()
        .and_then(open_build_id_debug_elf)
        .or_else(|| open_debuglink_elf(binary_path, elf.gnu_debuglink()?))
}

/// Locate, map, and CRC32-verify the separate debuginfo ELF referenced by `.gnu_debuglink`
/// (GDB Manual §18.3: `<dir>/<link>`, `<dir>/.debug/<link>`, `/usr/lib/debug/<dir>/<link>`).
pub fn open_debuglink_elf(binary_path: &[u8], link: GnuDebugLink<'_>) -> Option<MappedElf> {
    open_debuglink_in_root(Some(&[]), binary_path, link)
}

fn open_debuglink_in_root(
    root: Option<&[u8]>,
    binary_path: &[u8],
    link: GnuDebugLink<'_>,
) -> Option<MappedElf> {
    let search = |path: &[u8]| open_debuglink_at_path(root, path, link, b"/usr/lib/debug/");
    search(binary_path).or_else(|| {
        let mut buf = [0; PATH_MAX];
        search(unescape_maps_name(binary_path, &mut buf)?)
    })
}

// Compare basenames before adding /proc/<pid>/root or the implicit
// "./" for a bare filename (libunwind issue #422). A file with the
// same name in .debug or the global directory remains a candidate.
fn debuglink_names_image(path: &[u8], filename: &[u8]) -> bool {
    path.rsplit(|&b| b == b'/').next() == Some(filename)
}

fn open_debuglink_at_path(
    root: Option<&[u8]>,
    binary_path: &[u8],
    link: GnuDebugLink<'_>,
    global: &[u8],
) -> Option<MappedElf> {
    let dir = match binary_path.iter().rposition(|&b| b == b'/') {
        Some(slash) => &binary_path[..=slash],
        None => b"./".as_slice(),
    };
    let abs_dir = dir.strip_prefix(b"/").unwrap_or(dir);

    let prefix = root.unwrap_or_default();
    let candidates: [&[&[u8]]; 3] = [
        &[prefix, dir, link.filename],
        &[prefix, dir, b".debug/", link.filename],
        // DEVIATION(debuglink-global-dir, GDB Manual §18.3): libunwind's last candidate is
        // `/usr/lib/debug/proc/<pid>/root/<dir>/<link>`, which does not exist; reunwind
        // looks in `/usr/lib/debug/<dir>/<link>`, as gdb, LLVM, elfutils, and libbacktrace
        // do. Interop impact: a debug file installed only there, without a `.build-id`
        // link, supplies names here but not in libunwind.
        // Why: PR #195 (commit 831459ee) opened images through `/proc/<pid>/root` so that
        // processes in other mount namespaces resolve, and the `.gnu_debuglink` search of
        // commit 54a97007 builds its candidates from that prefixed path.
        &[global, abs_dir, link.filename],
    ];

    // A candidate longer than `PATH_MAX` names no file that `open(2)` could reach.
    let mut candidate_buf = [0u8; PATH_MAX];
    let skip = if root.is_none() {
        2
    } else {
        usize::from(debuglink_names_image(binary_path, link.filename))
    };
    for parts in candidates.into_iter().skip(skip) {
        if let Some(len) = join_path_nul(parts, &mut candidate_buf)
            && candidate_buf[..len] != *binary_path
        {
            // SAFETY: `candidate_buf` is NUL-terminated by `join_path_nul`.
            let mapped = unsafe { MappedElf::open_cstr(candidate_buf.as_ptr().cast::<c_char>()) };
            if let Some(mapped) = mapped
                && debuglink_crc32(&mapped) == link.crc32
            {
                return Some(mapped);
            }
        }
    }
    None
}

pub(crate) fn local_mapping(ip: u64) -> Option<MapMatch> {
    system::local_mapping(ip)
}

/// Probe offset-zero mappings of the code file until its load layout
/// accounts for both the header address and the file offset of `ip`.
#[cfg(target_pointer_width = "64")]
pub(crate) fn with_local_header<T>(
    ip: u64,
    mut inspect: impl FnMut(u64, u64, u64) -> Option<T>,
) -> Option<T> {
    let _errno = crate::errno::ErrnoGuard::save();
    let code = local_mapping(ip)?;
    let within = ip - code.segbase;
    if code.file.inode == 0 {
        // Anonymous mappings share an identity. Only probe this VMA,
        // including the vDSO on kernels that use its address as mapoff.
        return (memory_image_mapoff(&code, b"") == 0)
            .then(|| inspect(code.segbase, code.end, within))?;
    }
    let offset = code.mapoff.checked_add(within)?;
    if code.mapoff == 0
        && let Some(result) = inspect(code.segbase, code.end, offset)
    {
        return Some(result);
    }

    if !code.executable {
        return None;
    }
    let mut result = None;
    system::find_header(ip, code, &mut |start, end| {
        result = inspect(start, end, offset);
        result.is_some()
    })?;
    result
}

/// Check that a separate program header table belongs to the same file
/// and maps the requested bytes (proc_pid_maps(5), offset, dev and inode).
#[cfg(target_pointer_width = "64")]
pub(crate) fn same_image_range(base: u64, end: u64, start: u64, limit: u64) -> bool {
    let Some(header) = local_mapping(base) else {
        return false;
    };
    header.segbase == base
        && header.end == end
        && header.mapoff == 0
        && header.file.inode != 0
        && local_mapping(start).is_some_and(|table| {
            table.file == header.file
                && limit <= table.end
                && table.mapoff.checked_add(start - table.segbase) == start.checked_sub(base)
        })
}

/// Copy a byte slice into a C string buffer `(buf, buf_len)` with NUL termination,
/// returning `true` when the entire string fit or `false` (`-UNW_ENOMEM`) if truncated.
///
/// # Safety
///
/// When `buf_len > 0`, `buf` must be valid for writing `buf_len` bytes.
pub unsafe fn write_cstr_buf(src: &[u8], buf: *mut c_char, buf_len: usize) -> bool {
    if buf.is_null() || buf_len == 0 {
        return false;
    }
    let max_copy = buf_len - 1;
    let copy_len = src.len().min(max_copy);
    // SAFETY: Caller guarantees `buf` has `buf_len` writable bytes and `copy_len < buf_len`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr().cast::<c_char>(), buf, copy_len);
        *buf.add(copy_len) = 0;
    }
    src.len() <= max_copy
}

/// Address of the vDSO. Of the FreeBSD ports, only amd64 and i386 have one.
#[cfg(all(
    test,
    target_pointer_width = "64",
    any(target_os = "linux", target_arch = "x86_64")
))]
pub(crate) fn vdso_address() -> Option<u64> {
    // SAFETY: `getauxval` only reads the process's auxiliary vector.
    // `AT_SYSINFO_EHDR` names the vDSO's ELF header entry (`getauxval(3)`).
    #[cfg(target_os = "linux")]
    return Some(unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) } as u64).filter(|&a| a != 0);
    // SAFETY: `getpid` has no preconditions.
    #[cfg(target_os = "freebsd")]
    return sysctl::vdso_base(unsafe { libc::getpid() });
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn debuglink_search_skips_self_but_keeps_global_without_tracee_root() {
        use std::{env, fs};
        let exe = env::current_exe().unwrap();
        let data = fs::read(&exe).unwrap();
        let link = GnuDebugLink {
            filename: exe.file_name().unwrap().as_encoded_bytes(),
            crc32: gnu_debuglink_crc32(&data),
        };
        let path = exe.as_os_str().as_encoded_bytes();
        assert!(
            open_debuglink_at_path(Some(b"/proc/self/root"), path, link, b"/missing/").is_none()
        );
        let global = std::format!("{}/", exe.parent().unwrap().display());
        assert!(open_debuglink_at_path(None, b"/other", link, global.as_bytes()).is_some());
        assert!(debuglink_names_image(b"app", b"app"));
        assert!(!debuglink_names_image(b"app", b"app.debug"));
    }

    #[test]
    fn only_regular_files_supply_mapping_sizes() {
        use std::os::fd::AsRawFd;

        for path in ["/dev/null", "/"] {
            let file = std::fs::File::open(path).unwrap();
            assert_eq!(FileId::of_descriptor(file.as_raw_fd()), None);
        }
    }

    #[cfg(all(
        target_pointer_width = "64",
        any(target_os = "linux", target_arch = "x86_64")
    ))]
    #[test]
    fn copies_the_vdso_image_from_memory() {
        let base = vdso_address().expect("no vDSO");
        let mut path = [0u8; PATH_MAX];
        let m = find_mapping_for_ip(-1, base, &mut path).expect("vDSO mapping");
        assert_eq!(&path[..m.path_len], b"[vdso]");
        let len = m.end - m.segbase;

        let read = crate::mem_validate::read;
        let copy = MappedElf::copy_from_memory_limited(
            m.segbase,
            len,
            memory_image_limit(&path[..m.path_len]),
            read,
        )
        .expect("vDSO copy");
        let mut original = std::vec![0u8; usize::try_from(len).unwrap()];
        assert!(read(m.segbase, &mut original));
        let elf = copy.elf().expect("vDSO ELF header");
        // FreeBSD keeps the clock data that it updates on every tick (struct vdso_timehands,
        // sys/vdso.h) in the same page after the image, so compare only the loaded segment there.
        let stable = if cfg!(target_os = "freebsd") {
            elf.program_headers()
                .filter(|ph| ph.p_type == reunwind_elf::PT_LOAD)
                .map(|ph| usize::try_from(ph.p_offset + ph.p_filesz).unwrap())
                .max()
                .expect("vDSO PT_LOAD")
        } else {
            original.len()
        };
        assert_eq!(copy.as_slice().len(), original.len());
        assert_eq!(copy.as_slice()[..stable], original[..stable]);
        // The kernel leaves .eh_frame_hdr out of the vDSO on arm64 and s390x.
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        assert!(elf.eh_frame_hdr_range().is_some());
        assert!(elf.program_headers().next().is_some());

        // Sizes that are empty, unaligned, or above the limit, unreadable bytes, and memory
        // without the ELF magic are rejected.
        assert!(MappedElf::copy_from_memory(m.segbase, 0, read).is_none());
        assert!(MappedElf::copy_from_memory(m.segbase, len - 4, read).is_none());
        assert!(MappedElf::copy_from_memory(m.segbase, MEMORY_IMAGE_MAX + 8, read).is_none());
        let first_64_bytes =
            |a: u64, d: &mut [u8]| a + d.len() as u64 <= m.segbase + 64 && read(a, d);
        assert!(MappedElf::copy_from_memory(m.segbase, len, first_64_bytes).is_none());
        assert!(MappedElf::copy_from_memory(m.segbase + 8, 64, read).is_none());
    }

    #[test]
    fn copies_a_word_aligned_elf32_image_with_no_file_backing() {
        use reunwind_elf::{ELFCLASS32, ELFDATA2LSB, EV_CURRENT};

        // Elf32_Ehdr (System V gABI, ELF Ch. 4) occupies 52 bytes.
        let mut bytes = [0; 52];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[4..7].copy_from_slice(&[ELFCLASS32, ELFDATA2LSB, EV_CURRENT]);
        let base = 0x1000u64;
        let copied = MappedElf::copy_from_memory(base, bytes.len() as u64, |addr, dst| {
            let Some(start) = addr
                .checked_sub(base)
                .and_then(|offset| usize::try_from(offset).ok())
            else {
                return false;
            };
            let Some(source) = bytes.get(start..start.saturating_add(dst.len())) else {
                return false;
            };
            dst.copy_from_slice(source);
            true
        })
        .expect("valid ELF32 image");
        assert_eq!(copied.as_slice(), &bytes);
        assert!(copied.elf().is_none());
        assert!(copied.elf32().is_some());
    }

    #[test]
    fn vdso_limit_accepts_one_64kib_page_and_rejects_other_images() {
        use reunwind_elf::{ELFCLASS64, ELFDATA2LSB, EV_CURRENT};

        let mut bytes = std::vec![0u8; VDSO_IMAGE_MAX as usize];
        bytes[..4].copy_from_slice(&ELF_MAGIC);
        bytes[4..7].copy_from_slice(&[ELFCLASS64, ELFDATA2LSB, EV_CURRENT]);
        let base = 0x1000u64;
        let len = bytes.len() as u64;
        let copy = |limit: u64, len: u64| {
            MappedElf::copy_from_memory_limited(base, len, limit, |addr, dst| {
                let Some(start) = addr
                    .checked_sub(base)
                    .and_then(|offset| usize::try_from(offset).ok())
                else {
                    return false;
                };
                let Some(source) = bytes.get(start..start.saturating_add(dst.len())) else {
                    return false;
                };
                dst.copy_from_slice(source);
                true
            })
        };
        assert!(copy(MEMORY_IMAGE_MAX, len).is_none());
        let copied = copy(memory_image_limit(b"[vdso]"), len).expect("64 KiB vDSO");
        assert!(copied.elf().is_some());
        assert!(copy(memory_image_limit(b"[vdso]"), len + 8).is_none());
        assert_eq!(memory_image_limit(b"[vdso]"), VDSO_IMAGE_MAX);
        assert_eq!(memory_image_limit(b"/lib/libc.so.6"), MEMORY_IMAGE_MAX);
    }

    #[test]
    fn copy_from_memory_limited_rejects_lengths_above_isize_max() {
        let too_large = (isize::MAX as u64) + 1;
        let mut called = false;
        let copy = MappedElf::copy_from_memory_limited(0x1000, too_large, u64::MAX, |_, dst| {
            called = true;
            dst.copy_from_slice(&ELF_MAGIC[..dst.len().min(ELF_MAGIC.len())]);
            true
        });
        assert!(copy.is_none());
        assert!(!called);
    }

    #[test]
    fn failed_map_file_preserves_errno() {
        let sentinel = libc::EXDEV;
        // SAFETY: `errno::slot()` returns the calling thread's errno location.
        unsafe { *crate::errno::slot() = sentinel };
        // Opening `/dev/null` fails regular-file validation without leaking errno.
        // SAFETY: Literal C string is valid and NUL-terminated.
        let dev_null = unsafe { MappedElf::open_file(c"/dev/null".as_ptr()) };
        assert!(dev_null.is_none());
        assert_eq!(crate::errno::errno(), sentinel);
        // A nonexistent path also preserves errno.
        // SAFETY: Literal C string is valid and NUL-terminated.
        let missing = unsafe { MappedElf::open_file(c"/nonexistent-reunwind-path".as_ptr()) };
        assert!(missing.is_none());
        assert_eq!(crate::errno::errno(), sentinel);
    }
}
