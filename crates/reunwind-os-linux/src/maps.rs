// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Async-signal-safe Linux `/proc/<pid>/maps` lookup and read-only ELF `mmap` loader.
//!
//! Uses only async-signal-safe POSIX/Linux syscalls (`open`, `read`, `fstat`, `close`,
//! `mmap`, `munmap`) and stack buffers — never `malloc` or `stdio`.

mod deleted;
mod embedded;
mod open;

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

pub use embedded::{closer_symbol, open_embedded_debuginfo};
use open::{Fd, TaskFiles};
use reunwind_elf::{ELF_MAGIC, ELFCLASS32, gnu_debuglink_crc32};
pub use reunwind_elf::{Elf32File, Elf64File, GnuDebugLink};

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

/// Linux proc_pid_exe(5) link to the current process's executable.
pub const SELF_EXE_PATH: &core::ffi::CStr = c"/proc/self/exe";

/// Size of a buffer that holds any pathname the kernel reports, including its NUL terminator
/// (`PATH_MAX = 4096`, POSIX `<limits.h>`, Linux `uapi/linux/limits.h`).
pub const PATH_MAX: usize = libc::PATH_MAX as usize;

/// File identity from the device and inode columns of proc_pid_maps(5).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MapFileId {
    major: u64,
    minor: u64,
    inode: u64,
}

/// Parsed single line from Linux `/proc/<pid>/maps` (`proc(5)`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MapEntry<'a> {
    pub file: MapFileId,
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub executable: bool,
    pub path: &'a [u8],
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
    /// Whether `/proc/<pid>/maps` marks the region executable.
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
        Self::read(|stat| unsafe { libc::stat64(path.as_ptr(), stat) })
    }

    /// Check the descriptor we will map, even if its pathname has been replaced.
    fn of_descriptor(fd: c_int) -> Option<Self> {
        // SAFETY: The callback forwards writable storage.
        Self::read(|stat| unsafe { libc::fstat64(fd, stat) })
    }

    /// Return the identity of a mappable regular file that a stat(2) call describes.
    #[allow(
        clippy::unnecessary_cast,
        clippy::useless_conversion,
        reason = "the C library decides the field types"
    )]
    fn read(call: impl FnOnce(*mut libc::stat64) -> c_int) -> Option<Self> {
        // stat(2): use the large-file layout on 32-bit glibc as well as musl.
        let mut stat = MaybeUninit::<libc::stat64>::zeroed();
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
        let id = FileId::of_descriptor(fd.raw())?;
        let size = id.size;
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
        let size = usize::try_from(len).ok()?;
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

// Linux UAPI linux/fs.h, PROCMAP_QUERY (Linux 6.11).
#[repr(C)]
#[derive(Default)]
struct ProcmapQuery {
    size: u64,
    query_flags: u64,
    query_addr: u64,
    start: u64,
    end: u64,
    flags: u64,
    page_size: u64,
    offset: u64,
    inode: u64,
    major: u32,
    minor: u32,
    name_size: u32,
    build_id_size: u32,
    name_addr: u64,
    build_id_addr: u64,
}

fn query_mapping(pid: i32, ip: u64, path: &mut [u8]) -> Option<MapMatch> {
    query_mapping_id(pid, ip, path, &mut []).map(|(m, _)| m)
}

fn query_mapping_id(
    pid: i32,
    ip: u64,
    path: &mut [u8],
    id: &mut [u8],
) -> Option<(MapMatch, usize)> {
    let _errno = crate::errno::ErrnoGuard::save();
    let mut proc_path = [0; 40];
    let pathname = format_proc_maps_path(pid, &mut proc_path)?;
    let build_id_size = u32::try_from(id.len()).ok()?;
    // SAFETY: pathname is a terminated /proc path.
    let fd = unsafe { libc::open(pathname, libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mut query = ProcmapQuery {
        size: size_of::<ProcmapQuery>() as u64,
        query_addr: ip,
        name_size: path.len().min(PATH_MAX) as u32,
        // Linux UAPI linux/fs.h, procmap_query: omit both fields for
        // identity-only queries. Even an empty slice has a non-null pointer.
        name_addr: if path.is_empty() {
            0
        } else {
            path.as_mut_ptr() as usize as u64
        },
        build_id_size,
        build_id_addr: if id.is_empty() {
            0
        } else {
            id.as_mut_ptr() as usize as u64
        },
        ..ProcmapQuery::default()
    };
    // asm-generic/ioctl.h: _IOWR('f', 17, struct procmap_query).
    const QUERY: u32 = 0xc000_6611 | ((size_of::<ProcmapQuery>() as u32) << 16);
    // SAFETY: both output buffers are writable for their advertised sizes through ioctl.
    // The `libc` request type is `c_ulong` on glibc and `c_int` on musl.
    let rc = unsafe { libc::ioctl(fd, QUERY as _, &raw mut query) };
    // SAFETY: fd was opened above and is no longer in use.
    unsafe { libc::close(fd) };
    if rc != 0 || !(query.start..query.end).contains(&ip) {
        return None;
    }
    // Linux UAPI PROCMAP_QUERY returns a complete NUL-terminated name or
    // ENAMETOOLONG. On error remote_mapping retries through the streaming maps reader.
    let path_len = query.name_size.saturating_sub(1) as usize;
    if !path.is_empty() {
        *path.get_mut(path_len)? = 0;
    }
    Some((
        MapMatch {
            file: MapFileId {
                major: query.major.into(),
                minor: query.minor.into(),
                inode: query.inode,
            },
            segbase: query.start,
            end: query.end,
            mapoff: query.offset,
            executable: query.flags & 4 != 0, // PROCMAP_QUERY_VMA_EXECUTABLE
            path_len,
            path_truncated: false,
        },
        query.build_id_size as usize,
    ))
}

/// Resolve the current VMA on every lookup, including after exec or remapping.
/// Older kernels expose the same mapping identity through proc_pid_maps(5).
pub fn remote_mapping(pid: i32, ip: u64, path: &mut [u8]) -> Option<MapMatch> {
    if pid <= 0 {
        return None;
    }
    // With no space even for a terminator, the scanner can still tell
    // the caller whether a nonempty name was truncated.
    if !path.is_empty()
        && let Some(m) = query_mapping(pid, ip, path)
    {
        return Some(m);
    }
    find_mapping_for_ip(pid, ip, path)
}

fn matching_file(fd: Fd, id: MapFileId) -> Option<MappedElf> {
    let file = MappedElf::map_file(fd)?;
    // Compare two proc_pid_maps(5) identities before reading the ELF. On
    // Btrfs, fstat(2) reports a subvolume device while maps uses the
    // superblock device. Overlayfs can also translate the device and inode.
    let addr = file.ptr as u64;
    let mapped =
        query_mapping(-1, addr, &mut []).or_else(|| find_mapping_for_ip(-1, addr, &mut []))?;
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

/// Open an ELF corresponding to this mapping. Every path, including map_files,
/// must resolve to the original device and inode.
pub fn open_remote_file(pid: i32, m: &MapMatch, name: &[u8]) -> Option<MappedElf> {
    if pid <= 0 || m.path_truncated || m.file.inode == 0 || !name.starts_with(b"/") {
        return None;
    }
    let _errno = crate::errno::ErrnoGuard::save();
    let mut buf = [0; PROC_ROOT_MAX + PATH_MAX];
    let task = TaskFiles::for_tid(pid);
    let prefix = format_proc_path(pid, b"/root", &mut buf)?;
    join_path_nul(&[name], &mut buf[prefix..])?;
    open_candidates(pid, m, &buf, task.as_ref().map(|task| (task, prefix)))
}

// Keep the extra pathname buffer off the common signal-handler path.
// A failed rooted lookup must leave the literal unrooted spelling intact.
#[inline(never)]
fn alternate_name(name: &[u8], lookup: impl Fn(&[u8]) -> Option<MappedElf>) -> Option<MappedElf> {
    let mut buf = [0; PROC_ROOT_MAX + PATH_MAX];
    if let Some(stripped) = name.strip_suffix(b" (deleted)") {
        join_path_nul(&[stripped], &mut buf)?;
        if let Some(file) = lookup(&buf) {
            return Some(file);
        }
    }
    for candidate in [Some(name), name.strip_suffix(b" (deleted)")]
        .into_iter()
        .flatten()
    {
        if unescape_maps_name(candidate, &mut buf).is_some()
            && let Some(file) = lookup(&buf)
        {
            return Some(file);
        }
    }
    None
}

/// Open a NUL-terminated maps pathname, optionally prefixed by the process
/// root. Keep the procfs spelling for callers. A negative pid refers to self.
pub fn open_mapping_file(pid: i32, m: &MapMatch, path: &[u8]) -> Option<MappedElf> {
    if m.path_truncated || m.file.inode == 0 || !path.starts_with(b"/") {
        return None;
    }
    open_candidates(pid, m, path, None)
}

fn open_candidates(
    pid: i32,
    m: &MapMatch,
    path: &[u8],
    task: Option<(&TaskFiles, usize)>,
) -> Option<MappedElf> {
    let name = CStr::from_bytes_until_nul(path).ok()?.to_bytes();
    let lookup = |path: &[u8]| {
        let candidate = CStr::from_bytes_until_nul(path).ok()?;
        let fd = match task {
            Some((task, prefix)) => task.open(candidate, prefix),
            None => Fd::open(candidate),
        }?;
        matching_file(fd, m.file)
    };
    if let Some(file) = lookup(path) {
        return Some(file);
    }
    let deleted = name.ends_with(b" (deleted)");
    if (deleted || name.windows(4).any(|s| s == br"\012"))
        && let Some(file) = alternate_name(name, lookup)
    {
        return Some(file);
    }
    let mut buf = [0; PROC_ROOT_MAX + 48];
    if deleted {
        // The target may have exec'd, or this may be a deleted DSO.
        // Check the reopened executable against the original mapping too.
        if let Some(file) = task
            .and_then(|(task, _)| task.executable())
            .and_then(|fd| matching_file(fd, m.file))
        {
            return Some(file);
        }
        format_proc_path(pid, b"/exe", &mut buf)?;
        if let Some(file) = Fd::open(CStr::from_bytes_until_nul(&buf).ok()?)
            .and_then(|fd| matching_file(fd, m.file))
        {
            return Some(file);
        }
    }
    // proc_pid_map_files(5) can still name an unlinked shared object.
    let mut suffix = [0u8; 48];
    let mut at = b"/map_files/".len();
    suffix[..at].copy_from_slice(b"/map_files/");
    for (i, addr) in [m.segbase, m.end].into_iter().enumerate() {
        if i != 0 {
            suffix[at] = b'-';
            at += 1;
        }
        let mut digits = [0; 16];
        for (shift, digit) in digits.iter_mut().rev().enumerate() {
            *digit = b"0123456789abcdef"[((addr >> (shift * 4)) & 15) as usize];
        }
        let first = digits.iter().position(|&b| b != b'0').unwrap_or(15);
        suffix[at..at + 16 - first].copy_from_slice(&digits[first..]);
        at += 16 - first;
    }
    format_proc_path(pid, &suffix[..at], &mut buf)?;
    matching_file(Fd::open(CStr::from_bytes_until_nul(&buf).ok()?)?, m.file)
}

/// Resolve an ELF in a stopped Linux process, copying anonymous images through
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
    let debug = deleted::resolve(pid, ip, &m).ok_or(UnwindError::NoInfo)?;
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
    let mapping = find_mapping_for_ip(-1, ip, &mut buffer).ok_or(UnwindError::Unspecified)?;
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
        unsafe { libc::syscall(libc::SYS_munmap, ptr, size) };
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

fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return None,
        };
        val = val.checked_mul(16)?.checked_add(digit)?;
    }
    Some(val)
}

fn next_token(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let start = input.iter().position(|&b| b != b' ' && b != b'\t')?;
    let rest = &input[start..];
    match rest.iter().position(|&b| b == b' ' || b == b'\t') {
        Some(end) => Some((&rest[..end], &rest[end..])),
        None => Some((rest, &[])),
    }
}

/// Parse a single `/proc/<pid>/maps` line (`start-end perms offset dev inode [path]`, `proc(5)`).
pub fn parse_maps_line(line: &[u8]) -> Option<MapEntry<'_>> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);

    let (range_tok, rest) = next_token(line)?;
    let dash = range_tok.iter().position(|&b| b == b'-')?;
    let start = parse_hex_u64(&range_tok[..dash])?;
    let end = parse_hex_u64(&range_tok[dash + 1..])?;

    let (perms, rest) = next_token(rest)?;
    let (offset_tok, rest) = next_token(rest)?;
    let offset = parse_hex_u64(offset_tok)?;

    let (dev, rest) = next_token(rest)?;
    let (inode, rest) = next_token(rest)?;

    let path = match rest.iter().position(|&b| b != b' ' && b != b'\t') {
        Some(pos) => &rest[pos..],
        None => &[],
    };

    let colon = dev.iter().position(|&b| b == b':')?;
    let file = MapFileId {
        major: parse_hex_u64(&dev[..colon])?,
        minor: parse_hex_u64(&dev[colon + 1..])?,
        inode: core::str::from_utf8(inode).ok()?.parse().ok()?,
    };
    Some(MapEntry {
        file,
        start,
        end,
        offset,
        executable: perms.get(2) == Some(&b'x'),
        path,
    })
}

/// Write `/proc/self<suffix>` (for `pid < 0`) or `/proc/<pid><suffix>` plus a NUL into `buf`,
/// returning the length without the NUL, or `None` if `buf` is too small.
fn format_proc_path(pid: i32, suffix: &[u8], buf: &mut [u8]) -> Option<usize> {
    let mut digits = [0u8; 10];
    let id: &[u8] = if pid < 0 {
        b"self"
    } else {
        let mut n = pid.unsigned_abs();
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        &digits[at..]
    };
    let mut len = 0usize;
    for part in [b"/proc/".as_slice(), id, suffix] {
        buf.get_mut(len..len + part.len())?.copy_from_slice(part);
        len += part.len();
    }
    *buf.get_mut(len)? = 0;
    Some(len)
}

/// Format `/proc/self/maps\0` (for `pid < 0`) or `/proc/<pid>/maps\0` into `buf` without `alloc`.
fn format_proc_maps_path(pid: i32, buf: &mut [u8; 40]) -> Option<*const c_char> {
    format_proc_path(pid, b"/maps", buf)?;
    Some(buf.as_ptr().cast::<c_char>())
}

/// Room for `/proc/<pid>/root` with any non-negative `pid_t`, or `/proc/self/root`, plus a NUL.
pub const PROC_ROOT_MAX: usize = 32;

/// Store `/proc/<pid>/root` (`/proc/self/root` for `pid < 0`) in `buf` and return its length,
/// if that directory can be opened: the process's root directory (`proc(5)`), through which
/// its files are reachable even when it runs in another mount namespace or chroot.
///
/// The check opens the directory instead of calling `stat(2)`, whose `struct stat` layout
/// differs between C libraries.
pub fn proc_root_dir(pid: i32, buf: &mut [u8; PROC_ROOT_MAX]) -> Option<usize> {
    let len = format_proc_path(pid, b"/root", buf)?;
    // SAFETY: `buf` holds a NUL-terminated path.
    let fd = unsafe {
        libc::open(
            buf.as_ptr().cast::<c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: Closing the descriptor opened above.
    let _ = unsafe { libc::close(fd) };
    Some(len)
}

/// Upper bound on the fields that precede the pathname of a `/proc/<pid>/maps` line,
/// `start-end perms offset dev inode` (`proc(5)`), once runs of whitespace are collapsed: two
/// 16-digit addresses, 4 permission characters, a 16-digit offset, a `major:minor` device and
/// a 20-digit inode with their separators take under 100 bytes.
const MAPS_FIELDS_MAX: usize = 128;

/// Size of the chunks read from `/proc/<pid>/maps`. Kept small because the lookups that read
/// the file also hold a `PATH_MAX` path buffer on the stack, possibly inside a signal handler.
const MAPS_READ_CHUNK: usize = 1024;

/// Progress through the current `/proc/<pid>/maps` line.
#[derive(Copy, Clone, Debug)]
enum MapsLineState {
    /// Collecting the five fields that precede the pathname.
    Fields,
    /// In the line whose range covers the IP: skipping the padding before the pathname
    /// (`started == false`), then storing the pathname.
    Matched { entry: MapMatch, started: bool },
    /// Ignoring the rest of a line that does not cover the IP or is malformed.
    Skip,
}

#[cfg(target_pointer_width = "64")]
struct HeaderSearch<'a> {
    code: MapMatch,
    inspect: &'a mut dyn FnMut(u64, u64) -> bool,
    saw_code: bool,
    found_header: bool,
}

#[cfg(target_pointer_width = "64")]
impl<'a> HeaderSearch<'a> {
    fn new(code: MapMatch, inspect: &'a mut dyn FnMut(u64, u64) -> bool) -> Self {
        Self {
            code,
            inspect,
            saw_code: false,
            found_header: false,
        }
    }

    // proc_pid_maps(5) orders VMAs by address, which need not be file
    // order. Stop only after matching the load layout and rechecking the
    // original code mapping in this same pass.
    fn matches(&mut self, entry: MapEntry<'_>) -> bool {
        if entry.file == self.code.file {
            if entry.start == self.code.segbase {
                self.saw_code = entry.end == self.code.end
                    && entry.offset == self.code.mapoff
                    && entry.executable;
            } else if !self.found_header && entry.offset == 0 {
                self.found_header = (self.inspect)(entry.start, entry.end);
            }
        }
        self.saw_code && self.found_header
    }
}

/// Incremental `/proc/<pid>/maps` parser that streams the pathname of the line covering `ip`
/// straight into the caller's buffer, so pathnames up to `PATH_MAX` need no line buffer.
struct MapsScanner<'p> {
    #[cfg(target_pointer_width = "64")]
    header: Option<HeaderSearch<'p>>,
    ip: u64,
    path_buf: &'p mut [MaybeUninit<u8>],
    fields: [u8; MAPS_FIELDS_MAX],
    fields_len: usize,
    tokens: usize,
    in_token: bool,
    state: MapsLineState,
}

impl<'p> MapsScanner<'p> {
    fn from_initialized(ip: u64, path: &'p mut [u8]) -> Self {
        // SAFETY: MaybeUninit<u8> has the same layout as u8. The scanner
        // only stores initialized bytes and never exposes the slice.
        let out = unsafe { core::slice::from_raw_parts_mut(path.as_mut_ptr().cast(), path.len()) };
        Self::new(ip, out)
    }

    fn new(ip: u64, path_buf: &'p mut [MaybeUninit<u8>]) -> Self {
        Self {
            #[cfg(target_pointer_width = "64")]
            header: None,
            ip,
            path_buf,
            fields: [0; MAPS_FIELDS_MAX],
            fields_len: 0,
            tokens: 0,
            in_token: false,
            state: MapsLineState::Fields,
        }
    }

    /// Consume the next chunk of the file, returning the mapping once its line is complete.
    fn feed(&mut self, chunk: &[u8]) -> Option<MapMatch> {
        for &b in chunk {
            if b == b'\n' {
                if let Some(found) = self.end_line() {
                    return Some(found);
                }
                continue;
            }
            match &mut self.state {
                MapsLineState::Fields => self.push_field_byte(b),
                MapsLineState::Matched { entry, started } => {
                    if !*started && (b == b' ' || b == b'\t') {
                        continue;
                    }
                    *started = true;
                    // Keep room for the NUL terminator. A pathname that does not fit is
                    // flagged rather than silently cut short.
                    if entry.path_len + 1 < self.path_buf.len() {
                        self.path_buf[entry.path_len].write(b);
                        entry.path_len += 1;
                    } else {
                        entry.path_truncated = true;
                    }
                }
                MapsLineState::Skip => {}
            }
        }
        None
    }

    /// Finish a trailing line that has no newline.
    fn finish(&mut self) -> Option<MapMatch> {
        if self.fields_len == 0 && matches!(self.state, MapsLineState::Fields) {
            return None;
        }
        self.end_line()
    }

    fn push_field_byte(&mut self, b: u8) {
        if b == b' ' || b == b'\t' {
            if !self.in_token {
                return;
            }
            self.in_token = false;
            self.tokens += 1;
            self.push_raw(b' ');
            // `start-end perms offset dev inode`: the pathname, if any, follows the fifth field.
            if self.tokens == 5 && matches!(self.state, MapsLineState::Fields) {
                self.state = self.match_fields();
            }
        } else {
            self.in_token = true;
            self.push_raw(b);
        }
    }

    fn push_raw(&mut self, b: u8) {
        match self.fields.get_mut(self.fields_len) {
            Some(slot) => {
                *slot = b;
                self.fields_len += 1;
            }
            None => self.state = MapsLineState::Skip,
        }
    }

    /// Match either an IP or a pair of related code and header VMAs.
    fn match_fields(&mut self) -> MapsLineState {
        let Some(entry) = parse_maps_line(&self.fields[..self.fields_len]) else {
            return MapsLineState::Skip;
        };
        let matched = (entry.start..entry.end).contains(&self.ip);
        #[cfg(target_pointer_width = "64")]
        let matched = self
            .header
            .as_mut()
            .map_or(matched, |search| search.matches(entry));
        if matched {
            MapsLineState::Matched {
                entry: MapMatch {
                    file: entry.file,
                    segbase: entry.start,
                    end: entry.end,
                    mapoff: entry.offset,
                    executable: entry.executable,
                    path_len: 0,
                    path_truncated: false,
                },
                started: false,
            }
        } else {
            MapsLineState::Skip
        }
    }

    fn end_line(&mut self) -> Option<MapMatch> {
        if matches!(self.state, MapsLineState::Fields) {
            self.state = self.match_fields();
        }
        let found = match self.state {
            MapsLineState::Matched { entry, .. } => {
                if let Some(nul) = self.path_buf.get_mut(entry.path_len) {
                    nul.write(0);
                }
                Some(entry)
            }
            _ => None,
        };
        self.fields_len = 0;
        self.tokens = 0;
        self.in_token = false;
        self.state = MapsLineState::Fields;
        found
    }
}

/// Locate the `/proc/<pid>/maps` entry containing `ip`.
///
/// Pass `pid < 0` to inspect `/proc/self/maps`. The mapping's pathname (empty for anonymous
/// mappings) is stored NUL-terminated in `path_buf`, which should hold [`PATH_MAX`] bytes. A
/// longer pathname leaves a NUL-terminated prefix with [`MapMatch::path_truncated`] set; callers
/// must not open or report it.
pub fn find_mapping_for_ip(pid: i32, ip: u64, path_buf: &mut [u8]) -> Option<MapMatch> {
    scan_mapping(pid, &mut MapsScanner::from_initialized(ip, path_buf))
}

/// Like [`find_mapping_for_ip`], with a possibly uninitialized C output buffer.
///
/// # Safety
///
/// The caller must provide exclusive access to `len` writable bytes at
/// `path` in a single allocation. Only the pathname and NUL are initialized.
pub unsafe fn find_mapping_for_ip_raw(
    pid: i32,
    ip: u64,
    path: *mut c_char,
    len: usize,
) -> Option<MapMatch> {
    if path.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: The caller guarantees writable storage. MaybeUninit makes no
    // assumption about the old contents or the bytes after the terminator.
    let out = unsafe { core::slice::from_raw_parts_mut(path.cast::<MaybeUninit<u8>>(), len) };
    scan_mapping(pid, &mut MapsScanner::new(ip, out))
}

#[cfg(target_pointer_width = "64")]
fn local_mapping(ip: u64) -> Option<MapMatch> {
    query_mapping(-1, ip, &mut []).or_else(|| find_mapping_for_ip(-1, ip, &mut []))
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
    let mut visit = |start, end| {
        result = inspect(start, end, offset);
        result.is_some()
    };
    let mut scanner = MapsScanner::new(ip, &mut []);
    scanner.header = Some(HeaderSearch::new(code, &mut visit));
    scan_mapping(-1, &mut scanner)?;
    result
}

fn scan_mapping(pid: i32, scanner: &mut MapsScanner<'_>) -> Option<MapMatch> {
    let mut proc_path = [0u8; 40];
    let proc_cstr = format_proc_maps_path(pid, &mut proc_path)?;

    // SAFETY: `proc_cstr` is a valid stack-allocated NUL-terminated path.
    let fd = unsafe { libc::open(proc_cstr, libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }

    let mut chunk = [0u8; MAPS_READ_CHUNK];
    let mut found = None;
    loop {
        // SAFETY: `fd` is open and `chunk` is valid writable stack storage.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast::<c_void>(), chunk.len()) };
        let Ok(n) = usize::try_from(n) else {
            break;
        };
        if n == 0 {
            found = scanner.finish();
            break;
        }
        found = scanner.feed(&chunk[..n.min(chunk.len())]);
        if found.is_some() {
            break;
        }
    }

    // SAFETY: Closing valid `fd`.
    let _ = unsafe { libc::close(fd) };
    found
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

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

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

        for path in ["/dev/null", "/tmp"] {
            let file = std::fs::File::open(path).unwrap();
            assert_eq!(FileId::of_descriptor(file.as_raw_fd()), None);
        }
    }

    #[test]
    fn identity_query_needs_no_path() {
        let ip = identity_query_needs_no_path as *const () as u64;
        let text = find_mapping_for_ip(-1, ip, &mut [0; PATH_MAX]).unwrap();
        // Compare the two requests on the same mapping. Older kernels
        // support neither, but matching_file must still succeed there.
        if query_mapping(-1, ip, &mut [0; PATH_MAX]).is_some() {
            let id = query_mapping(-1, ip, &mut []).unwrap();
            assert_eq!(id.file, text.file);
            assert_eq!(
                (id.segbase, id.end, id.mapoff),
                (text.segbase, text.end, text.mapoff)
            );
            assert_eq!(id.path_len, 0);
        }
        assert!(matching_file(Fd::open(SELF_EXE_PATH).unwrap(), text.file).is_some());
    }

    #[test]
    fn formats_proc_paths() {
        let mut buf = [0xffu8; PROC_ROOT_MAX];
        assert_eq!(format_proc_path(-1, b"/root", &mut buf), Some(15));
        assert_eq!(&buf[..16], b"/proc/self/root\0");
        assert_eq!(format_proc_path(0, b"/maps", &mut buf), Some(12));
        assert_eq!(&buf[..13], b"/proc/0/maps\0");
        assert_eq!(format_proc_path(i32::MAX, b"/root", &mut buf), Some(21));
        assert_eq!(&buf[..22], b"/proc/2147483647/root\0");
        // No room for the NUL.
        assert_eq!(format_proc_path(-1, b"/root", &mut [0u8; 15]), None);

        let mut root = [0u8; PROC_ROOT_MAX];
        assert_eq!(proc_root_dir(-1, &mut root), Some(15));
        assert_eq!(&root[..15], b"/proc/self/root");
        // Not a process: there is no such directory.
        assert_eq!(proc_root_dir(i32::MAX, &mut root), None);
    }

    #[test]
    fn parses_proc_maps_line() {
        let line = b"55e690801000-55e690825000 r-xp 00001000 08:01 123456   /usr/bin/my prog\n";
        let entry = parse_maps_line(line).expect("valid maps line");
        assert_eq!(entry.start, 0x55e6_9080_1000);
        assert_eq!(entry.end, 0x55e6_9082_5000);
        assert_eq!(entry.offset, 0x1000);
        assert_eq!(entry.path, b"/usr/bin/my prog");

        let anon = b"7ffe00000000-7ffe00021000 rw-p 00000000 00:00 0\n";
        let entry2 = parse_maps_line(anon).expect("valid anon line");
        assert_eq!(entry2.path, b"");
    }

    #[test]
    fn scanner_initializes_only_the_path_and_terminator() {
        let mut path = [MaybeUninit::<u8>::uninit(); 8];
        path[7].write(0xa5);
        let mut scanner = MapsScanner::new(0x00e03000, &mut path);
        let found = scanner.feed(MAPS_TEXT).expect("heap mapping");
        assert_eq!(found.path_len, 6);
        assert!(!found.path_truncated);
        // SAFETY: The scanner wrote the path and terminator, and the test
        // initialized the final guard byte. Miri checks all eight bytes.
        let bytes = path.map(|byte| unsafe { byte.assume_init() });
        assert_eq!(&bytes, b"[heap]\0\xa5");
    }

    /// Feed `text` to a scanner in `chunk`-byte pieces, as successive `read(2)` calls would.
    fn scan(text: &[u8], ip: u64, chunk: usize, path_buf: &mut [u8]) -> Option<MapMatch> {
        let mut scanner = MapsScanner::from_initialized(ip, path_buf);
        for piece in text.chunks(chunk) {
            if let Some(found) = scanner.feed(piece) {
                return Some(found);
            }
        }
        scanner.finish()
    }

    const MAPS_TEXT: &[u8] =
        b"00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon\n\
        00651000-00652000 rw-p 00051000 08:02 173521      /usr/bin/my prog \n\
        00e03000-00e24000 rw-p 00000000 00:00 0           [heap]\n\
        35b1800000-35b1820000 r-xp 00000000 08:02 135522  /usr/lib64/ld-2.15.so\n\
        7fff0000-7fff1000 rw-p 00000000 00:00 0\n\
        7fff2000-7fff3000 r--p 00000000 00:00 0";

    #[test]
    fn scanner_streams_matching_path_across_chunks() {
        for chunk in [1, 3, 7, 64, MAPS_READ_CHUNK] {
            let mut path = [0xffu8; PATH_MAX];
            let m = scan(MAPS_TEXT, 0x35b1800010, chunk, &mut path).expect("ld.so line");
            assert_eq!(
                (m.segbase, m.end, m.mapoff),
                (0x35b1800000, 0x35b1820000, 0)
            );
            assert!(!m.path_truncated);
            assert_eq!(&path[..=m.path_len], b"/usr/lib64/ld-2.15.so\0");

            let m = scan(MAPS_TEXT, 0x00651000, chunk, &mut path).expect("second line");
            assert_eq!(m.mapoff, 0x51000);
            assert_eq!(&path[..=m.path_len], b"/usr/bin/my prog \0");

            let m = scan(MAPS_TEXT, 0x7fff0800, chunk, &mut path).expect("anonymous line");
            assert_eq!((m.path_len, m.path_truncated, path[0]), (0, false, 0));

            // Trailing line without a newline.
            let m = scan(MAPS_TEXT, 0x7fff2000, chunk, &mut path).expect("last line");
            assert_eq!((m.segbase, m.path_len, path[0]), (0x7fff2000, 0, 0));

            assert_eq!(scan(MAPS_TEXT, 0x10, chunk, &mut path), None);
        }
    }

    #[test]
    fn scanner_flags_paths_longer_than_the_buffer() {
        let mut text = b"1000-2000 r-xp 00001000 08:01 42 /".to_vec();
        text.extend(core::iter::repeat_n(b'a', 3000));
        text.extend_from_slice(b"/lib.so\n3000-4000 r-xp 0 08:01 43 /b\n");
        let full_len = 1 + 3000 + 7;

        let mut path = [0u8; PATH_MAX];
        let m = scan(&text, 0x1800, 5, &mut path).expect("long line");
        assert!(!m.path_truncated);
        assert_eq!(m.path_len, full_len);
        assert!(path[..m.path_len].ends_with(b"aaa/lib.so"));
        assert_eq!(path[m.path_len], 0);

        let mut small = [0xffu8; 600];
        let m = scan(&text, 0x1800, 5, &mut small).expect("long line, small buffer");
        assert!(m.path_truncated);
        assert_eq!(m.path_len, small.len() - 1);
        assert_eq!(small[small.len() - 1], 0);

        // The following line still parses after a long one.
        let m = scan(&text, 0x3000, 5, &mut small).expect("line after the long one");
        assert_eq!(&small[..=m.path_len], b"/b\0");
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn scanner_matches_split_headers_across_unrelated_mappings() {
        let maps = b"1000-2000 r--p 0 08:02 91 /old\n\
                     2000-3000 r--p 0 08:01 91 /other\n\
                     3000-4000 r--p 0 00:00 0\n\
                     4000-5000 r--p 0 08:02 91 /real\n\
                     5000-6000 r--p 0 08:02 92 /other\n\
                     6000-7000 r-xp 1000 08:02 91 /real\n";
        let code = MapsScanner::new(0x6123, &mut []).feed(maps).unwrap();
        let mut candidates = [0; 2];
        let mut n = 0;
        let mut visit = |start, _| {
            candidates[n] = start;
            n += 1;
            start == 0x4000
        };
        let mut scanner = MapsScanner::new(0x6123, &mut []);
        scanner.header = Some(HeaderSearch::new(code, &mut visit));
        assert_eq!(
            maps.chunks(7).find_map(|part| scanner.feed(part)),
            Some(code)
        );
        assert_eq!(candidates, [0x1000, 0x4000]);
    }

    #[test]
    fn scanner_skips_malformed_lines() {
        // A line cut short, a bad address, and fields longer than `MAPS_FIELDS_MAX`.
        let mut text: Vec<u8> = b"1000-2000 r-xp\nzz-2000 r-xp 0 0:0 0 /x\n".to_vec();
        text.extend_from_slice(&[b'0'; MAPS_FIELDS_MAX + 8]);
        text.extend_from_slice(b"1000-2000 r-xp 0 0:0 0 /y\n1000-2000 r-xp 0 0:0 0 /z\n");
        let mut path = [0u8; 64];
        let m = scan(&text, 0x1000, 4, &mut path).expect("well-formed line");
        assert_eq!(&path[..=m.path_len], b"/z\0");
    }

    // Test symbol lookup through the ELF64 reader.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn finds_own_function_in_proc_self_maps_and_maps_elf() {
        let addr = finds_own_function_in_proc_self_maps_and_maps_elf as *const () as usize as u64;
        let mut path = [0u8; PATH_MAX];
        let m = find_mapping_for_ip(-1, addr, &mut path).expect("own mapping in /proc/self/maps");
        assert!(m.segbase <= addr && addr < m.end);
        assert!(m.path_len > 0);
        assert_eq!(path[m.path_len], 0);

        // SAFETY: `path` is NUL-terminated.
        let mapped = unsafe { MappedElf::open_cstr(path.as_ptr().cast::<c_char>()) }
            .expect("own executable should map as ELF64");
        let elf = mapped.elf().expect("valid ELF64");
        let load_off = elf
            .load_offset(m.segbase, m.mapoff, addr)
            .expect("load_offset for own executable");
        let sym = elf
            .lookup_symbol(addr, load_off)
            .expect("should resolve own test symbol");
        assert!(!sym.name.is_empty());
    }

    // The test also checks the ELF64 vDSO's GNU exception frame header.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn copies_the_vdso_image_from_memory() {
        // SAFETY: `getauxval` only reads the process's auxiliary vector.
        // `AT_SYSINFO_EHDR` names the vDSO's ELF header entry (`getauxval(3)`).
        let base = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) } as u64;
        assert_ne!(base, 0, "no vDSO");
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
        assert_eq!(copy.as_slice(), original.as_slice());
        assert!(
            copy.elf()
                .and_then(|elf| elf.eh_frame_hdr_range())
                .is_some()
        );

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
}
