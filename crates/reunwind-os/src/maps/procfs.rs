// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux process mappings from `/proc/<pid>/maps` and `PROCMAP_QUERY`.

use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

/// Remember a kernel-wide `ENOTTY` for non-build-ID `PROCMAP_QUERY` (Linux < 6.11).
/// Never cache `ENOSYS` (commonly returned by per-thread seccomp filters) or suppress
/// build-ID queries required by `deleted_image`.
static PROCMAP_QUERY_UNSUPPORTED: AtomicBool = AtomicBool::new(false);

fn should_cache_procmap_unsupported(err: libc::c_int, has_build_id: bool) -> bool {
    !has_build_id && err == libc::ENOTTY
}

pub(super) use super::deleted::resolve as deleted_image;
use super::open::{Fd, TaskFiles};
use super::{
    MapFileId, MapMatch, MappedElf, PATH_MAX, join_path_nul, matching_file, unescape_maps_name,
};
use crate::sys;

/// Linux proc_pid_exe(5) link to the current process's executable.
pub const SELF_EXE_PATH: &core::ffi::CStr = c"/proc/self/exe";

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

fn open_retry_eintr(path: &CStr, flags: libc::c_int) -> libc::c_int {
    loop {
        let fd = sys::open(path, flags);
        if fd >= 0 || crate::errno::errno() != libc::EINTR {
            return fd;
        }
    }
}

// DEVIATION(proc-thread-self-fallback, unw_get_proc_name man page): Fall back to
// /proc/thread-self/{maps,exe,root} for local lookups after the thread-group leader exits.
const THREAD_SELF_MAPS: &CStr = c"/proc/thread-self/maps";
const THREAD_SELF_EXE: &CStr = c"/proc/thread-self/exe";
const THREAD_SELF_ROOT: &CStr = c"/proc/thread-self/root";

fn query_mapping_at(
    pathname: &CStr,
    ip: u64,
    path: &mut [u8],
    id: &mut [u8],
) -> Result<(MapMatch, usize), (bool, libc::c_int)> {
    let build_id_size = u32::try_from(id.len()).map_err(|_| (true, libc::EINVAL))?;
    let fd = open_retry_eintr(pathname, libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return Err((true, crate::errno::errno()));
    }
    let cap = path.len().min(PATH_MAX);
    let mut query = ProcmapQuery {
        size: size_of::<ProcmapQuery>() as u64,
        query_addr: ip,
        name_size: cap as u32,
        // Linux UAPI linux/fs.h, procmap_query: omit both fields for
        // identity-only queries. Even an empty slice has a non-null pointer.
        name_addr: if cap == 0 {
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
    let rc = loop {
        // SAFETY: both output buffers are writable for their advertised sizes through ioctl.
        // The `libc` request type is `c_ulong` on glibc and `c_int` on musl.
        let rc = unsafe { libc::ioctl(fd, QUERY as _, &raw mut query) };
        if rc == 0 || crate::errno::errno() != libc::EINTR {
            break rc;
        }
    };
    let err = if rc == 0 { 0 } else { crate::errno::errno() };
    // SAFETY: fd was opened above and is no longer in use.
    unsafe { sys::close(fd) };
    if rc != 0 {
        if should_cache_procmap_unsupported(err, !id.is_empty()) {
            PROCMAP_QUERY_UNSUPPORTED.store(true, Ordering::Relaxed);
        }
        return Err((false, err));
    }
    if PROCMAP_QUERY_UNSUPPORTED.load(Ordering::Relaxed) {
        PROCMAP_QUERY_UNSUPPORTED.store(false, Ordering::Relaxed);
    }
    if !(query.start..query.end).contains(&ip) {
        return Err((false, libc::ENOENT));
    }
    // Linux UAPI PROCMAP_QUERY returns a complete NUL-terminated name or
    // ENAMETOOLONG. On error callers retry through the streaming maps reader.
    let path_len = query.name_size.saturating_sub(1) as usize;
    if cap > 0 {
        *path.get_mut(path_len).ok_or((false, libc::EINVAL))? = 0;
    }
    Ok((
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

pub(super) fn query_mapping_id(
    pid: i32,
    ip: u64,
    path: &mut [u8],
    id: &mut [u8],
) -> Option<(MapMatch, usize)> {
    let has_build_id = !id.is_empty();
    if !has_build_id && PROCMAP_QUERY_UNSUPPORTED.load(Ordering::Relaxed) {
        return None;
    }
    let _errno = crate::errno::ErrnoGuard::save();
    let mut proc_path = [0; 40];
    let pathname = format_proc_maps_path(pid, &mut proc_path)?;
    match query_mapping_at(pathname, ip, path, id) {
        Ok(found) => Some(found),
        // Linux fs/proc/task_mmu.c (do_procmap_query): ESRCH means the
        // target leader's mm is gone; ENOENT means the address is unmapped.
        Err((open_failed, err)) if pid < 0 && (open_failed || err == libc::ESRCH) => {
            query_mapping_at(THREAD_SELF_MAPS, ip, path, id).ok()
        }
        Err(_) => None,
    }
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
            .or_else(|| (pid < 0).then(|| Fd::open(THREAD_SELF_EXE)).flatten())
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
fn format_proc_maps_path(pid: i32, buf: &mut [u8; 40]) -> Option<&CStr> {
    format_proc_path(pid, b"/maps", buf)?;
    CStr::from_bytes_until_nul(buf).ok()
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
    let path = CStr::from_bytes_until_nul(buf).ok()?;
    let fd = sys::open(path, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
    if fd >= 0 {
        // SAFETY: Closing the descriptor opened above.
        unsafe { sys::close(fd) };
        return Some(len);
    }
    if pid < 0 {
        let bytes = THREAD_SELF_ROOT.to_bytes_with_nul();
        buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
        let fd = sys::open(
            THREAD_SELF_ROOT,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if fd >= 0 {
            // SAFETY: Closing the descriptor opened above.
            unsafe { sys::close(fd) };
            return Some(bytes.len() - 1);
        }
    }
    None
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
    if len > 0 {
        // Stage through a zeroed buffer so tools that do not model PROCMAP_QUERY
        // (such as Valgrind 3.26.0) still see initialized bytes copied to `path`.
        let mut tmp = [0u8; 512];
        let cap = len.min(tmp.len());
        if let Some(m) = query_mapping(pid, ip, &mut tmp[..cap])
            && m.path_len < len
            && !tmp[..m.path_len].contains(&b'\n')
        {
            // SAFETY: Caller guarantees `len` writable bytes at `path`, and `tmp` is a disjoint
            // initialized stack buffer of `cap >= m.path_len + 1` bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(tmp.as_ptr(), path.cast(), m.path_len);
                path.add(m.path_len).write(0);
            }
            return Some(m);
        }
    }
    // SAFETY: The caller guarantees writable storage. MaybeUninit makes no
    // assumption about the old contents or the bytes after the terminator.
    let out = unsafe { core::slice::from_raw_parts_mut(path.cast::<MaybeUninit<u8>>(), len) };
    scan_mapping(pid, &mut MapsScanner::new(ip, out))
}

pub(super) fn local_mapping(ip: u64) -> Option<MapMatch> {
    query_mapping(-1, ip, &mut []).or_else(|| find_mapping_for_ip(-1, ip, &mut []))
}

pub(super) fn local_mapping_with_path(ip: u64, path: &mut [u8]) -> Option<MapMatch> {
    if !path.is_empty()
        && let Some(m) = query_mapping(-1, ip, path)
    {
        return Some(m);
    }
    find_mapping_for_ip(-1, ip, path)
}

/// Pass the offset-zero mappings of the file of `code` to `inspect` until it accepts one.
/// `code` must still contain `ip` in the same pass.
#[cfg(target_pointer_width = "64")]
pub(super) fn find_header(
    ip: u64,
    code: MapMatch,
    inspect: &mut dyn FnMut(u64, u64) -> bool,
) -> Option<()> {
    let mut scanner = MapsScanner::new(ip, &mut []);
    scanner.header = Some(HeaderSearch::new(code, inspect));
    scan_mapping(-1, &mut scanner).map(|_| ())
}

fn scan_mapping_with(
    scanner: &mut MapsScanner<'_>,
    mut read_chunk: impl FnMut(&mut [u8]) -> Result<usize, libc::c_int>,
) -> (Option<MapMatch>, bool) {
    let mut chunk = [0u8; MAPS_READ_CHUNK];
    let mut saw_bytes = false;
    loop {
        let n = match read_chunk(&mut chunk) {
            Ok(0) => return (scanner.finish(), saw_bytes),
            Ok(n) => {
                saw_bytes = true;
                n
            }
            Err(libc::EINTR) => continue,
            Err(_) => return (None, saw_bytes),
        };
        if let Some(found) = scanner.feed(&chunk[..n.min(chunk.len())]) {
            return (Some(found), true);
        }
    }
}

fn scan_mapping_path(path: &CStr, scanner: &mut MapsScanner<'_>) -> (Option<MapMatch>, bool) {
    let fd = open_retry_eintr(path, libc::O_RDONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return (None, false);
    }

    let result = scan_mapping_with(scanner, |chunk| {
        // SAFETY: `fd` is open and `chunk` is valid writable stack storage.
        let n = unsafe { sys::read(fd, chunk.as_mut_ptr().cast::<c_void>(), chunk.len()) };
        usize::try_from(n).map_err(|_| crate::errno::errno())
    });

    // SAFETY: Closing valid `fd`.
    unsafe { sys::close(fd) };
    result
}

fn scan_mapping(pid: i32, scanner: &mut MapsScanner<'_>) -> Option<MapMatch> {
    let _errno = crate::errno::ErrnoGuard::save();
    let mut proc_path = [0u8; 40];
    let proc_cstr = format_proc_maps_path(pid, &mut proc_path)?;

    let (found, saw_bytes) = scan_mapping_path(proc_cstr, scanner);
    if found.is_some() || pid >= 0 || saw_bytes {
        return found;
    }
    scan_mapping_path(THREAD_SELF_MAPS, scanner).0
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    const MAPS_TEXT: &[u8] =
        b"00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon\n\
        00651000-00652000 rw-p 00051000 08:02 173521      /usr/bin/my prog \n\
        00e03000-00e24000 rw-p 00000000 00:00 0           [heap]\n\
        35b1800000-35b1820000 r-xp 00000000 08:02 135522  /usr/lib64/ld-2.15.so\n\
        7fff0000-7fff1000 rw-p 00000000 00:00 0\n\
        7fff2000-7fff3000 r--p 00000000 00:00 0";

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
    fn scan_mapping_retries_eintr_and_preserves_errno() {
        let mut out = [MaybeUninit::uninit(); 64];
        let mut scanner = MapsScanner::new(0x0041_0000, &mut out);
        let mut step = 0usize;
        let (matched, saw_bytes) = scan_mapping_with(&mut scanner, |buf| {
            step += 1;
            match step {
                1 | 3 => Err(libc::EINTR),
                2 => {
                    let n = 16.min(MAPS_TEXT.len());
                    buf[..n].copy_from_slice(&MAPS_TEXT[..n]);
                    Ok(n)
                }
                4 => {
                    let rest = &MAPS_TEXT[16..];
                    buf[..rest.len()].copy_from_slice(rest);
                    Ok(rest.len())
                }
                _ => Ok(0),
            }
        });
        let matched = matched.expect("EINTR must be retried");
        assert!(saw_bytes);
        assert_eq!(matched.segbase, 0x0040_0000);
        assert_eq!(matched.path_len, b"/usr/bin/dbus-daemon".len());

        // A non-EINTR error still stops the scan cleanly.
        let mut scanner = MapsScanner::new(0x0041_0000, &mut out);
        assert_eq!(
            scan_mapping_with(&mut scanner, |_| Err(libc::EIO)),
            (None, false)
        );

        // An empty /proc/self/maps leaves the scanner reusable for /proc/thread-self/maps.
        let mut scanner = MapsScanner::new(0x0041_0000, &mut out);
        assert_eq!(scan_mapping_with(&mut scanner, |_| Ok(0)), (None, false));
        let (retry, retry_saw) = scan_mapping_with(&mut scanner, {
            let mut done = false;
            move |buf| {
                if done {
                    return Ok(0);
                }
                done = true;
                buf[..MAPS_TEXT.len()].copy_from_slice(MAPS_TEXT);
                Ok(MAPS_TEXT.len())
            }
        });
        assert!(retry_saw);
        assert_eq!(retry.unwrap().segbase, 0x0040_0000);
        #[cfg(target_pointer_width = "64")]
        {
            let maps = b"1000-2000 r--p 0 08:02 91 /real\n2000-3000 r-xp 1000 08:02 91 /real\n";
            let code = MapsScanner::new(0x2123, &mut []).feed(maps).unwrap();
            let mut header_seen = false;
            let mut visit = |start, _| {
                header_seen = start == 0x1000;
                header_seen
            };
            let mut scanner = MapsScanner::new(0x2123, &mut []);
            scanner.header = Some(HeaderSearch::new(code, &mut visit));
            assert_eq!(scan_mapping_with(&mut scanner, |_| Ok(0)), (None, false));
            let (retry, retry_saw) = scan_mapping_with(&mut scanner, {
                let mut done = false;
                move |buf| {
                    if done {
                        return Ok(0);
                    }
                    done = true;
                    buf[..maps.len()].copy_from_slice(maps);
                    Ok(maps.len())
                }
            });
            assert!(retry_saw && header_seen);
            assert_eq!(retry, Some(code));
        }

        // Failed scan_mapping must preserve the thread's errno.
        let sentinel = libc::EXDEV;
        // SAFETY: `errno::slot()` returns the calling thread's errno location.
        unsafe { *crate::errno::slot() = sentinel };
        assert!(find_mapping_for_ip(i32::MAX, 0x1000, &mut []).is_none());
        assert_eq!(crate::errno::errno(), sentinel);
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

    #[test]
    fn procmap_negative_cache_only_caches_enotty_without_build_id() {
        assert!(should_cache_procmap_unsupported(libc::ENOTTY, false));
        assert!(!should_cache_procmap_unsupported(libc::ENOTTY, true));
        assert!(!should_cache_procmap_unsupported(libc::ENOSYS, false));
        assert!(!should_cache_procmap_unsupported(libc::ENOSYS, true));
        assert!(!should_cache_procmap_unsupported(libc::EPERM, false));
        assert!(!should_cache_procmap_unsupported(libc::EINVAL, false));
    }
}
