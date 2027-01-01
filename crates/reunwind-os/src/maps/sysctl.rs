// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD process mappings from the `KERN_PROC_VMMAP` sysctl.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::mem::MaybeUninit;
use core::ptr::null;

use super::open::Fd;
use super::{FileId, MapFileId, MapMatch, MappedElf, PATH_MAX, join_path_nul, matching_file};
use crate::errno::ErrnoGuard;
use crate::vmmap::{VmEntry, with_process_mappings};

/// Name of the kernel's shared object, as in `load_kpreload` of FreeBSD's rtld.
const VDSO_NAME: &[u8] = b"[vdso]";

/// Room for the root prefix of [`proc_root_dir`].
pub const PROC_ROOT_MAX: usize = 1;

/// The kernel already reports pathnames relative to the caller's root (`vn_fullpath(9)`), so
/// the prefix that reaches the files of a process is empty.
pub fn proc_root_dir(_pid: i32, buf: &mut [u8; PROC_ROOT_MAX]) -> Option<usize> {
    buf[0] = 0;
    Some(0)
}

fn resolve_pid(pid: i32) -> libc::pid_t {
    if pid < 0 {
        // SAFETY: `getpid` has no preconditions.
        unsafe { libc::getpid() }
    } else {
        pid
    }
}

/// Read `kern.proc.<name>.<pid>` into `out` and return the stored size.
fn proc_sysctl(name: c_int, pid: libc::pid_t, out: &mut [u8]) -> Option<usize> {
    // sysctl(3): `KERN_PROC_PATHNAME` and `KERN_PROC_AUXV` take a process ID.
    let mib = [libc::CTL_KERN, libc::KERN_PROC, name, pid];
    let mut len = out.len();
    // SAFETY: `mib` has four elements, and `out` is writable for `len` bytes.
    let status = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            mib.len() as libc::c_uint,
            out.as_mut_ptr().cast::<c_void>(),
            &mut len,
            null(),
            0,
        )
    };
    (status == 0 && len <= out.len()).then_some(len)
}

/// Store the NUL-terminated pathname of the executable of process `pid`, or of the calling
/// process if `pid < 0`, in `out` and return its length.
///
/// Returns `None` if the kernel no longer knows the name or it does not fit.
pub fn executable_path(pid: i32, out: &mut [u8]) -> Option<usize> {
    let _errno = ErrnoGuard::save();
    let len = proc_sysctl(libc::KERN_PROC_PATHNAME, resolve_pid(pid), out)?;
    let path = CStr::from_bytes_until_nul(out.get(..len)?).ok()?;
    (!path.is_empty()).then(|| path.count_bytes())
}

/// Address of the vDSO of a process with the same ABI as the caller.
///
/// The image starts somewhere inside the shared page, which has neither a name nor a file.
pub(super) fn vdso_base(pid: libc::pid_t) -> Option<u64> {
    // `<sys/elf_common.h>`: `AT_KPRELOAD` is the base of the preloaded object.
    const AT_KPRELOAD: usize = 34;
    const WORD: usize = size_of::<usize>();
    // `<sys/elf_common.h>` defines `AT_COUNT` below 64 entries of two words.
    let mut auxv = [0u8; 64 * 2 * WORD];
    let len = proc_sysctl(libc::KERN_PROC_AUXV, pid, &mut auxv)?;
    let (words, _) = auxv.get(..len)?.as_chunks::<WORD>();
    let (entries, _) = words.as_chunks::<2>();
    entries
        .iter()
        .map(|entry| entry.map(usize::from_ne_bytes))
        .find(|entry| entry[0] == AT_KPRELOAD)
        .map(|entry| entry[1] as u64)
}

/// Store as much of `name` as fits with a terminator. Returns the stored length and whether
/// the name was cut short.
fn store_name(name: &[u8], out: &mut [MaybeUninit<u8>]) -> (usize, bool) {
    let len = name.len().min(out.len().saturating_sub(1));
    for (slot, &byte) in out.iter_mut().zip(&name[..len]) {
        slot.write(byte);
    }
    if let Some(end) = out.get_mut(len) {
        end.write(0);
    }
    (len, len < name.len())
}

fn describe(entry: &VmEntry<'_>, name: &mut [MaybeUninit<u8>]) -> MapMatch {
    let (path_len, path_truncated) = store_name(entry.path, name);
    MapMatch {
        file: entry.file.map_or(
            MapFileId {
                major: 0,
                minor: 0,
                inode: 0,
            },
            |file| MapFileId {
                major: file.fsid,
                minor: 0,
                inode: file.fileid,
            },
        ),
        segbase: entry.start,
        end: entry.end,
        // The offset in an anonymous memory object says nothing about an ELF image.
        mapoff: entry.file.map_or(0, |_| entry.offset),
        executable: entry.executable,
        path_len,
        path_truncated,
    }
}

fn lookup(pid: i32, ip: u64, name: &mut [MaybeUninit<u8>]) -> Option<MapMatch> {
    let _errno = ErrnoGuard::save();
    let pid = resolve_pid(pid);
    let mut found = with_process_mappings(pid, |maps| {
        let entry = maps.find(ip).ok()??;
        Some(describe(&entry, name))
    })??;
    // Report the vDSO as a mapping of its own, without the data that precedes it in the page.
    if found.file.inode == 0
        && found.executable
        && let Some(base) = vdso_base(pid)
        && (found.segbase..=ip).contains(&base)
    {
        found.segbase = base;
        (found.path_len, found.path_truncated) = store_name(VDSO_NAME, name);
    }
    // The kernel forgets the name of a file that left its name cache. It keeps the name of the
    // executable separately.
    if found.path_len == 0 && !found.path_truncated && !name.is_empty() {
        let mut executable = [0; PATH_MAX];
        if let Some(len) = executable_of(pid, found.file, &mut executable) {
            (found.path_len, found.path_truncated) = store_name(&executable[..len], name);
        }
    }
    Some(found)
}

/// Store the pathname of the executable of process `pid` in `out` if it names `file`.
fn executable_of(pid: i32, file: MapFileId, out: &mut [u8]) -> Option<usize> {
    if file.inode == 0 {
        return None;
    }
    let len = executable_path(pid, out)?;
    let path = CStr::from_bytes_until_nul(out).ok()?;
    let id = FileId::of_path(path)?;
    // `kern_proc_vmmap_out` and stat(2) report the same attributes of the vnode.
    ((id.device, id.inode) == (file.major, file.inode)).then_some(len)
}

fn as_uninit(name: &mut [u8]) -> &mut [MaybeUninit<u8>] {
    // SAFETY: `MaybeUninit<u8>` has the layout of `u8`, and `lookup` only stores initialized
    // bytes.
    unsafe { core::slice::from_raw_parts_mut(name.as_mut_ptr().cast(), name.len()) }
}

/// Locate the mapping of process `pid` that contains `ip`.
///
/// Pass `pid < 0` to inspect the calling process. The mapping's pathname (empty for anonymous
/// mappings and for files whose name the kernel has forgotten) is stored NUL-terminated in
/// `path_buf`, which should hold [`PATH_MAX`] bytes. A longer pathname leaves a NUL-terminated
/// prefix with [`MapMatch::path_truncated`] set; callers must not open or report it.
pub fn find_mapping_for_ip(pid: i32, ip: u64, path_buf: &mut [u8]) -> Option<MapMatch> {
    lookup(pid, ip, as_uninit(path_buf))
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
    // SAFETY: The caller guarantees writable storage. `MaybeUninit` makes no
    // assumption about the old contents or the bytes after the terminator.
    let out = unsafe { core::slice::from_raw_parts_mut(path.cast::<MaybeUninit<u8>>(), len) };
    lookup(pid, ip, out)
}

/// Resolve the current mapping on every lookup, including after exec or remapping.
pub fn remote_mapping(pid: i32, ip: u64, path: &mut [u8]) -> Option<MapMatch> {
    (pid > 0).then(|| find_mapping_for_ip(pid, ip, path))?
}

pub(super) fn local_mapping(ip: u64) -> Option<MapMatch> {
    lookup(-1, ip, &mut [])
}

pub(super) fn local_mapping_with_path(ip: u64, path: &mut [u8]) -> Option<MapMatch> {
    lookup(-1, ip, as_uninit(path))
}

/// Pass the offset-zero mappings of the file of `code` to `inspect` until it accepts one.
/// `code` must still contain `ip` in the same snapshot.
#[cfg(target_pointer_width = "64")]
pub(super) fn find_header(
    ip: u64,
    code: MapMatch,
    inspect: &mut dyn FnMut(u64, u64) -> bool,
) -> Option<()> {
    with_process_mappings(resolve_pid(-1), |maps| {
        let current = maps.find(ip).ok()??;
        let current = describe(&current, &mut []);
        if (current.file, current.segbase, current.end, current.mapoff)
            != (code.file, code.segbase, code.end, code.mapoff)
        {
            return None;
        }
        maps.map_while(Result::ok)
            .map(|entry| describe(&entry, &mut []))
            .filter(|entry| {
                entry.file == code.file && entry.mapoff == 0 && entry.segbase != code.segbase
            })
            .any(|entry| inspect(entry.segbase, entry.end))
            .then_some(())
    })?
}

/// Open an ELF corresponding to this mapping. Every path must resolve to the mapped file.
pub fn open_remote_file(pid: i32, m: &MapMatch, name: &[u8]) -> Option<MappedElf> {
    if pid <= 0 {
        return None;
    }
    let mut path = [0; PATH_MAX];
    join_path_nul(&[name], &mut path)?;
    open_mapping_file(pid, m, &path)
}

/// Open a NUL-terminated pathname from a mapping of process `pid`. A negative pid refers to
/// the calling process.
pub fn open_mapping_file(_pid: i32, m: &MapMatch, path: &[u8]) -> Option<MappedElf> {
    if m.path_truncated || m.file.inode == 0 || !path.starts_with(b"/") {
        return None;
    }
    matching_file(Fd::open(CStr::from_bytes_until_nul(path).ok()?)?, m.file)
}

/// FreeBSD does not report the build ID of a mapping, so a deleted file cannot be matched with
/// its debug file.
pub(super) fn deleted_image(_pid: i32, _ip: u64, _m: &MapMatch) -> Option<MappedElf> {
    None
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn finds_and_opens_the_test_executable() {
        let ip = finds_and_opens_the_test_executable as *const () as u64;
        let mut path = [0; PATH_MAX];
        let m = find_mapping_for_ip(-1, ip, &mut path).unwrap();
        assert!(m.executable && (m.segbase..m.end).contains(&ip));
        assert!(!m.path_truncated);
        let name = &path[..m.path_len];
        let exe = std::env::current_exe().unwrap();
        let exe = std::fs::canonicalize(exe).unwrap();
        assert_eq!(name, exe.as_os_str().as_encoded_bytes());

        let mut buf = [0; PATH_MAX];
        let len = executable_path(-1, &mut buf).unwrap();
        assert_eq!(&buf[..len], name);
        assert_eq!(executable_path(-1, &mut buf[..len]), None);

        let image = open_mapping_file(-1, &m, &path).unwrap();
        assert!(image.as_slice() == std::fs::read(&exe).unwrap());
        assert_eq!(executable_of(-1, m.file, &mut buf), Some(len));
        let other = MapFileId {
            inode: m.file.inode + 1,
            ..m.file
        };
        assert_eq!(executable_of(-1, other, &mut buf), None);
        let pid = std::process::id() as i32;
        assert_eq!(remote_mapping(pid, ip, &mut path), Some(m));
        assert!(open_remote_file(pid, &m, &path[..m.path_len]).is_some());
    }

    #[test]
    fn reports_a_truncated_name() {
        let ip = reports_a_truncated_name as *const () as u64;
        let mut path = [0xff; 4];
        let m = find_mapping_for_ip(-1, ip, &mut path).unwrap();
        assert!(m.path_truncated && m.path_len == 3 && path[3] == 0);
        assert!(local_mapping(ip).unwrap().path_truncated);
    }

    #[test]
    fn unmapped_addresses_have_no_mapping() {
        assert_eq!(local_mapping(0), None);
        assert_eq!(local_mapping(u64::MAX), None);
    }

    // The other ports have no vDSO.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn copies_the_vdso_with_the_signal_trampoline() {
        // SAFETY: `getpid` has no preconditions.
        let pid = unsafe { libc::getpid() };
        let code = crate::sigtramp::SignalTrampoline::query(pid).unwrap();
        crate::maps::with_local_image(code.start, |name, image, m, mapoff| {
            assert_eq!(name, VDSO_NAME);
            assert_eq!(mapoff, 0);
            assert_eq!(m.segbase, vdso_base(pid).unwrap());
            assert!(image.elf().is_some() || image.elf32().is_some());
            assert!(code.end <= m.end);
            Some(())
        })
        .unwrap();
        #[cfg(target_pointer_width = "64")]
        assert!(crate::phdr::live::find(code.start).is_some());
    }
}
