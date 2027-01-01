// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! ELF image lookup for the remote C ABI.

use core::ffi::{c_char, c_int, c_ulong, c_void};

use reunwind_core::{ElfImage, MemoryAccess, UnwindError};
use reunwind_os::maps::{
    MapMatch, MappedElf, PATH_MAX, PROC_ROOT_MAX, find_mapping_for_ip, find_mapping_for_ip_raw,
    memory_image_limit, memory_image_mapoff, open_mapping_file, proc_root_dir,
};

use crate::abi::{CAbiWord, UnwAddrSpacePtr};

/// Copy the executable image pathname expected by the native C ABI.
///
/// # Safety
/// SAFETY: On Linux, a non-null `path` must be writable for the 15 bytes of `/proc/self/exe` and
/// its terminator, whatever the length of the executable's own pathname. FreeBSD has no such
/// link. There it must be writable for [`PATH_MAX`] bytes, and receives an empty string if the
/// kernel does not know the name.
pub unsafe fn get_exe_image_path(path: *mut c_char) {
    if !path.is_null() {
        #[cfg(target_os = "linux")]
        let source = reunwind_os::maps::SELF_EXE_PATH;
        #[cfg(target_os = "freebsd")]
        let mut buf = [0; PATH_MAX];
        #[cfg(target_os = "freebsd")]
        let source = reunwind_os::maps::executable_path(-1, &mut buf)
            .and_then(|_| core::ffi::CStr::from_bytes_until_nul(&buf).ok())
            .unwrap_or_default();
        // SAFETY: The caller supplies sufficient writable storage distinct from the source.
        unsafe {
            core::ptr::copy_nonoverlapping(source.as_ptr(), path, source.to_bytes_with_nul().len())
        };
    }
}

/// Map the ELF image backing `ip` in process `pid` and report
/// its load segment and pathname, following libunwind's `tdep_get_elf_image()`
/// (`src/os-linux.c`, an exported internal with no man page):
///
/// - a negative `pid`, an address that no mapping holds and a mapping without an ELF image fail
///   with `-UNW_EUNSPEC`;
/// - a non-null `path` with `pathlen == 0` fails with `-UNW_ENOMEM`;
/// - with a null `ei`, only the pathname is reported: it is stored in `path` (a null `path` too
///   is `-UNW_EINVAL`), truncated with `-UNW_ENOMEM` when it does not fit;
/// - otherwise the image is mapped into `ei`, opened as `/proc/<pid>/root<pathname>` when the
///   process's root directory is reachable and the file exists there, else as `<pathname>`
///   (always on FreeBSD, whose kernel reports pathnames relative to the caller's root);
///   the path used is stored in `path`, and a `path` buffer too small for the prefixed
///   pathname fails with `-UNW_ENOMEM` before anything is mapped;
/// - a mapping that no such file backs, such as the vDSO, is copied into `ei` from memory,
///   read through the `access_mem` accessor of `as_ptr`, when it spans at most
///   [`memory_image_limit`] bytes and begins with an ELF header. The vDSO has
///   a 64 KiB limit and zero map offset. Its pathname and the accessor error
///   are reported even when copying the image fails.
///
/// # Safety
/// All non-null pointers are valid per the C API and `arg` belongs to `as_ptr`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn get_elf_image<const N: usize, W: CAbiWord, F: Copy>(
    as_ptr: UnwAddrSpacePtr<N, W, F>,
    ei: *mut ElfImage,
    pid: i32,
    ip: W,
    segbase: *mut c_ulong,
    mapoff: *mut c_ulong,
    path: *mut c_char,
    pathlen: usize,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(elf-image-short-path, unw_get_elf_filename_by_ip man page): Return
    // `-UNW_ENOMEM` for a short `get_elf_image` path and leave empty buffers untouched.
    // libunwind writes before an empty path-only buffer and returns
    // `-UNW_EUNSPEC` for a short path when asked to map the image.
    // Why: Upstream requires the supplied path to fit (commit c3bed754). Use the
    // public filename lookup's truncation error so callers can retry with more space.
    if !path.is_null() && pathlen == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    // No process has a negative ID. The mapping lookups take one for self.
    if pid < 0 {
        return UnwindError::Unspecified.to_c_return();
    }
    let write_bases = |m: &MapMatch| {
        if !segbase.is_null() {
            // SAFETY: Caller supplies a writable `segbase` when non-null.
            unsafe { *segbase = m.segbase as c_ulong };
        }
        if !mapoff.is_null() {
            // SAFETY: Caller supplies a writable `mapoff` when non-null.
            unsafe { *mapoff = m.mapoff as c_ulong };
        }
    };

    if ei.is_null() {
        if path.is_null() {
            return UnwindError::Invalid.to_c_return();
        }
        // SAFETY: The caller supplies `pathlen > 0` writable bytes at non-null `path`.
        let Some(m) = (unsafe { find_mapping_for_ip_raw(pid, ip.into(), path, pathlen) }) else {
            return UnwindError::Unspecified.to_c_return();
        };
        write_bases(&m);
        return if m.path_truncated {
            UnwindError::NoMem.to_c_return()
        } else {
            UnwindError::Success.to_c_return()
        };
    }

    // Leave room in front of the pathname for the `/proc/<pid>/root` prefix.
    let mut buf = [0u8; PROC_ROOT_MAX + PATH_MAX];
    let Some(m) = find_mapping_for_ip(pid, ip.into(), &mut buf[PROC_ROOT_MAX..]) else {
        return UnwindError::Unspecified.to_c_return();
    };
    write_bases(&m);
    // DEVIATION(elf-image-short-path, unw_get_elf_filename_by_ip man page): Never open a truncated
    // pathname, which may name another file.
    if m.path_truncated {
        return UnwindError::NoMem.to_c_return();
    }
    // Like libunwind, open the image through the process's root directory when it can be
    // reached, so that a process in another mount namespace or chroot (a container) gets its
    // own file, and report that path; use the pathname as is if no file is found there.
    let mut root = [0u8; PROC_ROOT_MAX];
    let root_len = if buf[PROC_ROOT_MAX] == b'/' {
        proc_root_dir(pid, &mut root).unwrap_or(0)
    } else {
        0
    };
    let prefixed = PROC_ROOT_MAX - root_len;
    buf[prefixed..PROC_ROOT_MAX].copy_from_slice(&root[..root_len]);
    // DEVIATION(elf-image-short-path, unw_get_elf_filename_by_ip man page): Check space for the
    // rooted path before mapping anything.
    if !path.is_null() && root_len + m.path_len >= pathlen {
        return UnwindError::NoMem.to_c_return();
    }
    let mut used = PROC_ROOT_MAX;
    let mut mapped = None;
    if buf[PROC_ROOT_MAX] == b'/' {
        used = prefixed;
        mapped = open_mapping_file(pid, &m, &buf[used..]);
        if mapped.is_none() && root_len != 0 {
            used = PROC_ROOT_MAX;
            mapped = open_mapping_file(pid, &m, &buf[used..]);
        }
    }
    let write_path = || {
        if !path.is_null() {
            let len = PROC_ROOT_MAX + m.path_len - used;
            // SAFETY: The original prefixed name, including the NUL, fits in pathlen.
            unsafe {
                core::ptr::copy_nonoverlapping(buf[used..].as_ptr(), path.cast::<u8>(), len + 1);
            }
        }
    };
    let mapped = match mapped {
        Some(mapped) => mapped,
        None => {
            if as_ptr.is_null() {
                return UnwindError::Unspecified.to_c_return();
            }
            // SAFETY: The caller keeps this handle and its argument live.
            let Ok(mem) =
                (unsafe { crate::addr_space::AccessorMemory::from_addr_space(as_ptr, arg) })
            else {
                return UnwindError::Unspecified.to_c_return();
            };
            let name = &buf[PROC_ROOT_MAX..PROC_ROOT_MAX + m.path_len];
            let mut error = UnwindError::Unspecified;
            let Some(copy) = MappedElf::copy_from_memory_limited(
                m.segbase,
                m.end - m.segbase,
                memory_image_limit(name),
                |addr, dst| match mem.read_bytes(addr, dst) {
                    Ok(()) => true,
                    Err(e) => {
                        error = e;
                        false
                    }
                },
            ) else {
                // Preserve the vDSO name when the remote probe fails.
                // Other failed image lookups leave the output untouched.
                if name == b"[vdso]" {
                    write_path();
                }
                return error.to_c_return();
            };
            if !mapoff.is_null() {
                // SAFETY: Caller supplies a writable `mapoff` when non-null.
                unsafe { *mapoff = memory_image_mapoff(&m, name) as c_ulong };
            }
            copy
        }
    };

    write_path();
    let (image, size) = mapped.into_raw_parts();
    // SAFETY: `ei` validated non-null above.
    unsafe {
        (*ei).image = image;
        (*ei).size = size;
    }
    UnwindError::Success.to_c_return()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{UnwAccessors, UnwAddrSpace};
    use crate::addr_space::AccessorMemory;
    use reunwind_core::{ByteOrder, MemoryAccess};

    #[cfg(target_os = "linux")]
    /// The buffer is exactly as large as documented, so Miri catches an overrun.
    #[test]
    fn exe_image_path_needs_fifteen_bytes() {
        let mut path = [0xffu8; 15];
        // SAFETY: The buffer has the documented size. A null path is ignored.
        unsafe {
            get_exe_image_path(path.as_mut_ptr().cast());
            get_exe_image_path(core::ptr::null_mut());
        }
        assert_eq!(&path, b"/proc/self/exe\0");
    }

    #[test]
    fn short_reads_neither_copy_nor_cache_the_zero_word() {
        // SAFETY: The caller provides a writable word and a live read status.
        unsafe extern "C" fn read_word(
            _: UnwAddrSpacePtr<1, u32>,
            _: u32,
            word: *mut u32,
            _: c_int,
            arg: *mut c_void,
        ) -> c_int {
            // SAFETY: Both pointers refer to the test's live, disjoint storage.
            unsafe {
                let status = *arg.cast::<c_int>();
                *word = if status == 0 { 0x1234 } else { 0 };
                status
            }
        }

        let mut accessors = UnwAccessors::empty();
        accessors.access_mem = Some(read_word);
        static CACHE: crate::cache::RsCache = crate::cache::RsCache::new();
        let mut space = UnwAddrSpace::new_remote(accessors, ByteOrder::Little, &CACHE);
        let space = &raw mut space;
        let status = core::cell::Cell::<c_int>::new(1);
        let arg = status.as_ptr().cast();
        let mut dst = [0xa5; 4];
        // SAFETY: The address space and status outlive both readers.
        let memory = unsafe { AccessorMemory::from_addr_space(space, arg).unwrap() };
        assert_eq!(memory.read_u8(0x1000), Err(UnwindError::OutsideSample));
        assert_eq!(
            memory.read_bytes(0x1000, &mut dst),
            Err(UnwindError::OutsideSample)
        );
        assert_eq!(dst, [0xa5; 4]);
        status.set(0);
        assert_eq!(memory.read_u8(0x1000), Ok(0x34));
    }
}
