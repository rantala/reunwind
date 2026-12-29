// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

use core::ffi::{c_char, c_int, c_ulong, c_void};

pub use reunwind_arch_x86_64::{UnwAccessors, UnwAddrSpacePtr, UnwWord};
use reunwind_arch_x86_64::{is_fpreg, regname_ptr};
use reunwind_core::error::strerror_ptr;
pub use reunwind_core::{ElfImage, UnwRegnum};

/// Return a static NUL-terminated description of a libunwind return code.
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_64_strerror(err_code: c_int) -> *const c_char {
    strerror_ptr(err_code)
}

/// Return a static NUL-terminated name for a libunwind register number.
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_64_regname(reg: UnwRegnum) -> *const c_char {
    regname_ptr(reg)
}

/// Return a nonzero value if the register uses the floating-point accessors.
#[unsafe(no_mangle)]
pub extern "C" fn _Ux86_64_is_fpreg(reg: c_int) -> c_int {
    is_fpreg(reg)
}

///
/// # Safety
/// A non-null address space must stay live for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_64_flush_cache(as_ptr: UnwAddrSpacePtr, lo: UnwWord, hi: UnwWord) {
    // SAFETY: Forwards the caller's address space handle.
    unsafe {
        reunwind_arch_x86_64::remote::flush_cache_for_arch(
            as_ptr,
            lo,
            hi,
            _Ux86_64_flush_cache as *const () as usize,
            b"libunwind-x86_64.so.11",
            b"_Ux86_64_flush_cache",
            b"_Ux86_64_local_addr_space",
            b"_ULx86_64_local_addr_space",
        );
    }
}

///
/// # Safety
/// The address space must stay live while its callback table is in use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_64_get_accessors(as_ptr: UnwAddrSpacePtr) -> *mut UnwAccessors {
    // SAFETY: Forwards the caller's address space handle.
    unsafe { reunwind_arch_x86_64::remote::get_accessors(as_ptr) }
}

///
/// # Safety
/// On Linux, a non-null `path` must be writable for the 15 bytes of `"/proc/self/exe"` and
/// its terminator; the link itself is not resolved. On FreeBSD, a non-null `path` must be
/// writable for `PATH_MAX` bytes and receives the resolved executable pathname (or an empty
/// string if the kernel does not know the name).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_64_get_exe_image_path(path: *mut c_char) {
    // SAFETY: The caller supplies a writable executable pathname buffer.
    unsafe { reunwind_cabi_common::elf::get_exe_image_path(path) };
}

/// Map the ELF image backing `ip` in process `pid` and report
/// its load segment and pathname, following libunwind's `tdep_get_elf_image()`
/// (`src/os-linux.c`, an exported internal with no man page):
///
/// - a negative `pid` (including `-1`) fails with `-UNW_EUNSPEC`; callers must pass `getpid()`
///   for their own process;
/// - a non-null `path` with `pathlen == 0` fails with `-UNW_ENOMEM`;
/// - with a null `ei`, only the pathname is reported: it is stored in `path` (a null `path` too
///   is `-UNW_EINVAL`), truncated with `-UNW_ENOMEM` when it does not fit;
/// - otherwise the image is mapped into `ei`, opened as `/proc/<pid>/root<pathname>` when the
///   process's root directory is reachable and the file exists there, else as `<pathname>`;
///   the path used is stored in `path`, and a `path` buffer too small for the prefixed
///   pathname fails with `-UNW_ENOMEM` before anything is mapped;
/// - a mapping that no such file backs, such as the vDSO, is copied into `ei` from memory,
///   read through the `access_mem` accessor of `as_ptr`, when it spans at most
///   `reunwind_os::maps::memory_image_limit(path)` bytes and begins with an
///   ELF header. The vDSO has a 64 KiB limit and zero map offset. On a
///   failed read, the accessor error and `[vdso]` name are preserved.
///
/// The pinned libunwind release fails a too-small buffer with `-UNW_EUNSPEC` when mapping, and
/// writes outside an empty one when reporting only the pathname; `-UNW_ENOMEM` is the error it
/// uses elsewhere for a pathname that does not fit.
///
/// # Safety
/// Supply a live address space and callback argument. Each non-null output must
/// point to writable storage of its declared size, including `pathlen` bytes for `path`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Ux86_64_get_elf_image(
    as_ptr: UnwAddrSpacePtr,
    ei: *mut ElfImage,
    pid: i32,
    ip: UnwWord,
    segbase: *mut c_ulong,
    mapoff: *mut c_ulong,
    path: *mut c_char,
    pathlen: usize,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: The C caller supplies the output buffers and accessor argument.
    unsafe {
        reunwind_cabi_common::elf::get_elf_image(
            as_ptr, ei, pid, ip, segbase, mapoff, path, pathlen, arg,
        )
    }
}
