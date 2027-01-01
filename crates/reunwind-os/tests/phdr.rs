// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Local lookup without the loader lock or a pathname to the original file.

#![cfg(test)]
#![cfg(target_pointer_width = "64")]

use reunwind_elf::{ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, PT_GNU_EH_FRAME, PT_LOAD};
use reunwind_os::phdr::find_eh_frame_hdr_for_ip;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;

const ELFDATA: u8 = if cfg!(target_endian = "big") { 2 } else { 1 };

/// Create a file without a name.
#[cfg(target_os = "linux")]
fn unnamed_file() -> File {
    // SAFETY: memfd_create(2) receives a terminated name and valid flags.
    let fd = unsafe { libc::memfd_create(c"phdr".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    // SAFETY: The newly created descriptor is owned only by this File.
    unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) }
}

/// Create a file without a name. A mapping of a FreeBSD memfd has no file identity.
#[cfg(target_os = "freebsd")]
fn unnamed_file() -> File {
    let mut name = *b"/tmp/unwind-phdr.XXXXXX\0";
    // SAFETY: mkstemp(3) replaces the X characters of a terminated, writable template.
    let fd = unsafe { libc::mkstemp(name.as_mut_ptr().cast()) };
    assert!(fd >= 0);
    // SAFETY: `name` is the terminated name of the file created above, which this File owns.
    unsafe {
        assert_eq!(libc::unlink(name.as_ptr().cast()), 0);
        std::os::fd::FromRawFd::from_raw_fd(fd)
    }
}

#[test]
fn live_headers_below_the_link_address() {
    // System V gABI Ch. 4–5: ELF64 header with one PT_LOAD and
    // PT_GNU_EH_FRAME pointing just beyond the program headers.
    const EH: usize = ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE;
    let mut bytes = [0u8; EH + 12];
    // A separate file mapping gives the public lookup a discoverable
    // offset-zero header without using the loader.
    let mut file = unnamed_file();
    file.set_len(bytes.len() as u64).unwrap();
    // SAFETY: The file spans the entire read-only mapping. MAP_SHARED
    // makes the headers written below visible at this address.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes.len(),
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(ptr, libc::MAP_FAILED);
    let base = ptr as u64;
    let linked = base + 0x300000;
    let len = bytes.len() as u64;
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, ELFDATA, 1]);
    bytes[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_ne_bytes());
    bytes[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_ne_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_ne_bytes());
    for (index, (kind, offset, size)) in [(PT_LOAD, 0, len), (PT_GNU_EH_FRAME, EH as u64, 12)]
        .into_iter()
        .enumerate()
    {
        let at = ELF64_EHDR_SIZE + index * ELF64_PHDR_SIZE;
        bytes[at..at + 4].copy_from_slice(&kind.to_ne_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&offset.to_ne_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&(linked + offset).to_ne_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_ne_bytes());
        bytes[at + 40..at + 48].copy_from_slice(&size.to_ne_bytes());
    }
    // LSB Core 5.0 §10.6.2: version 1, pcrel sdata4, udata4 count
    // of zero, datarel sdata4 search table.
    bytes[EH..EH + 4].copy_from_slice(&[1, 0x1b, 3, 0x3b]);
    file.write_all(&bytes).unwrap();
    let table = find_eh_frame_hdr_for_ip(base + 8);
    // SAFETY: The lookup returns owned metadata and the mapping is no longer used.
    assert_eq!(unsafe { libc::munmap(ptr, bytes.len()) }, 0);
    let table = table.unwrap();
    assert_eq!((table.start_ip, table.end_ip), (base, base + len));
    assert_eq!(table.segbase, base + EH as u64);
}

#[test]
fn split_image_with_code_on_both_sides_of_the_header() {
    // System V gABI Ch. 4–5. The same file page is executable at two
    // addresses. Only the second offset-zero mapping gives the right bias.
    const EH: usize = ELF64_EHDR_SIZE + 4 * ELF64_PHDR_SIZE;
    // SAFETY: sysconf(3) returns the caller's page size for _SC_PAGESIZE.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let mut bytes = [0u8; EH + 28];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, ELFDATA, 1]);
    bytes[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_ne_bytes());
    bytes[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_ne_bytes());
    bytes[56..58].copy_from_slice(&4u16.to_ne_bytes());
    for (i, (kind, flags, offset, va, size)) in [
        (PT_LOAD, reunwind_elf::PF_X, page, 0, page),
        (PT_LOAD, 0, 0, 3 * page, page),
        (PT_LOAD, reunwind_elf::PF_X, page, 5 * page, page),
        (PT_GNU_EH_FRAME, 0, EH as u64, 3 * page + EH as u64, 20),
    ]
    .into_iter()
    .enumerate()
    {
        let at = ELF64_EHDR_SIZE + i * ELF64_PHDR_SIZE;
        bytes[at..at + 4].copy_from_slice(&kind.to_ne_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&flags.to_ne_bytes());
        for (field, value) in [(8, offset), (16, va), (32, size), (40, size)] {
            bytes[at + field..at + field + 8].copy_from_slice(&value.to_ne_bytes());
        }
    }
    // LSB Core 5.0 §10.6.2. One datarel sdata4 pair, pcrel sdata4 pointer.
    bytes[EH..EH + 4].copy_from_slice(&[1, 0x1b, 3, 0x3b]);
    bytes[EH + 8..EH + 12].copy_from_slice(&1u32.to_ne_bytes());
    let mut file = unnamed_file();
    file.set_len(2 * page).unwrap();
    file.write_all(&bytes).unwrap();
    let len = 6 * page as usize;
    // SAFETY: Reserve our own contiguous range without replacing any VMA.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_NONE,
            libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
            -1,
            0,
        )
    };
    assert_ne!(ptr, libc::MAP_FAILED);
    let base = ptr as u64;
    for slot in [0, 1, 3, 5] {
        let code = slot == 0 || slot == 5;
        let prot = libc::PROT_READ | if code { libc::PROT_EXEC } else { 0 };
        let addr = (base + slot * page) as *mut libc::c_void;
        // SAFETY: MAP_FIXED replaces only one page of this test's
        // reservation. Each file offset names a complete page.
        let mapped = unsafe {
            libc::mmap(
                addr,
                page as usize,
                prot,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                file.as_raw_fd(),
                if code { page as libc::off_t } else { 0 },
            )
        };
        assert_eq!(mapped, addr);
    }
    let low = find_eh_frame_hdr_for_ip(base + 8);
    let high = find_eh_frame_hdr_for_ip(base + 5 * page + 8);
    // SAFETY: The reservation and its replacements are no longer in use.
    assert_eq!(unsafe { libc::munmap(ptr, len) }, 0);
    assert_eq!(low, high);
    let table = low.unwrap();
    assert_eq!(table.start_ip, base);
    assert_eq!(table.segbase, base + 3 * page + EH as u64);
    assert_eq!(table.fde_count, 1);
}
