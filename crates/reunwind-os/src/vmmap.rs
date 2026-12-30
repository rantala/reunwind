// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Process mappings from `KERN_PROC_VMMAP` and `NT_PROCSTAT_VMMAP`.

use reunwind_core::{ByteOrder, UnwindError};

// Field offsets of `struct kinfo_vmentry` in FreeBSD 12 and later
// (`<sys/user.h>`). They are the same on every architecture. The assertions
// below check them against `libc` when building for FreeBSD.
const STRUCTSIZE: usize = 0;
const TYPE: usize = 4;
const START: usize = 8;
const END: usize = 16;
const OFFSET: usize = 24;
const VN_FILEID: usize = 32;
const PROTECTION: usize = 56;
const VN_FSID: usize = 88;
const PATH: usize = 136;

/// `KVME_TYPE_VNODE`: a file backs the mapping (`<sys/user.h>`).
const TYPE_VNODE: u32 = 2;
/// `KVME_PROT_READ` (`<sys/user.h>`).
const PROT_READ: u32 = 1;
/// `KVME_PROT_EXEC` (`<sys/user.h>`).
const PROT_EXEC: u32 = 4;

#[cfg(target_os = "freebsd")]
const _: () = {
    use core::mem::offset_of;
    use libc::kinfo_vmentry;
    assert!(offset_of!(kinfo_vmentry, kve_structsize) == STRUCTSIZE);
    assert!(offset_of!(kinfo_vmentry, kve_type) == TYPE);
    assert!(offset_of!(kinfo_vmentry, kve_start) == START);
    assert!(offset_of!(kinfo_vmentry, kve_end) == END);
    assert!(offset_of!(kinfo_vmentry, kve_offset) == OFFSET);
    assert!(offset_of!(kinfo_vmentry, kve_vn_fileid) == VN_FILEID);
    assert!(offset_of!(kinfo_vmentry, kve_protection) == PROTECTION);
    assert!(offset_of!(kinfo_vmentry, kve_vn_fsid) == VN_FSID);
    assert!(offset_of!(kinfo_vmentry, kve_path) == PATH);
    assert!(libc::KVME_TYPE_VNODE as u32 == TYPE_VNODE);
    assert!(libc::KVME_PROT_READ as u32 == PROT_READ);
    assert!(libc::KVME_PROT_EXEC as u32 == PROT_EXEC);
};

/// File system and file number of a mapped vnode.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FileId {
    pub fsid: u64,
    pub fileid: u64,
}

/// One mapping of a process.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VmEntry<'a> {
    pub start: u64,
    /// First address after the mapping.
    pub end: u64,
    /// Offset of `start` in the mapped object.
    pub offset: u64,
    pub readable: bool,
    pub executable: bool,
    /// The mapped file, or `None` for memory that no vnode backs.
    pub file: Option<FileId>,
    /// Path the kernel found for the file. It can be empty even for a vnode.
    pub path: &'a [u8],
}

/// Decoder for consecutive `kinfo_vmentry` records.
///
/// The kernel shortens each record to its path and stores the resulting
/// length in `kve_structsize`. A zero length ends the list. A corrupt record
/// yields one error and ends the iteration.
#[derive(Clone, Copy, Debug)]
pub struct VmEntries<'a> {
    bytes: &'a [u8],
    order: ByteOrder,
}

impl<'a> VmEntries<'a> {
    /// Decode the records returned by the `KERN_PROC_VMMAP` sysctl.
    pub const fn new(bytes: &'a [u8], order: ByteOrder) -> Self {
        Self { bytes, order }
    }

    /// Decode the descriptor of an `NT_PROCSTAT_VMMAP` core note
    /// (`<sys/elf_common.h>`). An `int` holding the kernel's structure size
    /// precedes the records.
    pub fn from_core_note(desc: &'a [u8], order: ByteOrder) -> Result<Self, UnwindError> {
        let size = order.u32(desc, 0).ok_or(UnwindError::Invalid)?;
        if (size as usize) < PATH {
            return Err(UnwindError::BadVersion);
        }
        let bytes = desc.get(size_of::<u32>()..).ok_or(UnwindError::Invalid)?;
        Ok(Self::new(bytes, order))
    }

    /// The mapping that contains `ip`.
    pub fn find(self, ip: u64) -> Result<Option<VmEntry<'a>>, UnwindError> {
        for entry in self {
            let entry = entry?;
            if entry.start <= ip && ip < entry.end {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Decode the first record and return its length. `None` marks a corrupt record.
    fn decode(&self) -> Option<(VmEntry<'a>, usize)> {
        let size = self.order.u32(self.bytes, STRUCTSIZE)? as usize;
        let record = self.bytes.get(..size)?;
        let word = |offset| self.order.u64(record, offset);
        let path = record.get(PATH..)?;
        let path = path.split(|&byte| byte == 0).next().unwrap_or(path);
        let protection = self.order.u32(record, PROTECTION)?;
        let file = if self.order.u32(record, TYPE)? == TYPE_VNODE {
            Some(FileId {
                fsid: word(VN_FSID)?,
                fileid: word(VN_FILEID)?,
            })
        } else {
            None
        };
        let entry = VmEntry {
            start: word(START)?,
            end: word(END)?,
            offset: word(OFFSET)?,
            readable: protection & PROT_READ != 0,
            executable: protection & PROT_EXEC != 0,
            file,
            path,
        };
        (entry.start <= entry.end).then_some((entry, size))
    }
}

impl<'a> Iterator for VmEntries<'a> {
    type Item = Result<VmEntry<'a>, UnwindError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() || self.order.u32(self.bytes, STRUCTSIZE) == Some(0) {
            self.bytes = &[];
            return None;
        }
        let decoded = self.decode();
        self.bytes = decoded
            .and_then(|(_, size)| self.bytes.get(size..))
            .unwrap_or_default();
        Some(decoded.map(|(entry, _)| entry).ok_or(UnwindError::Invalid))
    }
}

impl core::iter::FusedIterator for VmEntries<'_> {}

#[cfg(target_os = "freebsd")]
pub use live::with_process_mappings;

#[cfg(target_os = "freebsd")]
mod live {
    use core::ffi::c_void;
    use core::ptr::{null, null_mut};

    use super::{ByteOrder, VmEntries};
    use crate::errno::{ErrnoGuard, errno};

    /// Anonymous pages, unmapped on drop.
    struct Pages {
        ptr: *mut c_void,
        len: usize,
    }

    impl Pages {
        fn new(len: usize) -> Option<Self> {
            // SAFETY: Creates a fresh private mapping and touches no existing one.
            let ptr = unsafe {
                libc::mmap(
                    null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            (ptr != libc::MAP_FAILED).then_some(Self { ptr, len })
        }
    }

    impl Drop for Pages {
        fn drop(&mut self) {
            let _errno = ErrnoGuard::save();
            // SAFETY: This value owns the mapping, and no borrow of it survives.
            unsafe { crate::sys::munmap(self.ptr, self.len) };
        }
    }

    /// Fill `buf` with the records of `pid`, or only measure them when it is null.
    ///
    /// # Safety
    ///
    /// `buf` must be null or writable for `len` bytes.
    unsafe fn query(pid: libc::pid_t, buf: *mut c_void, mut len: usize) -> Option<usize> {
        let mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_VMMAP, pid];
        // SAFETY: `mib` has four elements. The caller vouches for `buf`.
        let status = unsafe {
            libc::sysctl(
                mib.as_ptr(),
                mib.len() as libc::c_uint,
                buf,
                &mut len,
                null(),
                0,
            )
        };
        (status == 0).then_some(len)
    }

    /// Pass the current mappings of process `pid` to `visit`.
    ///
    /// The records are a snapshot in private pages, not on the heap. Returns
    /// `None` if the kernel refuses the query or no memory is available.
    pub fn with_process_mappings<R>(
        pid: libc::pid_t,
        visit: impl FnOnce(VmEntries<'_>) -> R,
    ) -> Option<R> {
        const ATTEMPTS: usize = 4;
        let _errno = ErrnoGuard::save();
        for _ in 0..ATTEMPTS {
            // SAFETY: A null buffer only asks for the size.
            let needed = unsafe { query(pid, null_mut(), 0) }?;
            // Leave room for mappings that appear between the two calls,
            // including the one that holds the records.
            let pages = Pages::new(needed.checked_add(needed / 2)?.checked_add(4096)?)?;
            // SAFETY: `pages` is writable for `pages.len` bytes.
            let Some(len) = (unsafe { query(pid, pages.ptr, pages.len) }) else {
                // sysctl(3): ENOMEM means that the list outgrew the buffer.
                if errno() == libc::ENOMEM {
                    continue;
                }
                return None;
            };
            // SAFETY: The mapping is initialized, since the kernel supplies zeroed
            // pages. It outlives the slice, and nothing writes to it meanwhile.
            let bytes =
                unsafe { core::slice::from_raw_parts(pages.ptr.cast::<u8>(), len.min(pages.len)) };
            return Some(visit(VmEntries::new(bytes, ByteOrder::NATIVE)));
        }
        None
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn finds_this_test_in_its_own_executable() {
            let ip = finds_this_test_in_its_own_executable as fn() as usize as u64;
            // SAFETY: `getpid` has no preconditions.
            let pid = unsafe { libc::getpid() };
            let found = with_process_mappings(pid, |maps| {
                let entry = maps.find(ip).unwrap().unwrap();
                entry.executable && entry.file.is_some() && !entry.path.is_empty()
            });
            assert_eq!(found, Some(true));
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// `KINFO_VMENTRY_SIZE` (`<sys/user.h>`).
    const FULL_SIZE: u32 = 1160;

    struct Record {
        kind: u32,
        range: [u64; 2],
        protection: u32,
        path: &'static [u8],
    }

    const TEXT: Record = Record {
        kind: TYPE_VNODE,
        range: [0x20_1000, 0x20_3000],
        protection: PROT_READ | PROT_EXEC,
        path: b"/bin/sh",
    };
    const STACK: Record = Record {
        kind: 1,
        range: [0x7fff_0000, 0x7fff_8000],
        protection: PROT_READ,
        path: b"",
    };

    fn u32_bytes(order: ByteOrder, value: u32) -> [u8; 4] {
        match order {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        }
    }

    fn u64_bytes(order: ByteOrder, value: u64) -> [u8; 8] {
        match order {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        }
    }

    /// A packed record: the path, its NUL and padding to eight bytes.
    fn encode(record: &Record, order: ByteOrder) -> Vec<u8> {
        let mut bytes = std::vec![0; (PATH + record.path.len() + 1).next_multiple_of(8)];
        let size = bytes.len() as u32;
        for (at, value) in [
            (STRUCTSIZE, size),
            (TYPE, record.kind),
            (PROTECTION, record.protection),
        ] {
            bytes[at..at + 4].copy_from_slice(&u32_bytes(order, value));
        }
        for (at, value) in [
            (START, record.range[0]),
            (END, record.range[1]),
            (OFFSET, 0x1000),
            (VN_FILEID, 77),
            (VN_FSID, 0x1_0000_0002),
        ] {
            bytes[at..at + 8].copy_from_slice(&u64_bytes(order, value));
        }
        bytes[PATH..PATH + record.path.len()].copy_from_slice(record.path);
        bytes
    }

    #[test]
    fn decodes_packed_records_in_both_byte_orders() {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut bytes = encode(&TEXT, order);
            bytes.extend(encode(&STACK, order));
            let entries: Vec<_> = VmEntries::new(&bytes, order).map(Result::unwrap).collect();
            let text = VmEntry {
                start: 0x20_1000,
                end: 0x20_3000,
                offset: 0x1000,
                readable: true,
                executable: true,
                file: Some(FileId {
                    fsid: 0x1_0000_0002,
                    fileid: 77,
                }),
                path: b"/bin/sh",
            };
            let stack = VmEntry {
                start: 0x7fff_0000,
                end: 0x7fff_8000,
                executable: false,
                file: None,
                path: b"",
                ..text
            };
            assert_eq!(entries, [text, stack]);

            let maps = VmEntries::new(&bytes, order);
            assert_eq!(maps.find(0x20_1000), Ok(Some(text)));
            assert_eq!(maps.find(0x20_3000), Ok(None));
            assert_eq!(maps.find(0x7fff_7fff), Ok(Some(stack)));
        }
    }

    #[test]
    fn core_note_skips_the_size_and_stops_at_its_padding() {
        let order = ByteOrder::Little;
        let mut note = FULL_SIZE.to_le_bytes().to_vec();
        note.extend(encode(&TEXT, order));
        note.extend([0; 24]);
        let maps = VmEntries::from_core_note(&note, order).unwrap();
        assert_eq!(maps.count(), 1);

        for (desc, error) in [
            (&[][..], UnwindError::Invalid),
            (&note[..3], UnwindError::Invalid),
            (&[8, 0, 0, 0], UnwindError::BadVersion),
        ] {
            assert_eq!(VmEntries::from_core_note(desc, order).unwrap_err(), error);
        }
    }

    #[test]
    fn path_without_a_terminator_ends_with_the_record() {
        let mut bytes = encode(&TEXT, ByteOrder::Little);
        bytes[PATH + 7] = b'x';
        let entry = VmEntries::new(&bytes, ByteOrder::Little).next();
        assert_eq!(entry.unwrap().unwrap().path, b"/bin/shx");
    }

    #[test]
    fn corrupt_records_yield_one_error() {
        let order = ByteOrder::Little;
        let good = encode(&TEXT, order);
        let check = |bytes: &[u8]| {
            let mut maps = VmEntries::new(bytes, order);
            assert_eq!(maps.next(), Some(Err(UnwindError::Invalid)));
            assert_eq!(maps.next(), None);
        };
        for len in 1..good.len() {
            check(&good[..len]);
        }
        for size in [1, PATH as u32 - 1, good.len() as u32 + 1, u32::MAX] {
            let mut bytes = good.clone();
            bytes[..4].copy_from_slice(&size.to_le_bytes());
            check(&bytes);
        }
        let mut reversed = good;
        reversed[END..END + 8].copy_from_slice(&0u64.to_le_bytes());
        check(&reversed);
    }
}
