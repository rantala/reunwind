// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Core file notes that FreeBSD writes (`sys/kern/imgact_elf.c`, `<sys/elf_common.h>`).

use reunwind_core::ByteOrder;
use reunwind_elf::corefile::{CoreFile, FileMapping, Note, Segment};
use reunwind_os::vmmap::{FileId, VmEntries, VmEntry};
use reunwind_ptrace_backend::native;

/// Owner of all notes.
pub const OWNER: &[u8] = b"FreeBSD\0";
#[cfg(not(any(target_arch = "arm", target_arch = "riscv64")))]
pub const ARCH_OWNER: &[u8] = OWNER;

/// Owner of `NT_ARM_VFP`.
#[cfg(target_arch = "arm")]
pub const VFP_OWNER: &[u8] = OWNER;

/// ELF gABI `EM_X86_64`, `EM_RISCV`, `EM_ARM` and `EM_AARCH64`.
pub const MACHINE: u16 = if cfg!(target_arch = "x86_64") {
    62
} else if cfg!(target_arch = "riscv64") {
    243
} else if cfg!(target_arch = "arm") {
    40
} else {
    183
};
// `prstatus_t` in <sys/procfs.h>. pr_pid holds the thread ID.
pub const STATUS_SIZE: usize = reunwind_ptrace_backend::STATUS_SIZE;
pub const REG_SIZE: usize = native::GREG_SIZE;
pub const PID: usize = if cfg!(target_pointer_width = "64") {
    40
} else {
    24
};
pub const REGS: usize = reunwind_ptrace_backend::STATUS_REGS;
const SIGNAL: usize = PID - 4;

pub fn signal(order: ByteOrder, status: &[u8]) -> Option<i32> {
    order.u32(status, SIGNAL).map(|signal| signal as i32)
}

const NT_PROCSTAT_VMMAP: u32 = 10;
const NT_PROCSTAT_AUXV: u32 = 16;

const AT_PHDR: u64 = 3;
const AT_EXECPATH: u64 = 15;
const AT_KPRELOAD: u64 = 34;

/// Value of an entry in the auxiliary vector of the process.
fn auxv(core: &CoreFile<'_>, kind: u64) -> Option<u64> {
    const RECORD_SIZE: usize = 2 * size_of::<usize>();
    let note = core
        .notes()
        .find(|n| n.owner == OWNER && n.kind == NT_PROCSTAT_AUXV)?;
    // An int with the size of a record precedes the AT_NULL-terminated
    // Elf64_Auxinfo or Elf32_Auxinfo records (sys/kern/imgact_elf.c).
    if core.order.u32(note.data, 0)? as usize != RECORD_SIZE {
        return None;
    }
    let (_, records) = note.data.split_at_checked(4)?;
    let record = records
        .as_chunks::<RECORD_SIZE>()
        .0
        .iter()
        .take_while(|record| word(core.order, &record[..], 0) != Some(0))
        .find(|record| word(core.order, &record[..], 0) == Some(kind))?;
    word(core.order, record, size_of::<usize>())
}

/// A word of the process, which has the size of ours.
fn word(order: ByteOrder, bytes: &[u8], offset: usize) -> Option<u64> {
    if cfg!(target_pointer_width = "64") {
        order.u64(bytes, offset)
    } else {
        order.u32(bytes, offset).map(u64::from)
    }
}

/// The dumped segment with the vDSO at `ip`, and the vDSO's address. The image starts inside
/// the page that the kernel shares with every process.
pub fn vdso<'a>(core: &CoreFile<'a>, ip: u64) -> Option<(u64, &'a [u8])> {
    let base = auxv(core, AT_KPRELOAD)?;
    let (segment, bytes) = core.dumped_segment(ip)?;
    if ip < base {
        return None;
    }
    let start = usize::try_from(base.checked_sub(segment.address)?).ok()?;
    Some((base, bytes.get(start..)?))
}

/// The mappings with a file name in an `NT_PROCSTAT_VMMAP` note.
#[derive(Clone, Copy)]
pub struct Mappings<'a> {
    entries: VmEntries<'a>,
    /// The kernel knows no name for a file that left its name cache. The auxiliary vector
    /// still has the path of the executable.
    executable: Option<(FileId, &'a [u8])>,
}

pub fn mappings<'a>(core: &CoreFile<'a>, note: &Note<'a>) -> Option<Mappings<'a>> {
    if note.owner != OWNER || note.kind != NT_PROCSTAT_VMMAP {
        return None;
    }
    let entries = VmEntries::from_core_note(note.data, core.order).ok()?;
    let executable = || {
        let file = entries.find(auxv(core, AT_PHDR)?).ok()??.file?;
        let address = auxv(core, AT_EXECPATH)?;
        let (segment, bytes) = core.dumped_segment(address)?;
        let text = bytes.get(usize::try_from(address - segment.address).ok()?..)?;
        let path = text.get(..text.iter().position(|&byte| byte == 0)?)?;
        path.starts_with(b"/").then_some((file, path))
    };
    let maps = Mappings {
        entries,
        executable: executable(),
    };
    maps.into_iter().next().is_some().then_some(maps)
}

impl<'a> Iterator for Mappings<'a> {
    type Item = FileMapping<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // A corrupt record ends the list.
            let VmEntry {
                start,
                end,
                offset,
                file: Some(file),
                path,
                ..
            } = self.entries.next()?.ok()?
            else {
                continue;
            };
            let path = match self.executable {
                Some((id, name)) if path.is_empty() && id == file => name,
                _ => path,
            };
            if path.is_empty() || start >= end || offset.checked_add(end - start).is_none() {
                continue;
            }
            return Some(FileMapping {
                start,
                end,
                offset,
                path,
            });
        }
    }
}

/// The mapping at `address`. The kernel writes no program header for one that it did not dump.
pub fn segment(core: &CoreFile<'_>, address: u64) -> Option<Segment> {
    let note = core
        .notes()
        .find(|n| n.owner == OWNER && n.kind == NT_PROCSTAT_VMMAP)?;
    let entry = VmEntries::from_core_note(note.data, core.order)
        .ok()?
        .find(address)
        .ok()??;
    Some(Segment {
        kind: reunwind_elf::PT_LOAD,
        offset: 0,
        address: entry.start,
        file_size: 0,
        mem_size: entry.end - entry.start,
    })
}
