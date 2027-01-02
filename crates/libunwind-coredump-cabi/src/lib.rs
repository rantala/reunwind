// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![allow(clippy::useless_conversion, irrefutable_let_patterns)] // Native unw_word_t varies by target.
#![doc = include_str!("../README.md")]
#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "arm",
            target_arch = "x86",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ),
    all(
        target_os = "freebsd",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    )
)))]
compile_error!("unsupported native coredump target");
#[cfg(not(test))]
extern crate reunwind_panic;
mod list;
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "freebsd", path = "freebsd.rs")]
mod target;

use core::{
    cell::{Cell, OnceCell},
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};
use list::List;
use reunwind_cabi_common::abi::TargetHandle;
use reunwind_cabi_common::companion::*;
use reunwind_cabi_common::frame_scan::FrameIndexCheck;
#[cfg(target_arch = "x86_64")]
use reunwind_cabi_common::x86_64_extended::{COMPANION_RFLAGS, ExtendedRegister};
use reunwind_core::{ByteOrder, ElfImage, UnwindError};
#[cfg(target_pointer_width = "32")]
use reunwind_elf::Elf32File as NativeElf;
#[cfg(target_pointer_width = "64")]
use reunwind_elf::Elf64File as NativeElf;
use reunwind_elf::{
    PT_LOAD, PT_NOTE,
    corefile::{CoreFile, FileMapping, NT_PRSTATUS, Note},
};
#[cfg(target_pointer_width = "64")]
use reunwind_os::maps::open_separate_debuginfo as open_debug;
#[cfg(target_pointer_width = "32")]
use reunwind_os::maps::open_separate_debuginfo32 as open_debug;
use reunwind_os::{
    maps::{self, MappedElf, PATH_MAX},
    mmap_pool,
};
#[cfg(target_arch = "riscv64")]
use reunwind_ptrace_backend::riscv_vector;
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
use reunwind_ptrace_backend::xsave;
use reunwind_ptrace_backend::{Register, native};

const INVALID: c_int = UnwindError::Invalid.to_c_return();
const NO_INFO: c_int = UnwindError::NoInfo.to_c_return();
const NO_MEM: c_int = UnwindError::NoMem.to_c_return();

struct Image {
    path: [u8; PATH_MAX],
    len: usize,
    file: MappedElf,
    debug: OnceCell<Option<MappedElf>>,
    index: FrameIndexCheck,
    checked: [Cell<Option<(u64, u64, bool)>>; 4],
    next_checked: Cell<u8>,
}
struct Module<'a> {
    elf: NativeElf<'a>,
    start: Word,
    offset: Word,
    path: &'a CStr,
    debug: Option<&'a OnceCell<Option<MappedElf>>>,
    index: Option<&'a FrameIndexCheck>,
}

impl Module<'_> {
    fn debug_file(&self) -> Option<&MappedElf> {
        self.debug?
            .get_or_init(|| {
                open_debug(self.path.to_bytes(), &self.elf)
                    .or_else(|| maps::open_embedded_debuginfo(self.elf.gnu_debugdata()?).ok())
            })
            .as_ref()
    }
}
struct Explicit {
    start: u64,
    end: u64,
    offset: u64,
    path: [u8; PATH_MAX],
    len: usize,
}
struct Handle<'a> {
    target: TargetHandle,
    core: CoreFile<'a>,
    threads: Threads<'a>,
    files: List<target::Mappings<'a>, 32>,
    // The lower bound excludes any higher-priority interval preceding the lookup.
    last_files: [Cell<Option<(u64, FileMapping<'a>)>>; 32],
    next_file: Cell<usize>,
    // Native Linux cores normally keep process and thread records in one PT_NOTE.
    thread_area: Option<NoteAreas>,
    file_area: Option<NoteAreas>,
    images: List<Image, 4>,
    dumped_indices: List<(Word, usize, FrameIndexCheck), 32>,
    explicit: List<Explicit, 4>,
    /// `NT_X86_XSAVE_LAYOUT` payload, one for all threads.
    #[cfg(target_arch = "x86_64")]
    xsave_layout: &'a [u8],
    _file: MappedElf,
}

#[derive(Clone, Copy)]
struct Thread<'a> {
    pid: i32,
    signal: i32,
    general: &'a [u8],
    fp: &'a [u8],
    #[cfg(target_arch = "riscv64")]
    vlenb: Option<u64>,
    /// i386 FXSAVE state, separate from the legacy x87 note.
    #[cfg(target_arch = "x86")]
    xfp: &'a [u8],
    /// `NT_X86_XSTATE` payload.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    xstate: &'a [u8],
    #[cfg(target_arch = "aarch64")]
    pac_mask: Word,
    /// `NT_ARM_SVE` payload (`LINUX` note 0x405).
    #[cfg(target_arch = "aarch64")]
    sve: &'a [u8],
    /// `NT_ARM_SSVE` payload (`LINUX` note 0x40b).
    #[cfg(target_arch = "aarch64")]
    ssve: &'a [u8],
}

struct Threads<'a> {
    entries: List<Thread<'a>, 32>,
    count: c_int,
    selected: Thread<'a>,
}

impl Image {
    fn open(path: &[u8]) -> Option<Self> {
        if path.is_empty() || path.len() >= PATH_MAX || path.contains(&0) {
            return None;
        }
        let mut name = [0u8; PATH_MAX];
        name[..path.len()].copy_from_slice(path);
        // SAFETY: name is terminated and lives through the open.
        let file = unsafe { MappedElf::open_file(name.as_ptr().cast()) }?;
        Some(Self {
            path: name,
            len: path.len(),
            file,
            debug: OnceCell::new(),
            index: FrameIndexCheck::default(),
            checked: [const { Cell::new(None) }; 4],
            next_checked: Cell::new(0),
        })
    }
}

impl<'a> Handle<'a> {
    fn image(&self, path: &[u8]) -> Option<&Image> {
        if let Some(img) = self.images.iter().find(|img| img.path[..img.len] == *path) {
            return Some(img);
        }
        self.images.push(Image::open(path)?)
    }

    fn mapping(&self, ip: u64) -> Option<FileMapping<'_>> {
        for slot in &self.last_files {
            let Some((lower, m)) = slot.get() else {
                break;
            };
            if (lower..m.end).contains(&ip) {
                return Some(m);
            }
        }
        let mut lower = 0;
        let mut next = u64::MAX;
        for mut m in self.files.iter().flat_map(|maps| *maps) {
            if (m.start..m.end).contains(&ip) {
                m.end = m.end.min(next);
                let slot = self.next_file.get();
                self.last_files[slot].set(Some((lower.max(m.start), m)));
                self.next_file.set((slot + 1) % self.last_files.len());
                return Some(m);
            }
            if m.end <= ip {
                lower = lower.max(m.end);
            }
            if m.start > ip {
                next = next.min(m.start);
            }
        }
        // Iteration is newest first and the earliest registration wins, so the
        // last match counts. Entries after it also take precedence and end it.
        let mut found = None;
        for m in self.explicit.iter() {
            if (m.start..m.end).contains(&ip) {
                found = Some((m, next));
            } else if let Some((_, end)) = &mut found
                && m.start > ip
            {
                *end = (*end).min(m.start);
            }
        }
        let (m, next) = found?;
        Some(FileMapping {
            start: m.start,
            end: m.end.min(next),
            offset: m.offset,
            path: &m.path[..m.len],
        })
    }

    fn header_addr_for(&self, m: &FileMapping<'_>, addr: u64, image: &Image) -> Option<u64> {
        if m.offset == 0 {
            return Some(m.start);
        }
        let mut best_below = None;
        let mut first = None;
        let mut consider = |cand: FileMapping<'_>| {
            if cand.path != m.path || cand.offset != 0 {
                return;
            }
            if !self.mapping(cand.start).is_some_and(|resolved| {
                resolved.path == m.path && resolved.offset == 0 && resolved.start == cand.start
            }) {
                return;
            }
            if cand.start <= m.start {
                if best_below.is_none_or(|prev| cand.start > prev) {
                    best_below = Some(cand.start);
                }
            } else {
                first.get_or_insert(cand.start);
            }
        };
        for cand in self.files.iter().flat_map(|maps| *maps) {
            consider(cand);
        }
        for exp in self.explicit.iter() {
            consider(FileMapping {
                start: exp.start,
                end: exp.end,
                offset: exp.offset,
                path: &exp.path[..exp.len],
            });
        }
        if let Some(hdr) = best_below.or(first) {
            return Some(hdr);
        }
        let elf = NativeElf::parse(image.file.as_slice())?;
        let bias = elf.load_offset(
            Word::try_from(m.start).ok()?,
            Word::try_from(m.offset).ok()?,
            Word::try_from(addr).ok()?,
        )?;
        #[cfg(target_pointer_width = "64")]
        let ph0_vaddr = elf
            .program_headers()
            .find(|ph| ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz != 0)?
            .p_vaddr;
        #[cfg(target_pointer_width = "32")]
        let ph0_vaddr = (0..elf.program_header_count())
            .filter_map(|i| elf.phdr(i))
            .find(|ph| ph.kind == PT_LOAD && ph.file_offset == 0 && ph.file_size != 0)?
            .vaddr;
        Some(u64::from(ph0_vaddr.wrapping_add(bias)))
    }

    fn verified_image(&self, m: &FileMapping<'_>, addr: u64) -> Option<&Image> {
        // DEVIATION(coredump-backing-build-id, libunwind-coredump man page): Reject a
        // core backing file when the core dumps the mapping's ELF header with a GNU
        // build ID and the file on disk does not carry the same build ID. libunwind
        // reads symbols, unwind tables and undumped bytes from any file at the path.
        // Why: Like separate debuginfo before build-ID verification (commit 80cf9885),
        // the pinned core reader opens NT_FILE and explicit backing paths without
        // comparing their NT_GNU_BUILD_ID against the ELF header preserved in PT_LOAD.
        let image = self.image(m.path)?;
        for slot in &image.checked {
            if let Some((start, offset, ok)) = slot.get()
                && start == m.start
                && offset == m.offset
            {
                return ok.then_some(image);
            }
        }
        let ok = match self
            .header_addr_for(m, addr, image)
            .and_then(|hdr_addr| self.core.dumped_build_id(hdr_addr))
        {
            Some(expected_id) => {
                NativeElf::parse(image.file.as_slice()).and_then(|elf| elf.gnu_build_id())
                    == Some(expected_id)
            }
            None => true,
        };
        let idx = usize::from(image.next_checked.get()) % image.checked.len();
        image.checked[idx].set(Some((m.start, m.offset, ok)));
        image
            .next_checked
            .set(((idx + 1) % image.checked.len()) as u8);
        ok.then_some(image)
    }

    fn module(&self, ip: u64) -> Option<Module<'_>> {
        if let Some(m) = self.mapping(ip)
            && let Some(image) = self.verified_image(&m, ip)
            && let Some(elf) = NativeElf::parse(image.file.as_slice())
        {
            return Some(Module {
                elf,
                start: Word::try_from(m.start).ok()?,
                offset: Word::try_from(m.offset).ok()?,
                debug: Some(&image.debug),
                index: Some(&image.index),
                path: CStr::from_bytes_until_nul(&image.path).ok()?,
            });
        }
        let (segment, bytes) = self.core.dumped_segment(ip)?;
        let image = (segment.address, bytes);
        #[cfg(target_os = "freebsd")]
        let image = target::vdso(&self.core, ip).unwrap_or(image);
        let (start, bytes) = image;
        let start = Word::try_from(start).ok()?;
        let elf = NativeElf::parse(bytes)?;
        let index = self
            .dumped_indices
            .iter()
            .find(|(s, len, _)| *s == start && *len == bytes.len())
            .map(|(_, _, idx)| idx)
            .or_else(|| {
                self.dumped_indices
                    .push((start, bytes.len(), FrameIndexCheck::default()))
                    .map(|(_, _, idx)| idx)
            });
        Some(Module {
            elf,
            start,
            offset: 0,
            path: c"",
            debug: None,
            index,
        })
    }

    fn read(&self, address: u64, out: &mut [u8]) -> Option<()> {
        self.core.read_memory(address, out, |addr, out| {
            let m = self.mapping(addr)?;
            let pos = m.offset.checked_add(addr - m.start)?;
            let bytes = self
                .verified_image(&m, addr)?
                .file
                .as_slice()
                .get(usize::try_from(pos).ok()?..)?;
            let len = out
                .len()
                .min(bytes.len())
                .min(usize::try_from(m.end - addr).unwrap_or(usize::MAX));
            out[..len].copy_from_slice(&bytes[..len]);
            Some(len)
        })
    }
}

fn collect_threads<'a>(
    notes: impl Iterator<Item = Option<Note<'a>>>,
    order: ByteOrder,
) -> Option<Threads<'a>> {
    let list = List::new();
    let mut first = None;
    let mut count = 0i32;
    let mut save = |thread| {
        list.push(thread)?;
        first.get_or_insert(thread);
        count = count.checked_add(1)?;
        Some(())
    };
    let mut current: Option<Thread<'_>> = None;
    for record in notes {
        let Some(note) = record else {
            if let Some(thread) = current.take() {
                save(thread)?;
            }
            continue;
        };
        if note.owner == target::OWNER && note.kind == NT_PRSTATUS {
            if let Some(thread) = current.take() {
                save(thread)?;
            }
            // DEVIATION(coredump-incomplete-prstatus, libunwind-coredump man page): Omit a
            // thread whose native PRSTATUS record is incomplete. The pinned reader counts
            // even an empty record. Later complete threads remain selectable.
            // Why: The thread index introduced in commit b08ae72d represents saved
            // Linux register state. A short elf_prstatus cannot supply that state.
            let Some(status) = note.data.get(..target::STATUS_SIZE) else {
                continue;
            };
            current = Some(Thread {
                pid: order.u32(status, target::PID)? as i32,
                signal: target::signal(order, status)?,
                general: status.get(target::REGS..target::REGS + target::REG_SIZE)?,
                fp: &[],
                #[cfg(target_arch = "riscv64")]
                vlenb: None,
                #[cfg(target_arch = "x86")]
                xfp: &[],
                #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
                xstate: &[],
                #[cfg(target_arch = "aarch64")]
                pac_mask: 0,
                #[cfg(target_arch = "aarch64")]
                sve: &[],
                #[cfg(target_arch = "aarch64")]
                ssve: &[],
            });
        } else if let Some(thread) = current.as_mut() {
            match (note.owner, note.kind) {
                // Both kernels emit each regset after its PRSTATUS.
                #[cfg(target_arch = "riscv64")]
                (b"LINUX\0", riscv_vector::NT_RISCV_VECTOR) => {
                    thread.vlenb = riscv_vector::core_vlenb(order, note.data);
                }
                // linux/elf.h: NT_PRFPREG is associated with the preceding PRSTATUS.
                #[cfg(not(target_arch = "arm"))]
                (target::OWNER, 2) => thread.fp = note.data,
                #[cfg(target_arch = "arm")]
                (target::VFP_OWNER, 0x400) => thread.fp = note.data, // NT_ARM_VFP
                // DEVIATION(x86-companion-xmm, unw_create_addr_space man page): Read i386
                // XMM registers and their halves from the selected thread's NT_PRXFPREG.
                // The pinned core reader rejects these reads. Its ptrace accessor can
                // report success with bytes unrelated to the requested XMM register.
                // Why: Upstream added x86 XMM access in commit f6546e27, but the
                // i386 ptrace fix in commit a58eab74 concerned general registers.
                // Linux exposes XMM state separately from the legacy x87 register set
                // (linux/elf.h, NN_PRXFPREG and NT_PRXFPREG).
                #[cfg(target_arch = "x86")]
                (target::ARCH_OWNER, native::NT_PRXFPREG) => thread.xfp = note.data,
                // DEVIATION(x86-core-xstate, libunwind-coredump man page): Accept
                // the thread's XSAVE note, or else its FXSAVE note, for registers
                // missing from the legacy x87 note.
                // Why: libunwind (commit 80cf9885) loses FP data on GDB's XSTATE-only dumps.
                #[cfg(target_arch = "x86")]
                (target::ARCH_OWNER, xsave::NT_X86_XSTATE) => thread.xstate = note.data,
                #[cfg(target_arch = "x86_64")]
                (target::ARCH_OWNER, xsave::NT_X86_XSTATE) => thread.xstate = note.data,
                #[cfg(target_arch = "aarch64")]
                (target::ARCH_OWNER, 0x405) => thread.sve = note.data, // NT_ARM_SVE
                #[cfg(target_arch = "aarch64")]
                (target::ARCH_OWNER, native::NT_ARM_ADDR_MASK) => {
                    thread.pac_mask = native::code_mask(order, note.data).unwrap_or(0);
                }
                #[cfg(target_arch = "aarch64")]
                (target::ARCH_OWNER, 0x40b) => thread.ssve = note.data, // NT_ARM_SSVE
                _ => {}
            }
        }
    }
    if let Some(thread) = current {
        save(thread)?;
    }
    Some(Threads {
        entries: list,
        count,
        selected: first?,
    })
}
fn collect_files<'a>(
    core: &CoreFile<'a>,
    notes: impl Iterator<Item = Note<'a>>,
) -> Option<List<target::Mappings<'a>, 32>> {
    // List iterates newest-first. Collect in file order and reverse so Handle::mapping
    // visits earlier notes before later ones, matching within-note order, explicit
    // registrations and program-header order.
    let reversed = List::<target::Mappings<'a>, 32>::new();
    for maps in notes.filter_map(|note| target::mappings(core, &note)) {
        reversed.push(maps)?;
    }
    let list = List::new();
    for &maps in reversed.iter() {
        list.push(maps)?;
    }
    Some(list)
}

/// # Safety
/// SAFETY: filename is a NUL-terminated pathname as specified in libunwind-coredump.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_create(filename: *const c_char) -> *mut c_void {
    // SAFETY: the caller provides a C filename. The handle owns the immutable mapping.
    let Some(file) = (unsafe { MappedElf::open_cstr(filename) }) else {
        return ptr::null_mut();
    };
    // SAFETY: moving MappedElf preserves its mapped address. All views are private,
    // borrow the mapping, and are discarded with the handle before it is unmapped.
    let bytes =
        unsafe { core::slice::from_raw_parts(file.as_slice().as_ptr(), file.as_slice().len()) };
    let Some(core) = CoreFile::parse(bytes) else {
        return ptr::null_mut();
    };
    // ELF gABI chapters 4 and 5. These native accessors require a matching register ABI.
    if core.machine != target::MACHINE
        || core.word_size != size_of::<Word>()
        || core.order != ByteOrder::NATIVE
    {
        return ptr::null_mut();
    }
    let Some(threads) = collect_threads(core.note_records(), core.order) else {
        return ptr::null_mut();
    };
    let Some(files) = collect_files(&core, core.notes()) else {
        return ptr::null_mut();
    };
    #[cfg(target_arch = "x86_64")]
    let xsave_layout = core
        .notes()
        .find(|n| n.owner == target::ARCH_OWNER && n.kind == xsave::NT_X86_XSAVE_LAYOUT)
        .map_or(&[][..], |n| n.data);
    let Some(h) = mmap_pool::alloc_zeroed::<Handle<'_>>() else {
        return ptr::null_mut();
    };
    // SAFETY: h is fresh storage and owns all mappings after initialization.
    unsafe {
        h.write(Handle {
            target: TargetHandle::default(),
            core,
            threads,
            files,
            last_files: [const { Cell::new(None) }; 32],
            next_file: Cell::new(0),
            thread_area: None,
            file_area: None,
            images: List::new(),
            dumped_indices: List::new(),
            explicit: List::new(),
            #[cfg(target_arch = "x86_64")]
            xsave_layout,
            _file: file,
        })
    };
    h.cast()
}

/// # Safety
/// SAFETY: arg is null or a unique handle returned by _UCD_create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_destroy(arg: *mut c_void) {
    let h = arg.cast::<Handle<'_>>();
    if !h.is_null() {
        // SAFETY: no callbacks or loans survive destruction.
        unsafe {
            ptr::drop_in_place(h);
            mmap_pool::free_mapped(h);
        }
    }
}

/// # Safety
/// SAFETY: arg identifies a live handle during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_get_num_threads(arg: *mut c_void) -> c_int {
    // SAFETY: the public API supplies an opaque core handle.
    unsafe { arg.cast::<Handle<'_>>().as_ref() }.map_or(0, |h| h.threads.count)
}

/// # Safety
/// SAFETY: arg is exclusively available to the calling thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_select_thread(arg: *mut c_void, index: c_int) {
    // SAFETY: no concurrent accesses per libunwind-coredump(3).
    if let Some(h) = unsafe { arg.cast::<Handle<'_>>().as_mut() }
        && (0..h.threads.count).contains(&index)
        && let Some(status) = h
            .threads
            .entries
            .iter()
            .nth((h.threads.count - 1 - index) as usize)
    {
        h.threads.selected = *status;
    }
}

/// # Safety
/// SAFETY: arg is a live core handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_get_pid(arg: *mut c_void) -> c_int {
    // SAFETY: read the selected thread's validated elf_prstatus.
    unsafe { arg.cast::<Handle<'_>>().as_ref() }.map_or(-1, |h| h.threads.selected.pid)
}

/// # Safety
/// SAFETY: arg is a live core handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_get_cursig(arg: *mut c_void) -> c_int {
    // SAFETY: read the selected thread's validated elf_prstatus.
    unsafe { arg.cast::<Handle<'_>>().as_ref() }.map_or(-1, |h| h.threads.selected.signal)
}

/// # Safety
/// SAFETY: path is a NUL-terminated C string, arg a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_add_backing_file_at_vaddr(
    arg: *mut c_void,
    addr: Word,
    offset: Word,
    path: *const c_char,
) -> c_int {
    // SAFETY: the caller owns this handle during setup.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    let (addr, offset) = (u64::from(addr), u64::from(offset));
    let segment = h
        .core
        .segments()
        .find(|s| s.kind == PT_LOAD && s.contains(addr));
    #[cfg(target_os = "freebsd")]
    let segment = segment.or_else(|| target::segment(&h.core, addr));
    let Some(seg) = segment else {
        return NO_INFO;
    };
    if path.is_null() || offset.checked_add(seg.mem_size).is_none() {
        return INVALID;
    }
    // libunwind-coredump ABI: the first backing name wins. Registration
    // records the file offset of the segment start and opens the file on use.
    if h.mapping(addr).is_some() {
        return 0;
    }
    // SAFETY: the C caller supplies a terminated pathname.
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    if bytes.len() >= PATH_MAX {
        return NO_MEM;
    }
    let mut name = [0; PATH_MAX];
    name[..bytes.len()].copy_from_slice(bytes);
    h.explicit
        .push(Explicit {
            start: seg.address,
            end: seg.address + seg.mem_size,
            offset,
            path: name,
            len: bytes.len(),
        })
        .map_or(NO_MEM, |_| 0)
}

/// # Safety
/// SAFETY: out holds one writable word on read and arg is the cursor's core handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_access_mem(
    _: UnwAddrSpacePtr,
    addr: Word,
    out: *mut Word,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: caller provides a live handle.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    if write != 0 || out.is_null() {
        return INVALID;
    }
    // DEVIATION(coredump-partial-word, unw_create_addr_space man page): On a failed
    // read spanning dumped and missing bytes, reunwind preserves the output
    // word. The pinned accessor can leave the dumped prefix in the caller's word.
    // Why: The API specifies a whole word on success. The backing-file bounds
    // fix in commit cc19e068 protects the file extent. Staging the read also
    // keeps an incomplete word from escaping when the backing file is missing.
    let mut bytes = [0; size_of::<Word>()];
    if h.read(u64::from(addr), &mut bytes).is_none() {
        return INVALID;
    }
    // SAFETY: publish the word only after the whole native word was read.
    unsafe { out.write(Word::from_ne_bytes(bytes)) };
    0
}

/// # Safety
/// SAFETY: out is a writable target word on read and arg is a core handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_access_reg(
    space: UnwAddrSpacePtr,
    reg: i32,
    out: *mut Word,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: caller provides a live handle.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    // SAFETY: space is null or a live address space.
    unsafe { h.target.claim(space) };
    if write != 0 || out.is_null() {
        return INVALID;
    }
    let thread = &h.threads.selected;
    // DEVIATION(riscv-companion-vlenb, RISC-V psABI, DWARF Register Numbers): Resolve DWARF
    // column 7202 from the selected thread's NT_RISCV_VECTOR note or
    // ptrace regset. This lets vector-dependent CFA expressions reach
    // the caller without extending the public libunwind register enum.
    // Why: libunwind's register set (commit 80cf9885) ends at
    // PC and has no offset for the read-only vector length CSR.
    #[cfg(target_arch = "riscv64")]
    if reg == riscv_vector::VLENB {
        let Some(len) = thread.vlenb else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: out points to a writable RV64 word.
        unsafe { out.write(len) };
        return 0;
    }
    // DEVIATION(x86-64-companion-extended, AMD64 psABI §3.6.2): Give our cursors the opmask
    // and APX registers of the thread's XSAVE note under private numbers.
    // Why: libunwind (commit 80cf9885) ends its register set at RIP, so a walk stops at a frame
    // with its CFA or return address in such a register.
    #[cfg(target_arch = "x86_64")]
    if reg == COMPANION_RFLAGS {
        let Some(val) = thread
            .general
            .get(native::RFLAGS_OFFSET..native::RFLAGS_OFFSET + size_of::<Word>())
            .and_then(|b| h.core.order.unsigned(b))
        else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: out points to a native output word.
        unsafe { out.write(val as Word) };
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(register) = ExtendedRegister::from_companion_number(reg) {
        let (number, index) = register.xsave_slot();
        // Without the layout note of Linux 6.12, the offsets of the machine that wrote
        // the core are unknown (Intel SDM Vol. 1 §13.5).
        let Some(value) = xsave::Component::from_core(h.core.order, h.xsave_layout, number)
            .and_then(|component| component.read(h.core.order, thread.xstate, index))
        else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: out points to a writable word.
        unsafe { out.write(value) };
        return 0;
    }
    // libunwind-aarch64.h UNW_AARCH64_VG. The value is the active SVE
    // vector length in bytes divided by eight (AAPCS64).
    #[cfg(target_arch = "aarch64")]
    if reg == 46 {
        let Some(granules) = reunwind_ptrace_backend::sve::core_vector_granules(
            h.core.order,
            thread.sve,
            thread.ssve,
        ) else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: out points to a native output word.
        unsafe { out.write(granules as Word) };
        return 0;
    }
    let val = match native::register(reg, false) {
        Some(Register::Slot(slot)) => {
            // DEVIATION(x86-fp-controls, unw_create_addr_space man page): FOP
            // and MXCSR require a separate extended bank even for integer reads.
            // Why: libunwind (commit 80cf9885) does not expose these registers in core files.
            let bank = match slot.note {
                #[cfg(target_arch = "x86")]
                n if n == native::NT_PRXFPREG as usize => thread.xfp,
                n if n == NT_PRSTATUS as usize => thread.general,
                _ => thread.fp,
            };

            let value = bank
                .get(slot.offset..slot.offset + slot.size)
                .and_then(|b| h.core.order.unsigned(b));
            #[cfg(target_arch = "aarch64")]
            let value = value.or_else(|| {
                let field = reunwind_ptrace_backend::sve::core_fpsimd(
                    h.core.order,
                    thread.sve,
                    thread.ssve,
                    &slot,
                )?;
                h.core.order.unsigned(&field[..slot.size])
            });
            #[cfg(target_arch = "x86")]
            let value = value.or_else(|| {
                let field = native::read_xstate(thread.xstate, reg)
                    .or_else(|| native::read_fxsave(thread.xfp, reg))?;
                h.core.order.unsigned(&field[..slot.size])
            });
            value
        }
        #[cfg(any(target_arch = "loongarch64", target_arch = "riscv64"))]
        Some(Register::Zero) => Some(0),
        None => None,
    };
    let Some(val) = val else {
        return UnwindError::BadReg.to_c_return();
    };
    // SAFETY: out points to a native output word.
    unsafe { out.write(val as Word) };
    0
}

/// # Safety
/// SAFETY: out holds one native floating point value and arg is a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_access_fpreg(
    _: UnwAddrSpacePtr,
    reg: i32,
    out: *mut UnwFpreg,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: caller supplies a live handle.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    if write != 0 || out.is_null() {
        return INVALID;
    }
    let Some(Register::Slot(slot)) = native::register(reg, true) else {
        return UnwindError::BadReg.to_c_return();
    };
    // DEVIATION(x86-companion-xmm, unw_create_addr_space man page): Keep
    // the extended register bank separate from the packed x87 slots.
    let bank = h.threads.selected.fp;
    #[cfg(target_arch = "x86")]
    let bank = if slot.note == native::NT_PRXFPREG as usize {
        h.threads.selected.xfp
    } else {
        bank
    };
    let field = bank.get(slot.offset..slot.offset + slot.size);
    // DEVIATION(aarch64-core-sve, libunwind-coredump man page): Accept V
    // registers and FPSR/FPCR from the active scalable note.
    // Why: libunwind (commit 80cf9885) cannot read the FP state of GDB SVE-only dumps.
    #[cfg(target_arch = "aarch64")]
    let extended = if field.is_none() {
        let thread = &h.threads.selected;
        reunwind_ptrace_backend::sve::core_fpsimd(h.core.order, thread.sve, thread.ssve, &slot)
    } else {
        None
    };
    #[cfg(target_arch = "x86")]
    let extended = if field.is_none() {
        native::read_xstate(h.threads.selected.xstate, reg)
            .or_else(|| native::read_fxsave(h.threads.selected.xfp, reg))
    } else {
        None
    };
    #[cfg(any(target_arch = "x86", target_arch = "aarch64"))]
    let field = field.or_else(|| extended.as_ref()?.get(..slot.size));
    let Some(field) = field else {
        return UnwindError::BadReg.to_c_return();
    };
    if field.len() > size_of::<UnwFpreg>() {
        return INVALID;
    }
    // SAFETY: C output holds a full native FP value. Zero any padding after the payload.
    unsafe {
        ptr::write_bytes(out, 0, 1);
        ptr::copy_nonoverlapping(field.as_ptr(), out.cast(), field.len());
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn _UCD_resume(_: UnwAddrSpacePtr, _: *mut UnwCursor, _: *mut c_void) -> c_int {
    INVALID
}

/// # Safety
/// SAFETY: out is a writable word when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_get_dyn_info_list_addr(
    _: UnwAddrSpacePtr,
    out: *mut Word,
    _: *mut c_void,
) -> c_int {
    if out.is_null() {
        return INVALID;
    }
    // SAFETY: unw_create_addr_space(3) specifies zero when no list address is available.
    unsafe { out.write(0) };
    NO_INFO
}

// Additional exported loader helpers and coredump_phdr_t from the pinned
// native linux-gnu libabigail baseline. Note offsets refer to the open core.
#[repr(C)]
struct CorePhdr {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    mem_size: u64,
    align: u64,
    backing_index: i32,
    map_offset: u64,
}

const _: () = assert!(size_of::<CorePhdr>() == if cfg!(target_arch = "x86") { 60 } else { 64 });

// Keep the common single PT_NOTE inline. Loader inputs can be reused and
// modified by C callers, so compare owned offsets and sizes in header order.
enum NoteAreas {
    One((u64, u64)),
    Multiple(List<(u64, u64), 32>),
}

impl NoteAreas {
    fn matches(&self, mut ranges: impl Iterator<Item = (u64, u64)>) -> bool {
        match self {
            Self::One(range) => ranges.next() == Some(*range) && ranges.next().is_none(),
            Self::Multiple(list) => list.iter().copied().eq(ranges),
        }
    }

    fn from_ranges(ranges: impl DoubleEndedIterator<Item = (u64, u64)> + Clone) -> Option<Self> {
        let mut probe = ranges.clone();
        if let (Some(range), None) = (probe.next(), probe.next()) {
            return Some(Self::One(range));
        }
        let list = List::new();
        // List iterates newest first. Insert the source ranges in reverse order.
        for range in ranges.rev() {
            list.push(range)?;
        }
        Some(Self::Multiple(list))
    }
}

// SAFETY: headers points to count coredump_phdr_t records, arg to a live handle.
unsafe fn reload(arg: *mut c_void, headers: *const CorePhdr, count: u32, threads: bool) -> c_int {
    // SAFETY: loader calls require exclusive access to the core handle.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_mut() }) else {
        return INVALID;
    };
    if count == 0 {
        return if threads { NO_INFO } else { 0 };
    }
    if headers.is_null() || count as usize > isize::MAX as usize / size_of::<CorePhdr>() {
        return INVALID;
    }
    // SAFETY: the C caller supplies count initialized records and the byte length fits isize.
    let headers = unsafe { core::slice::from_raw_parts(headers, count as usize) };
    let areas = headers.iter().filter(|p| p.kind == PT_NOTE);
    if areas.clone().next().is_none() {
        return if threads { NO_INFO } else { 0 };
    }
    let ranges = areas.clone().map(|p| (p.offset, p.file_size));
    let previous = if threads {
        &h.thread_area
    } else {
        &h.file_area
    };
    if previous.as_ref().is_some_and(|p| p.matches(ranges.clone())) {
        if threads && let Some(first) = h.threads.entries.iter().last() {
            h.threads.selected = *first;
        }
        return 0;
    }
    let Some(selection) = NoteAreas::from_ranges(ranges) else {
        return NO_MEM;
    };
    let records = areas.flat_map(|p| h.core.note_records_in(p.offset, p.file_size));
    if threads {
        let Some(threads) = collect_threads(records, h.core.order) else {
            return NO_INFO;
        };
        h.threads = threads;
        h.thread_area = Some(selection);
    } else {
        let Some(list) = collect_files(&h.core, records.flatten()) else {
            return INVALID;
        };
        if list.iter().next().is_none() {
            return NO_INFO;
        }
        h.files = list;
        h.file_area = Some(selection);
        h.last_files = [const { Cell::new(None) }; 32];
        h.next_file.set(0);
    }
    0
}

// SAFETY: the caller supplies the ABI's program-header array and core handle.
#[unsafe(no_mangle)]
unsafe extern "C" fn _UCD_get_mapinfo(arg: *mut c_void, ph: *const CorePhdr, n: u32) -> c_int {
    // SAFETY: forward the validated caller contract.
    unsafe { reload(arg, ph, n, false) }
}
// SAFETY: the caller supplies the ABI's program-header array and core handle.
#[unsafe(no_mangle)]
unsafe extern "C" fn _UCD_get_threadinfo(arg: *mut c_void, ph: *const CorePhdr, n: u32) -> c_int {
    // SAFETY: forward the validated caller contract.
    unsafe { reload(arg, ph, n, true) }
}

#[link(name = "c")]
unsafe extern "C" {
    #[link_name = concat!("_U",env!("UNW_ARCH"),"_dwarf_find_unwind_table")]
    fn dwarf_find_unwind_table(
        edi: *mut UnwElfDynInfo,
        space: *mut c_void,
        path: *const c_char,
        base: Word,
        offset: Word,
        ip: Word,
    ) -> c_int;
    #[cfg_attr(not(target_arch="arm"),link_name=concat!("_U",env!("UNW_ARCH"),"_dwarf_search_unwind_table"))]
    #[cfg_attr(target_arch = "arm", link_name = "_Uarm_search_unwind_table")]
    fn dwarf_search_unwind_table(
        space: *mut c_void,
        ip: Word,
        di: *mut UnwDynInfo,
        pi: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
    ) -> c_int;
}

/// # Safety
/// SAFETY: pi points to writable procedure info, space and arg belong to the live cursor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_find_proc_info(
    space: UnwAddrSpacePtr,
    ip: Word,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: caller supplies the core handle associated with space.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    if space.is_null() || pi.is_null() {
        return INVALID;
    }
    let Some(module) = h.module(u64::from(ip)) else {
        return NO_INFO;
    };
    // Skip `.debug_frame` section-header scans and decompression when `.eh_frame_hdr` covers `ip`.
    #[cfg(target_pointer_width = "64")]
    let mut tried_eh_hdr = false;
    #[cfg(target_pointer_width = "64")]
    if let Some(load_off) = module.elf.load_offset(module.start, module.offset, ip) {
        let (start_ip, end_ip) = module
            .elf
            .runtime_load_bounds(load_off)
            .unwrap_or((module.start, module.start));
        let data_base = reunwind_cabi_common::dwarf::elf_data_base(&module.elf, load_off);
        if let Some(mut di_cache) = reunwind_cabi_common::dwarf::eh_frame_hdr_table(
            &module.elf,
            load_off,
            start_ip,
            end_ip,
            data_base.or_else(|| module.elf.pltgot()).unwrap_or(0),
        ) && di_cache.start_ip < di_cache.end_ip
        {
            tried_eh_hdr = true;
            // SAFETY: `di_cache` was populated from the live mapped ELF and `pi` is writable.
            let rc = unsafe {
                dwarf_search_unwind_table(space.cast(), ip, &mut di_cache, pi, need, arg)
            };
            let rc = if rc == INVALID
                && let Some(text) =
                    reunwind_os::local_dwarf::elf_pointer_bases(&module.elf, load_off).text_base
            {
                // SAFETY: Same live handle, target table and writable output as above.
                unsafe {
                    h.target
                        .text_frames
                        .retry(space, ip, &di_cache, pi, need, arg, text)
                }
            } else {
                rc
            };
            if rc != NO_INFO {
                return rc;
            }
        }
    }
    // SAFETY: the descriptor holds only C integers, pointers and a C union.
    let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
    edi.ei = ElfImage {
        image: module.elf.bytes().as_ptr().cast_mut().cast(),
        size: module.elf.bytes().len(),
    };
    edi.di_cache.format = -1;
    edi.di_debug.format = -1;
    #[cfg(target_arch = "arm")]
    {
        edi.di_arm.format = -1;
    }
    // An empty name keeps the architecture library from opening a separate debug file.
    // SAFETY: the mapped ELF, the static name and the core stay live throughout discovery.
    if unsafe {
        dwarf_find_unwind_table(
            &mut edi,
            space.cast(),
            c"".as_ptr(),
            module.start,
            module.offset,
            ip,
        )
    } < 0
    {
        return NO_INFO;
    }
    #[cfg(target_pointer_width = "64")]
    if tried_eh_hdr {
        edi.di_cache.format = -1;
    }
    // The exported ELF64 descriptor retains the link-time DT_PLTGOT.
    // Supply the relocated GOT for the companion's private lookup.
    #[cfg(target_pointer_width = "64")]
    let bases = if edi.di_cache.format >= 0 {
        module
            .elf
            .load_offset(module.start, module.offset, ip)
            .map(|bias| reunwind_os::local_dwarf::elf_pointer_bases(&module.elf, bias))
    } else {
        None
    };
    #[cfg(target_pointer_width = "64")]
    if let Some(got) = bases.and_then(|b| b.data_base) {
        edi.di_cache.gp = got;
    }
    #[cfg(target_arch = "arm")]
    {
        // A sparse GDB core can describe a file mapping only in NT_FILE.
        // Bound the final EXIDX entry by the mapping containing this instruction.
        let address = u64::from(ip);
        let bounds = h
            .core
            .segments()
            .find(|s| s.kind == PT_LOAD && s.contains(address))
            .map(|s| (s.address, s.address + s.mem_size))
            .or_else(|| h.mapping(address).map(|m| (m.start, m.end)));
        if let Some((start, end)) = bounds {
            edi.di_arm.start_ip = edi.di_arm.start_ip.max(start as Word);
            edi.di_arm.end_ip = edi.di_arm.end_ip.min(end.min(u64::from(Word::MAX)) as Word);
        } else {
            edi.di_arm.format = -1;
        }
    }
    for table in [
        &mut edi.di_cache,
        #[cfg(target_arch = "arm")]
        &mut edi.di_arm,
        &mut edi.di_debug,
    ] {
        if table.format < 0 || table.start_ip >= table.end_ip {
            continue;
        }
        // SAFETY: the architecture library populated this descriptor, pi is writable.
        let rc = unsafe { dwarf_search_unwind_table(space.cast(), ip, table, pi, need, arg) };
        #[cfg(target_pointer_width = "64")]
        let rc = if rc == INVALID
            && table.format != reunwind_core::UnwDynInfoFormat::Table as c_int
            && let Some(text) = bases.and_then(|b| b.text_base)
        {
            // SAFETY: Same live handle, target table and writable output as above.
            unsafe {
                h.target
                    .text_frames
                    .retry(space, ip, table, pi, need, arg, text)
            }
        } else {
            rc
        };
        if rc != NO_INFO {
            return rc;
        }
    }
    if let Some(index) = module.index {
        let read_word = |addr| {
            let mut word = 0;
            // SAFETY: arg is the live core handle and word is writable.
            (unsafe { _UCD_access_mem(space, addr, &mut word, 0, arg) } == 0).then_some(word)
        };
        let (start, offset) = (module.start, module.offset);
        match index.find_unindexed(&module.elf, start, offset, ip, need != 0, &read_word) {
            Ok((info, _text)) => {
                // SAFETY: The caller supplied writable output.
                unsafe { pi.write(info) };
                #[cfg(target_pointer_width = "64")]
                if let Some(text) = _text {
                    // SAFETY: The live handle owns the loan and pi is initialized.
                    let rc = unsafe { h.target.text_frames.retain(&mut *pi, text) };
                    return rc;
                }
                return 0;
            }
            Err(UnwindError::NoInfo) => {}
            Err(error) => return error.to_c_return(),
        }
    }
    // A separate file can describe procedures that the .debug_frame of the image leaves out.
    if let Some(debug) = module.debug_file()
        && let Some(mut table) = reunwind_cabi_common::dwarf::separate_frame_table(
            &module.elf,
            debug,
            module.start,
            module.offset,
            ip,
        )
    {
        // SAFETY: The core handle owns the debug image through _UCD_destroy.
        return unsafe { dwarf_search_unwind_table(space.cast(), ip, &mut table, pi, need, arg) };
    }
    NO_INFO
}

/// Release the procedure record returned by `_UCD_find_proc_info`.
///
/// # Safety
/// SAFETY: arg is null or the live core handle that supplied the result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_put_unwind_info(
    _: UnwAddrSpacePtr,
    _pi: *mut UnwProcInfo,
    _arg: *mut c_void,
) {
    // Core images live until destroy. Only opaque text-relative records need a put.
    #[cfg(target_pointer_width = "64")]
    // SAFETY: The caller keeps the core alive during this callback.
    if let Some(h) = unsafe { _arg.cast::<Handle<'_>>().as_ref() } {
        h.target.text_frames.release(_pi);
    }
}

// SAFETY: buf and off are writable callback outputs when non-null.
unsafe fn report(text: &[u8], offset: u64, buf: *mut c_char, len: usize, off: *mut Word) -> c_int {
    if !off.is_null() {
        let Ok(offset) = Word::try_from(offset) else {
            return INVALID;
        };
        // SAFETY: The caller supplies writable native word storage for non-null off.
        unsafe { off.write(offset) };
    }
    // SAFETY: buf has len writable bytes when non-null.
    if unsafe { maps::write_cstr_buf(text, buf, len) } {
        0
    } else {
        NO_MEM
    }
}

/// # Safety
/// SAFETY: arg, buf and off obey the libunwind-coredump.h callback contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_get_elf_filename(
    _: UnwAddrSpacePtr,
    ip: Word,
    buf: *mut c_char,
    len: usize,
    off: *mut Word,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: caller supplies the cursor's live core handle.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    let Some(m) = h.mapping(u64::from(ip)) else {
        return NO_INFO;
    };
    // SAFETY: the mapping offset was validated, and outputs have the caller-supplied sizes.
    unsafe { report(m.path, m.offset + (u64::from(ip) - m.start), buf, len, off) }
}

/// # Safety
/// SAFETY: arg, buf and off obey the libunwind-coredump.h callback contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UCD_get_proc_name(
    _: UnwAddrSpacePtr,
    ip: Word,
    buf: *mut c_char,
    len: usize,
    off: *mut Word,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: caller supplies the cursor's live core handle.
    let Some(h) = (unsafe { arg.cast::<Handle<'_>>().as_ref() }) else {
        return INVALID;
    };
    let Some(module) = h.module(u64::from(ip)) else {
        return NO_INFO;
    };
    let elf = module.elf;
    let Some(bias) = elf.load_offset(module.start, module.offset, ip) else {
        return NO_INFO;
    };
    let debug = module.debug_file();
    let found = debug
        .and_then(|image| NativeElf::parse(image.as_slice()))
        .and_then(|e| e.lookup_proc_name(ip, bias));
    let sym = if debug.is_some_and(MappedElf::is_embedded) {
        maps::closer_symbol(elf.lookup_proc_name(ip, bias), found)
    } else {
        found.or_else(|| elf.lookup_proc_name(ip, bias))
    };
    let Some(sym) = sym else {
        return NO_INFO;
    };
    // SAFETY: the symbol is live during the copy, and both outputs are caller-provided.
    unsafe { report(sym.name, sym.offset, buf, len, off) }
}

pub use reunwind_native_debug::DEBUG_LEVEL;
// DEVIATION(coredump-aarch64-pac-mask, AADWARF64 §4.1): Use the selected
// thread's NT_ARM_PAC_MASK to recover instruction addresses from signed frames.
// Why: Issue #647 and PR #793 (commit 177deb5f) added mask lookup to ptrace.
// The pinned coredump accessors leave that callback unset.
#[cfg(target_arch = "aarch64")]
unsafe extern "C" fn instruction_mask(_: UnwAddrSpacePtr, arg: *mut c_void) -> Word {
    // SAFETY: the cursor supplies its live core handle.
    unsafe { arg.cast::<Handle<'_>>().as_ref() }.map_or(0, |h| h.threads.selected.pac_mask)
}

#[unsafe(no_mangle)]
pub static mut _UCD_accessors: UnwAccessors = UnwAccessors {
    find_proc_info: Some(_UCD_find_proc_info),
    put_unwind_info: Some(_UCD_put_unwind_info),
    get_dyn_info_list_addr: Some(_UCD_get_dyn_info_list_addr),
    access_mem: Some(_UCD_access_mem),
    access_reg: Some(_UCD_access_reg),
    access_fpreg: Some(_UCD_access_fpreg),
    resume: Some(_UCD_resume),
    get_proc_name: Some(_UCD_get_proc_name),
    get_elf_filename: Some(_UCD_get_elf_filename),
    get_proc_ip_range: None,
    #[cfg(target_arch = "aarch64")]
    ptrauth_insn_mask: Some(instruction_mask),
    #[cfg(not(target_arch = "aarch64"))]
    ptrauth_insn_mask: None,
};
