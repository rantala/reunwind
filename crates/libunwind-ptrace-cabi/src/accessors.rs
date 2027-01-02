// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Companion ABI (libunwind-ptrace.h) for a stopped process of this system. An address space is
//! opaque: call the linked architecture library for accessor and CFI lookup.

#![allow(clippy::useless_conversion, irrefutable_let_patterns)] // Native unw_word_t is 32 or 64 bits.

use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use reunwind_cabi_common::abi::TargetHandle;
use reunwind_cabi_common::companion::*;
use reunwind_cabi_common::frame_scan::FrameIndexCheck;
#[cfg(target_arch = "x86_64")]
use reunwind_cabi_common::x86_64_extended::ExtendedRegister;
use reunwind_core::{ElfImage, UnwindError};
use reunwind_os::{
    maps::{self, MapFileId, MapMatch, MappedElf, PATH_MAX},
    mmap_pool,
};
use reunwind_ptrace_backend::native;

use crate::system;

unsafe extern "C" {
    #[link_name = concat!("_U", env!("UNW_ARCH"), "_get_accessors")]
    fn get_accessors(space: *mut c_void) -> *mut c_void;
    #[link_name = concat!("_U", env!("UNW_ARCH"), "_dwarf_find_unwind_table")]
    fn dwarf_find_unwind_table(
        edi: *mut UnwElfDynInfo,
        space: *mut c_void,
        path: *const c_char,
        base: Word,
        offset: Word,
        ip: Word,
    ) -> c_int;
    #[cfg_attr(not(target_arch = "arm"), link_name = concat!("_U", env!("UNW_ARCH"), "_dwarf_search_unwind_table"))]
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

// A hard-linked ELF can have different .gnu_debuglink candidates at each path.
struct MissingDebugPath(*mut [u8]);

impl MissingDebugPath {
    fn new(path: &[u8]) -> Option<Self> {
        let data = mmap_pool::alloc_bytes(path.len())?;
        // SAFETY: data is a fresh writable mapping of exactly path.len() bytes.
        unsafe { data.copy_from_nonoverlapping(path.as_ptr(), path.len()) };
        Some(Self(ptr::slice_from_raw_parts_mut(data, path.len())))
    }

    fn matches(&self, path: &[u8]) -> bool {
        // SAFETY: the initialized mapping lives until this owner is dropped.
        unsafe { &*self.0 == path }
    }
}

impl Drop for MissingDebugPath {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns the alloc_bytes mapping.
        unsafe { mmap_pool::free_bytes(self.0.cast(), self.0.len()) }
    }
}

// Keep separate symbols with the identity-checked ELF, including while on loan.
struct Module {
    file: MappedElf,
    debug: Option<MappedElf>,
    missing: Option<MissingDebugPath>,
    index: FrameIndexCheck,
}

impl Module {
    fn load_debug(&mut self, pid: c_int, path: &[u8]) {
        #[cfg(target_pointer_width = "64")]
        use maps::open_remote_debuginfo as separate;
        #[cfg(target_pointer_width = "32")]
        use maps::open_remote_debuginfo32 as separate;
        if self.debug.is_none() && !self.missing.as_ref().is_some_and(|p| p.matches(path)) {
            #[cfg(target_pointer_width = "64")]
            let elf = self.file.elf();
            #[cfg(target_pointer_width = "32")]
            let elf = self.file.elf32();
            self.debug = elf.and_then(|elf| {
                separate(pid, path, &elf)
                    .or_else(|| maps::open_embedded_debuginfo(elf.gnu_debugdata()?).ok())
            });
            self.missing = if self.debug.is_none() {
                MissingDebugPath::new(path)
            } else {
                None
            };
        }
    }
}

impl From<MappedElf> for Module {
    fn from(file: MappedElf) -> Self {
        Self {
            file,
            debug: None,
            missing: None,
            index: FrameIndexCheck::default(),
        }
    }
}

// A debug-frame result may refer into our local ELF mapping until put_unwind_info.
// libunwind-ptrace(3) specifies a single user of each UPT handle at a time.
struct Loan {
    owner: *const UnwProcInfo,
    info: *mut c_void,
    format: c_int,
    gp: Word,
    image: Module,
    identity: Option<MapFileId>,
    next: *mut Loan,
}
pub(crate) struct Handle {
    pub(crate) pid: c_int,
    target: TargetHandle,
    loans: *mut Loan,
    cache: maps::RemoteImageCache<Module>,
    #[cfg(any(
        target_arch = "arm",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "loongarch64",
                target_arch = "s390x"
            )
        )
    ))]
    pub(crate) pc_write: Option<native::PcWrite>,
}

pub(crate) const INVALID: c_int = UnwindError::Invalid.to_c_return();
const NO_INFO: c_int = UnwindError::NoInfo.to_c_return();

// Additional data exports and sizes from the target linux-gnu libabigail baseline.
#[unsafe(no_mangle)]
pub static _UPT_reg_offset: [i32; native::OFFSETS.len()] = native::OFFSETS;
use reunwind_native_debug as _;

#[unsafe(no_mangle)]
pub extern "C" fn _UPT_create(pid: c_int) -> *mut c_void {
    let Some(h) = mmap_pool::alloc_zeroed::<Handle>() else {
        return ptr::null_mut();
    };
    // SAFETY: h is a fresh, aligned allocation for Handle.
    unsafe {
        h.write(Handle {
            pid,
            target: TargetHandle::default(),
            loans: ptr::null_mut(),
            cache: maps::RemoteImageCache::default(),
            #[cfg(any(
                target_arch = "arm",
                all(
                    target_os = "linux",
                    any(
                        target_arch = "x86_64",
                        target_arch = "x86",
                        target_arch = "loongarch64",
                        target_arch = "s390x"
                    )
                )
            ))]
            pc_write: None,
        })
    };
    h.cast()
}

// SAFETY: loan is detached from the handle and uniquely owned.
unsafe fn release(loan: *mut Loan) {
    // SAFETY: Drop unmaps the image before the node's storage is released.
    unsafe {
        ptr::drop_in_place(loan);
        mmap_pool::free_mapped(loan);
    }
}

// SAFETY: arg is null or an exclusively owned handle from _UPT_create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_destroy(arg: *mut c_void) {
    let h = arg.cast::<Handle>();
    if !h.is_null() {
        // SAFETY: No callback is active and h owns each linked node.
        unsafe {
            let mut loan = (*h).loans;
            while !loan.is_null() {
                let next = (*loan).next;
                release(loan);
                loan = next;
            }
            ptr::drop_in_place(h);
            mmap_pool::free_mapped(h);
        }
    }
}

// SAFETY: arg is a UPT handle and word points to an initialized input on
// write or writable output on read, per libunwind-ptrace.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_access_mem(
    _: UnwAddrSpacePtr,
    addr: Word,
    word: *mut Word,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if arg.is_null() || word.is_null() {
        return INVALID;
    }
    // SAFETY: arg identifies a live handle. The kernel checks the tracee address.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    if write != 0 {
        // SAFETY: The caller provided an initialized word.
        return if system::write_word(pid, addr, unsafe { word.read() }) {
            0
        } else {
            INVALID
        };
    }
    let Some(value) = system::read_word(pid, addr) else {
        return INVALID;
    };
    // SAFETY: The caller provided a writable word.
    unsafe { word.write(value) };
    0
}

// SAFETY: arg and word obey the libunwind-ptrace.h accessor contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_access_reg(
    space: UnwAddrSpacePtr,
    reg: i32,
    word: *mut Word,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if !arg.is_null() {
        // SAFETY: arg is a live handle and space is null or a live address space.
        unsafe { (*arg.cast::<Handle>()).target.claim(space) };
    }
    #[cfg(target_arch = "riscv64")]
    if reg == reunwind_ptrace_backend::riscv_vector::VLENB {
        // DEVIATION(riscv-companion-vlenb, RISC-V psABI, DWARF Register Numbers): Read the
        // vector length through the DWARF callback without adding a public
        // register or indexing the fixed register offset table.
        if arg.is_null() || word.is_null() {
            return INVALID;
        }
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        // SAFETY: arg is a live handle.
        let pid = unsafe { (*arg.cast::<Handle>()).pid };
        let Some(len) = system::read_vlenb(pid) else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: the caller provided a writable word on read.
        unsafe { word.write(len) };
        return 0;
    }
    // DEVIATION(x86-64-companion-extended, AMD64 psABI §3.6.2): Give our cursors the
    // tracee's opmask and APX registers under private numbers, read-only.
    #[cfg(target_arch = "x86_64")]
    if let Some(register) = ExtendedRegister::from_companion_number(reg) {
        if arg.is_null() || word.is_null() {
            return INVALID;
        }
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        // SAFETY: arg is a live handle.
        let pid = unsafe { (*arg.cast::<Handle>()).pid };
        let Some(value) = system::read_extended(pid, register) else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: the caller provided a writable word on read.
        unsafe { word.write(value) };
        return 0;
    }
    // SAFETY: the callback supplies one native word.
    unsafe { system::transfer(arg, reg, false, word.cast(), size_of::<Word>(), write) }
}

// SAFETY: arg and value obey the libunwind-ptrace.h accessor contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_access_fpreg(
    _: UnwAddrSpacePtr,
    reg: i32,
    value: *mut UnwFpreg,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: the callback supplies one native unw_fpreg_t.
    unsafe { system::transfer(arg, reg, true, value.cast(), size_of::<UnwFpreg>(), write) }
}

// SAFETY: arg identifies the stopped tracee when the target supports pointer authentication.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_ptrauth_insn_mask(_: UnwAddrSpacePtr, _arg: *mut c_void) -> Word {
    #[cfg(target_arch = "aarch64")]
    if !_arg.is_null() {
        // SAFETY: handle is live.
        let pid = unsafe { (*_arg.cast::<Handle>()).pid };
        if let Some(mask) = system::read_instruction_mask(pid) {
            return mask;
        }
    }
    0
}

// SAFETY: arg points to the tracee's handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_resume(
    _: UnwAddrSpacePtr,
    _: *mut UnwCursor,
    arg: *mut c_void,
) -> c_int {
    if arg.is_null() {
        return INVALID;
    }
    #[cfg(any(
        target_arch = "arm",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "loongarch64",
                target_arch = "s390x"
            )
        )
    ))]
    // SAFETY: arg is a live handle that no other call uses.
    if !unsafe { system::prepare_resume(&mut *arg.cast::<Handle>()) } {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: arg is a live handle.
    system::resume(unsafe { (*arg.cast::<Handle>()).pid })
}

// SAFETY: out is a writable word when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_get_dyn_info_list_addr(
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

// A 32-bit tracee can map a file at a 64-bit offset. The table discovery
// ABI takes unw_word_t, so reject offsets outside its addressable range.
fn mapping_words(m: &MapMatch) -> Option<(Word, Word)> {
    Some((
        Word::try_from(m.segbase).ok()?,
        Word::try_from(m.mapoff).ok()?,
    ))
}

// SAFETY: space and arg belong to the caller's live remote cursor.
unsafe fn with_image(
    space: UnwAddrSpacePtr,
    ip: Word,
    arg: *mut c_void,
    visit: impl FnOnce(
        &mut Module,
        MapMatch,
        &[u8],
        Option<unsafe extern "C" fn(UnwAddrSpacePtr, Word, *mut Word, c_int, *mut c_void) -> c_int>,
    ) -> (c_int, Option<*const UnwProcInfo>),
) -> c_int {
    if space.is_null() || arg.is_null() {
        return INVALID;
    }
    // SAFETY: Obtain the public callback table without relying on the address-space layout.
    let access = unsafe { get_accessors(space.cast()).cast::<UnwAccessors>().as_ref() }
        .and_then(|a| a.access_mem);
    // SAFETY: arg is a live UPT handle, also passed to the caller's memory accessor.
    let h = arg.cast::<Handle>();
    // SAFETY: h stays live across callbacks. Only the cache field is borrowed,
    // and its slot access completes before any reentrant memory callback.
    let (pid, cache) = unsafe { ((*h).pid, &(*h).cache) };
    let mut path = [0; PATH_MAX];
    // unw_create_addr_space(3): find_proc_info reports the end of the frame
    // chain with -UNW_ESTOPUNWIND, so no other image source may hide it.
    let stopped = Cell::new(false);
    let result = cache.image(pid, u64::from(ip), &mut path, |addr, dst| {
        let Some(read) = access else { return false };
        if stopped.get() {
            return false;
        }
        if core::ptr::fn_addr_eq(
            read,
            _UPT_access_mem as unsafe extern "C" fn(_, _, _, _, _) -> _,
        ) {
            // After a short read, the word accessor retries the range with its own fallback.
            if system::read_bytes(pid, addr, dst) {
                return true;
            }
        }
        // SAFETY: `read` is the live space's memory accessor accepting `space` and `arg`.
        unsafe {
            reunwind_cabi_common::companion::read_aligned_bytes(
                space, arg, read, addr, dst, &stopped,
            )
        }
    });
    if stopped.get() {
        return UnwindError::StopUnwind.to_c_return();
    }
    let (mut module, m, reusable) = match result {
        Ok(v) => v,
        Err(e) => return e.to_c_return(),
    };
    let (rc, loan_pi) = visit(&mut module, m, &path, access);
    let identity = reusable.then_some(m.file);
    if rc == 0
        && let Some(pi) = loan_pi
    {
        // SAFETY: successful discovery initialized the caller's procedure info.
        let pi = unsafe { &*pi };
        let Some(loan) = mmap_pool::alloc_zeroed::<Loan>() else {
            return UnwindError::NoMem.to_c_return();
        };
        // SAFETY: the fresh node takes ownership until a matching put or destroy.
        unsafe {
            loan.write(Loan {
                owner: pi,
                info: pi.unwind_info,
                format: pi.format,
                gp: pi.gp,
                image: module,
                identity,
                next: (*h).loans,
            });
            (*h).loans = loan;
        }
        return rc;
    }
    if let Some(id) = identity {
        cache.remember(id, module);
    }
    rc
}

// SAFETY: The caller supplies live C ABI pointers to space, pi and the UPT handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_find_proc_info(
    space: UnwAddrSpacePtr,
    ip: Word,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
) -> c_int {
    if pi.is_null() {
        return INVALID;
    }
    // SAFETY: all pointers belong to the same live C cursor for the call.
    unsafe {
        with_image(space, ip, arg, |module, m, path, access| {
            find_in_image(space, ip, pi, need, arg, module, &m, path, access)
        })
    }
}

// SAFETY: the lookup borrows a live mapped ELF and the caller's C cursor arguments.
#[allow(clippy::too_many_arguments)]
unsafe fn find_in_image(
    space: UnwAddrSpacePtr,
    ip: Word,
    pi: *mut UnwProcInfo,
    need: c_int,
    arg: *mut c_void,
    module: &mut Module,
    m: &MapMatch,
    path: &[u8],
    access_mem: Option<
        unsafe extern "C" fn(UnwAddrSpacePtr, Word, *mut Word, c_int, *mut c_void) -> c_int,
    >,
) -> (c_int, Option<*const UnwProcInfo>) {
    let Some((base, offset)) = mapping_words(m) else {
        return (NO_INFO, None);
    };
    let file = &module.file;
    // Skip `.debug_frame` section-header scans and decompression when `.eh_frame_hdr` covers `ip`.
    #[cfg(target_pointer_width = "64")]
    let mut tried_eh_hdr = false;
    #[cfg(target_pointer_width = "64")]
    if let Some(elf) = file.elf()
        && let Some(load_off) = elf.load_offset(base, offset, ip)
    {
        let (start_ip, end_ip) = elf.runtime_load_bounds(load_off).unwrap_or((base, base));
        let data_base = reunwind_cabi_common::dwarf::elf_data_base(&elf, load_off);
        if let Some(mut di_cache) = reunwind_cabi_common::dwarf::eh_frame_hdr_table(
            &elf,
            load_off,
            start_ip,
            end_ip,
            data_base.or_else(|| elf.pltgot()).unwrap_or(0),
        ) && di_cache.start_ip < di_cache.end_ip
        {
            tried_eh_hdr = true;
            // SAFETY: `di_cache` was populated from the live mapped ELF and `pi` is writable.
            let rc = unsafe {
                dwarf_search_unwind_table(space.cast(), ip, &mut di_cache, pi, need, arg)
            };
            let rc = if rc == INVALID
                && let Some(text) =
                    reunwind_os::local_dwarf::elf_pointer_bases(&elf, load_off).text_base
            {
                // SAFETY: Same live handle, target table and writable output as above.
                unsafe {
                    (*arg.cast::<Handle>())
                        .target
                        .text_frames
                        .retry(space, ip, &di_cache, pi, need, arg, text)
                }
            } else {
                rc
            };
            if rc != NO_INFO {
                return (rc, None);
            }
        }
    }
    // SAFETY: elf_dyn_info contains only integers, raw pointers and a C union.
    let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
    edi.ei = ElfImage {
        image: file.as_slice().as_ptr().cast_mut().cast(),
        size: file.as_slice().len(),
    };
    edi.di_cache.format = -1;
    edi.di_debug.format = -1;
    #[cfg(target_arch = "arm")]
    {
        edi.di_arm.format = -1;
    }
    // An empty name keeps the architecture library from opening a separate debug file. Only
    // this library knows the root of the stopped process.
    let name = c"".as_ptr();
    // SAFETY: file backs edi throughout both public architecture calls.
    if unsafe { dwarf_find_unwind_table(&mut edi, space.cast(), name, base, offset, ip) } < 0 {
        return (NO_INFO, None);
    }
    #[cfg(target_pointer_width = "64")]
    if tried_eh_hdr {
        edi.di_cache.format = -1;
    }
    // The exported ELF64 descriptor retains the link-time DT_PLTGOT.
    // Supply the relocated GOT for the companion's private lookup.
    #[cfg(target_pointer_width = "64")]
    let bases = if edi.di_cache.format >= 0 {
        file.elf().and_then(|elf| {
            let bias = elf.load_offset(base, offset, ip)?;
            Some(reunwind_os::local_dwarf::elf_pointer_bases(&elf, bias))
        })
    } else {
        None
    };
    #[cfg(target_pointer_width = "64")]
    if let Some(got) = bases.and_then(|b| b.data_base) {
        edi.di_cache.gp = got;
    }
    // Bound the last EHABI entry to this mapping. Rediscover the table on
    // every callback so a flushed address space cannot reuse an old segment.
    #[cfg(target_arch = "arm")]
    {
        edi.di_arm.start_ip = edi.di_arm.start_ip.max(base);
        edi.di_arm.end_ip = edi
            .di_arm
            .end_ip
            .min(m.end.min(u64::from(Word::MAX)) as Word);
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
        // SAFETY: table was just filled by this architecture library and pi is writable.
        let rc = unsafe { dwarf_search_unwind_table(space.cast(), ip, table, pi, need, arg) };
        #[cfg(target_pointer_width = "64")]
        let rc = if rc == INVALID
            && table.format != reunwind_core::UnwDynInfoFormat::Table as c_int
            && let Some(text) = bases.and_then(|b| b.text_base)
        {
            // SAFETY: Same live handle, target table and writable output as above.
            unsafe {
                (*arg.cast::<Handle>())
                    .target
                    .text_frames
                    .retry(space, ip, table, pi, need, arg, text)
            }
        } else {
            rc
        };
        if rc == NO_INFO {
            continue;
        }
        // A debug table can return either a borrowed FDE or a descriptor
        // referring into the image. Keep the image through put in both cases.
        let borrowed =
            rc == 0 && need != 0 && table.format == reunwind_core::UnwDynInfoFormat::Table as c_int;
        return (rc, borrowed.then_some(pi.cast_const()));
    }
    #[cfg(target_pointer_width = "64")]
    let main = module.file.elf();
    #[cfg(target_pointer_width = "32")]
    let main = module.file.elf32();
    if let Some(main) = main {
        let stopped = Cell::new(false);
        let read_aligned = |aligned: Word| -> Option<Word> {
            let read = access_mem?;
            if stopped.get() {
                return None;
            }
            let mut word = 0;
            // SAFETY: `arg` is the live handle, `aligned` is word-aligned, and `word` is writable.
            let rc = unsafe { read(space, aligned, &mut word, 0, arg) };
            if rc == 0 {
                Some(word)
            } else {
                if rc == UnwindError::StopUnwind.to_c_return() {
                    stopped.set(true);
                }
                None
            }
        };
        // libunwind-common.h requires word-aligned `access_mem` requests; reconstruct
        // unaligned indirect pointer targets from two aligned reads.
        let read_word = |addr: Word| -> Option<Word> {
            const WORD_BYTES: usize = size_of::<Word>();
            const MASK: Word = (WORD_BYTES - 1) as Word;
            let shift = (addr & MASK) as usize;
            if shift == 0 {
                return read_aligned(addr);
            }
            let low_addr = addr & !MASK;
            let high_addr = low_addr.checked_add(WORD_BYTES as Word)?;
            let low = read_aligned(low_addr)?.to_ne_bytes();
            let high = read_aligned(high_addr)?.to_ne_bytes();
            let mut out = [0u8; WORD_BYTES];
            let first = WORD_BYTES - shift;
            out[..first].copy_from_slice(&low[shift..]);
            out[first..].copy_from_slice(&high[..shift]);
            Some(Word::from_ne_bytes(out))
        };
        let found = module
            .index
            .find_unindexed(&main, base, offset, ip, need != 0, &read_word);
        if stopped.get() {
            return (UnwindError::StopUnwind.to_c_return(), None);
        }
        match found {
            Ok((info, _text)) => {
                // SAFETY: The callback's output is writable.
                unsafe { pi.write(info) };
                #[cfg(target_pointer_width = "64")]
                if let Some(text) = _text {
                    // SAFETY: The live handle owns the loan and pi is initialized.
                    let rc = unsafe {
                        (*arg.cast::<Handle>())
                            .target
                            .text_frames
                            .retain(&mut *pi, text)
                    };
                    return (rc, None);
                }
                return (0, None);
            }
            Err(UnwindError::NoInfo) => {}
            Err(error) => return (error.to_c_return(), None),
        }
    }
    // Resolve separate files only after the normal table misses. The
    // existing loan moves the entire module, including its debug mapping.
    //
    // SAFETY: with_image validated the handle for this callback.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    module.load_debug(pid, &path[..m.path_len]);
    #[cfg(target_pointer_width = "64")]
    let main = module.file.elf();
    #[cfg(target_pointer_width = "32")]
    let main = module.file.elf32();
    if let Some(debug) = module.debug.as_ref()
        && let Some(main) = main
        && let Some(mut table) =
            reunwind_cabi_common::dwarf::separate_frame_table(&main, debug, base, offset, ip)
    {
        // SAFETY: The loan keeps the frame bytes valid through put.
        let rc = unsafe { dwarf_search_unwind_table(space.cast(), ip, &mut table, pi, need, arg) };
        return (rc, (rc == 0 && need != 0).then_some(pi.cast_const()));
    }
    (NO_INFO, None)
}

// SAFETY: pi and arg refer to a result and handle from find_proc_info.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_put_unwind_info(
    _: UnwAddrSpacePtr,
    pi: *mut UnwProcInfo,
    arg: *mut c_void,
) {
    if pi.is_null() || arg.is_null() {
        return;
    }
    // SAFETY: Loans belong to this thread's handle. Unlink before freeing.
    unsafe {
        #[cfg(target_pointer_width = "64")]
        (*arg.cast::<Handle>()).target.text_frames.release(pi);
        let mut link = &raw mut (*arg.cast::<Handle>()).loans;
        // unw_create_addr_space(3) pairs callbacks using the original pip.
        // A bytewise copy cannot release memory still borrowed by its owner.
        while !(*link).is_null() {
            let node = *link;
            if ptr::eq((*node).owner, pi)
                && (*node).info == (*pi).unwind_info
                && (*node).format == (*pi).format
                && (*node).gp == (*pi).gp
            {
                break;
            }
            link = &raw mut (*node).next;
        }
        let node = *link;
        if node.is_null() {
            return;
        }
        *link = (*node).next;
        let loan = node.read();
        mmap_pool::free_mapped(node);
        if let Some(id) = loan.identity {
            (*arg.cast::<Handle>()).cache.remember(id, loan.image);
        }
    }
}

// SAFETY: buf and off are optional outputs as specified in unw_get_proc_name(3).
unsafe fn report(text: &[u8], delta: u64, buf: *mut c_char, len: usize, off: *mut Word) -> c_int {
    if !off.is_null() {
        let Ok(delta) = Word::try_from(delta) else {
            return INVALID;
        };
        // SAFETY: Non-null off is a writable output word.
        unsafe { off.write(delta) };
    }
    // SAFETY: buf holds len bytes if non-null.
    if unsafe { maps::write_cstr_buf(text, buf, len) } {
        0
    } else {
        UnwindError::NoMem.to_c_return()
    }
}

// SAFETY: The arguments obey libunwind-ptrace.h, including writable name and offset.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_get_proc_name(
    space: UnwAddrSpacePtr,
    ip: Word,
    buf: *mut c_char,
    len: usize,
    off: *mut Word,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: the handle and name outputs are live for this callback.
    unsafe {
        with_image(space, ip, arg, |file, m, path, _| {
            (
                name_in_image(
                    (*arg.cast::<Handle>()).pid,
                    ip,
                    file,
                    m,
                    path,
                    buf,
                    len,
                    off,
                ),
                None,
            )
        })
    }
}

// SAFETY: the C name outputs are writable, and the ELF is borrowed through lookup.
#[allow(clippy::too_many_arguments)]
unsafe fn name_in_image(
    pid: c_int,
    ip: Word,
    module: &mut Module,
    m: MapMatch,
    path: &[u8],
    buf: *mut c_char,
    len: usize,
    off: *mut Word,
) -> c_int {
    module.load_debug(pid, &path[..m.path_len]);
    #[cfg(target_pointer_width = "32")]
    let parse = MappedElf::elf32;
    #[cfg(target_pointer_width = "64")]
    let parse = MappedElf::elf;
    let Some(elf) = parse(&module.file) else {
        return NO_INFO;
    };
    let Some(bias) = mapping_words(&m).and_then(|(base, offset)| elf.load_offset(base, offset, ip))
    else {
        return NO_INFO;
    };
    let found = module
        .debug
        .as_ref()
        .and_then(parse)
        .and_then(|d| d.lookup_proc_name(ip, bias));
    let sym = if module.debug.as_ref().is_some_and(MappedElf::is_embedded) {
        maps::closer_symbol(elf.lookup_proc_name(ip, bias), found)
    } else {
        found.or_else(|| elf.lookup_proc_name(ip, bias))
    };
    let Some(sym) = sym else {
        return NO_INFO;
    };
    // SAFETY: Output buffers have the public callback's sizes.
    unsafe { report(sym.name, sym.offset, buf, len, off) }
}

// SAFETY: arg is a live handle, buf and off are writable outputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_get_elf_filename(
    _: UnwAddrSpacePtr,
    ip: Word,
    buf: *mut c_char,
    len: usize,
    off: *mut Word,
    arg: *mut c_void,
) -> c_int {
    if arg.is_null() {
        return INVALID;
    }
    let mut path = [0; PATH_MAX];
    // SAFETY: arg is a live UPT handle.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    if pid <= 0 {
        return UnwindError::Unspecified.to_c_return();
    }
    let Some(m) = maps::remote_mapping(pid, u64::from(ip), &mut path) else {
        return NO_INFO;
    };
    if m.path_len == 0 {
        return NO_INFO;
    }
    if m.path_truncated {
        return UnwindError::NoMem.to_c_return();
    }
    let Some(delta) = u64::from(ip)
        .checked_sub(m.segbase)
        .and_then(|n| n.checked_add(m.mapoff))
    else {
        return INVALID;
    };
    // SAFETY: The caller provides writable name and offset storage.
    unsafe { report(&path[..m.path_len], delta, buf, len, off) }
}

// Writable public callback table (libunwind-ptrace.h).
#[unsafe(no_mangle)]
pub static mut _UPT_accessors: UnwAccessors = UnwAccessors {
    find_proc_info: Some(_UPT_find_proc_info),
    put_unwind_info: Some(_UPT_put_unwind_info),
    get_dyn_info_list_addr: Some(_UPT_get_dyn_info_list_addr),
    access_mem: Some(_UPT_access_mem),
    access_reg: Some(_UPT_access_reg),
    access_fpreg: Some(_UPT_access_fpreg),
    resume: Some(_UPT_resume),
    get_proc_name: Some(_UPT_get_proc_name),
    get_elf_filename: Some(_UPT_get_elf_filename),
    get_proc_ip_range: None,
    ptrauth_insn_mask: Some(_UPT_ptrauth_insn_mask),
};
