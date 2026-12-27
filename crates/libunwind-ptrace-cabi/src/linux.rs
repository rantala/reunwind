// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Native Linux companion ABI (libunwind-ptrace.h). An address space is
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
use reunwind_os_linux::{
    maps::{self, MapFileId, MapMatch, MappedElf, PATH_MAX},
    mmap_pool,
};
use reunwind_ptrace_backend::{Register, native};

// Ptrace requests, `struct iovec` and errno access come from `libc`
// (Linux UAPI linux/ptrace.h, POSIX.1-2017 `<sys/uio.h>`).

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
struct Handle {
    pid: c_int,
    target: TargetHandle,
    loans: *mut Loan,
    cache: maps::RemoteImageCache<Module>,
    #[cfg(target_arch = "arm")]
    pc_write: Option<native::PcWrite>,
}

const INVALID: c_int = UnwindError::Invalid.to_c_return();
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
            #[cfg(target_arch = "arm")]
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
        // SAFETY: ptrace(2) POKEDATA takes the initialized word by value.
        return if unsafe { libc::ptrace(libc::PTRACE_POKEDATA as _, pid, addr, word.read()) } == 0 {
            0
        } else {
            INVALID
        };
    }
    let mut value: Word = 0;
    let local = libc::iovec {
        iov_base: (&raw mut value).cast(),
        iov_len: size_of::<Word>(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: local.iov_len,
    };
    // SAFETY: The local iovec owns one writable word. No partial read escapes.
    if unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) } != local.iov_len as isize {
        // SAFETY: errno is thread-local. PEEKDATA can return -1 for a successful all-ones word.
        unsafe {
            *libc::__errno_location() = 0;
            let data = libc::ptrace(libc::PTRACE_PEEKDATA as _, pid, addr, 0usize);
            if data == -1 && *libc::__errno_location() != 0 {
                return INVALID;
            }
            value = data as Word;
        }
    }
    // SAFETY: The caller provided a writable word.
    unsafe { word.write(value) };
    0
}

/// Read VG from the active SVE or streaming SVE header.
#[cfg(target_arch = "aarch64")]
fn read_vector_granules(pid: c_int) -> Option<u64> {
    use reunwind_core::ByteOrder;
    use reunwind_ptrace_backend::sve;

    // Linux UAPI linux/elf.h.
    const NT_ARM_SVE: usize = 0x405;
    const NT_ARM_SSVE: usize = 0x40b;
    let mut sve = [0u8; 16];
    let mut ssve = [0u8; 16];
    let read = |note: usize, buf: &mut [u8]| {
        let mut io = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: io describes the header buffer. EINVAL means the feature is absent.
        let ok = unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, pid, note, &raw mut io) };
        ok == 0 && io.iov_len == buf.len()
    };
    sve::vector_granules(
        ByteOrder::NATIVE,
        if read(NT_ARM_SVE, &mut sve) {
            &sve
        } else {
            &[]
        },
        if read(NT_ARM_SSVE, &mut ssve) {
            &ssve
        } else {
            &[]
        },
    )
}

/// Linux arm64 sve.rst §7. A fixed NT_PRFPREG write can discard extended
/// state. Probe streaming mode first and write only the active regset.
#[cfg(target_arch = "aarch64")]
fn write_sve(
    pid: c_int,
    slot: &reunwind_ptrace_backend::Slot,
    value: &[u8],
) -> Result<bool, UnwindError> {
    use reunwind_ptrace_backend::sve;

    // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Update
    // V registers, FPSR and FPCR in the active SVE or streaming SVE state. The pinned
    // ptrace library rejects V writes with `-UNW_EBADREG` and reports success for
    // FPSR and FPCR without changing those fields.
    // Why: Upstream introduced AArch64 regset access in commit 0314ff85. A fixed
    // FPSIMD write can discard extended state (Linux arm64 sve.rst §7). Updating
    // the full active regset preserves upper lanes, predicates and FFR.

    // Linux UAPI linux/elf.h note types.
    const NT_ARM_SSVE: usize = 0x40b;
    const NT_ARM_SVE: usize = 0x405;
    let mut bytes = [0; sve::CAPACITY];
    for note in [NT_ARM_SSVE, NT_ARM_SVE] {
        let mut io = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: io covers writable storage. errno is local to this thread.
        if unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, pid, note, &raw mut io) } != 0 {
            // SAFETY: inspect errno immediately after the failed syscall.
            if unsafe { *libc::__errno_location() } == libc::EINVAL {
                // Linux ptrace_regset and arm64 sve_get/ssve_get report an
                // unsupported note or unavailable CPU feature with EINVAL.
                continue;
            }
            return Err(UnwindError::BadReg);
        }
        let data = bytes.get_mut(..io.iov_len).ok_or(UnwindError::BadReg)?;
        if let Some(size) = sve::update(data, note == NT_ARM_SSVE, slot, value)? {
            io.iov_len = size;
            // SAFETY: the complete validated regset remains in bytes.
            if unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, pid, note, &raw mut io) } != 0 {
                return Err(UnwindError::BadReg);
            }
            return Ok(true);
        }
    }
    Ok(false)
}

// SAFETY: arg is a live handle. Value has capacity bytes, initialized on write.
unsafe fn transfer(
    arg: *mut c_void,
    reg: i32,
    fp: bool,
    value: *mut u8,
    capacity: usize,
    write: c_int,
) -> c_int {
    if value.is_null() || arg.is_null() {
        return INVALID;
    }
    let bad = UnwindError::BadReg.to_c_return();
    // libunwind-aarch64.h: UNW_AARCH64_VG is DWARF register 46. AAPCS64 defines
    // it as the number of 64-bit granules, which is the SVE vector length in
    // bytes divided by eight. It is not a slot in NT_PRSTATUS.
    #[cfg(target_arch = "aarch64")]
    if !fp && reg == 46 {
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if capacity < size_of::<u64>() {
            return bad;
        }
        // SAFETY: arg is a live handle, checked above.
        let pid = unsafe { (*arg.cast::<Handle>()).pid };
        let Some(granules) = read_vector_granules(pid) else {
            return bad;
        };
        // SAFETY: value has capacity bytes and the granule count fits in one word.
        unsafe {
            ptr::write_bytes(value, 0, capacity);
            ptr::copy_nonoverlapping(granules.to_ne_bytes().as_ptr(), value, size_of::<u64>());
        }
        return 0;
    }
    let slot = match native::register(reg, fp) {
        Some(Register::Slot(slot)) => slot,
        #[cfg(any(target_arch = "riscv64", target_arch = "loongarch64"))]
        Some(Register::Zero) => {
            if write != 0 {
                return UnwindError::ReadOnlyReg.to_c_return();
            }
            // SAFETY: value has capacity writable bytes for the architectural zero.
            unsafe { ptr::write_bytes(value, 0, capacity) };
            return 0;
        }
        None => return bad,
    };
    let Some(offset) = slot.value_offset(reunwind_core::ByteOrder::NATIVE, capacity) else {
        return bad;
    };
    // FP unions always begin at byte zero. Narrow integer controls
    // occupy the least significant bytes of unw_word_t on either endian.
    // SAFETY: value_offset checked that the complete field fits.
    let payload = unsafe { value.add(if fp { 0 } else { offset }) };
    // Largest supported fixed regset is AArch64 user_fpsimd_state (528 bytes).
    let mut bytes = [0u8; 528];
    let mut io = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: arg is live and io describes writable storage.
    let pid = unsafe { (*arg.cast::<Handle>()).pid };
    #[cfg(target_arch = "aarch64")]
    if write != 0 && slot.note == reunwind_ptrace_backend::NT_PRFPREG {
        // SAFETY: the initialized input covers slot.size bytes as checked above.
        let input = unsafe { core::slice::from_raw_parts(payload, slot.size) };
        // DEVIATION(aarch64-ptrace-sve-writes, unw_create_addr_space man page): Prefer the active
        // scalable regset over a fixed FPSIMD write.
        match write_sve(pid, &slot, input) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(_) => return bad,
        }
    }
    let mut fetch = |note: usize| {
        io.iov_len = bytes.len();
        // SAFETY: io describes writable storage. Linux reports the copied length.
        unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, pid, note, &raw mut io) == 0 }
    };
    #[cfg(target_arch = "x86")]
    // Linux arch/x86/kernel/fpu/regset.c: the compat NT_PRFPREG view
    // drops the opcode on read and rebuilds it from fcs on write.
    // Fall back to the packed layout only when FXSAVE is unavailable.
    let extended = if slot.note == reunwind_ptrace_backend::NT_PRFPREG && write != 0 {
        native::fxsave(reg)
    } else {
        None
    };
    #[cfg(not(target_arch = "x86"))]
    let extended: Option<reunwind_ptrace_backend::Slot> = None;
    let slot = match extended {
        Some(extended) if fetch(extended.note) => extended,
        // Linux ptrace_regset and xfpregs_get report an unknown note with EINVAL and
        // a CPU without FXSR with ENODEV. The legacy write would clear FOP after any
        // other failure.
        Some(_)
            if !matches!(
                // SAFETY: inspect errno immediately after the failed syscall.
                unsafe { *libc::__errno_location() },
                libc::EINVAL | libc::ENODEV
            ) =>
        {
            return bad;
        }
        _ if fetch(slot.note) => slot,
        _ => return bad,
    };
    // Linux ptrace(2), PTRACE_GETREGSET: check the returned length on
    // every access. An exec can change the ABI without changing the PID.
    if slot.note == reunwind_ptrace_backend::NT_PRSTATUS && io.iov_len != native::GREG_SIZE {
        return bad;
    }
    // A fixed FPSIMD write must retain all the other registers, too.
    #[cfg(target_arch = "aarch64")]
    if write != 0 && slot.note == reunwind_ptrace_backend::NT_PRFPREG && io.iov_len != bytes.len() {
        return bad;
    }
    // An x86-64 tracee returns its FXSAVE image for NT_PRFPREG.
    #[cfg(target_arch = "x86")]
    if slot.note == reunwind_ptrace_backend::NT_PRFPREG && io.iov_len != native::FPREG_SIZE {
        return bad;
    }
    // DEVIATION(x86-companion-xmm, unw_create_addr_space man page): Preserve
    // adjacent XMM state. Linux arch/x86/kernel/fpu/regset.c xfpregs_set
    // requires the complete fxregs_state for PTRACE_SETREGSET.
    #[cfg(target_arch = "x86")]
    if write != 0 && slot.note == native::NT_PRXFPREG as usize && io.iov_len != native::FXSAVE_SIZE
    {
        return bad;
    }
    let Some(field) = bytes
        .get_mut(..io.iov_len)
        .and_then(|b| b.get_mut(slot.offset..slot.offset + slot.size))
    else {
        return bad;
    };
    if write == 0 {
        // SAFETY: the caller provided capacity bytes. Zero-extend short registers.
        unsafe {
            ptr::write_bytes(value, 0, capacity);
            ptr::copy_nonoverlapping(field.as_ptr(), payload, field.len());
        }
        return 0;
    }
    // Linux UAPI asm/sigcontext.h, _fpstate_32. An i386 signal
    // restore can pass a whole word for a 16-bit x87 control field.
    // Only the low half is register state. FTW is converted below.
    // SAFETY: the C accessor supplies at least slot.size initialized bytes.
    let input = unsafe { core::slice::from_raw_parts(payload, field.len()) };
    #[cfg(target_arch = "x86")]
    // DEVIATION(x86-fp-controls, unw_create_addr_space man page): Write
    // through FXSAVE, letting Linux xfpregs_set validate mxcsr_feature_mask.
    // Why: The pin (commit 7980a47f) lacks mappings for the x87 control fields and MXCSR.
    let tag;
    #[cfg(target_arch = "x86")]
    let input = match reg {
        // Linux regset.c: compat FCS and FDS are synthesized selectors,
        // not independent writable fields. Permit an unchanged restore.
        23 | 26 => {
            return if field == input {
                0
            } else {
                UnwindError::ReadOnlyReg.to_c_return()
            };
        }
        21 if slot.note == native::NT_PRXFPREG as usize => {
            // SAFETY: FTW is an integer accessor with a full input word.
            tag = [native::abridged_tag(unsafe {
                value.cast::<u16>().read_unaligned()
            })];
            &tag[..]
        }
        _ => input,
    };
    #[cfg(target_arch = "arm")]
    let old_pc = (!fp && reg == native::PC).then(|| [field[0], field[1], field[2], field[3]]);
    field.copy_from_slice(input);
    // SAFETY: io retains the length reported by GETREGSET.
    if unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, pid, slot.note, &raw mut io) } == 0 {
        #[cfg(target_arch = "arm")]
        if let Some(old) = old_pc {
            // SAFETY: value holds the word that was just written, and arg is live.
            unsafe {
                let write = &mut (*arg.cast::<Handle>()).pc_write;
                *write = Some(native::PcWrite {
                    original: write.map_or(u32::from_ne_bytes(old), |write| write.original),
                    written: value.cast::<u32>().read_unaligned(),
                });
            }
        }
        0
    } else {
        bad
    }
}

/// Read an opmask or APX register from the tracee's XSAVE regset.
#[cfg(target_arch = "x86_64")]
fn read_extended(pid: c_int, register: ExtendedRegister) -> Option<u64> {
    use core::arch::x86_64::__cpuid_count;
    use reunwind_ptrace_backend::xsave::{Component, NT_X86_XSTATE};

    const XSAVE_LEAF: u32 = 0xd;
    let (number, index) = register.xsave_slot();
    // Intel SDM Vol. 1 §13.2: sub-leaf i of leaf 0DH gives the size and the standard-format
    // offset of component i, or zeros. The tracee runs on this machine.
    #[allow(unused_unsafe)] // The intrinsic is unsafe in Rust 1.88 and safe in newer releases.
    // SAFETY: Every x86-64 processor has CPUID.
    let component = unsafe {
        if __cpuid_count(0, 0).eax < XSAVE_LEAF {
            return None;
        }
        let leaf = __cpuid_count(XSAVE_LEAF, number);
        Component {
            number,
            offset: leaf.ebx as usize,
            size: leaf.eax as usize,
        }
    };
    // Ask only for the state up to the component. The 8 KiB of AMX tiles come later.
    let mut state = [0u8; 4096];
    let state = state.get_mut(..component.end()?)?;
    let mut io = libc::iovec {
        iov_base: state.as_mut_ptr().cast(),
        iov_len: state.len(),
    };
    // SAFETY: PTRACE_GETREGSET writes at most iov_len bytes and stores their number there.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET as _,
            pid,
            NT_X86_XSTATE as usize,
            &raw mut io,
        )
    };
    if rc != 0 {
        return None;
    }
    component.read(
        reunwind_core::ByteOrder::NATIVE,
        state.get(..io.iov_len)?,
        index,
    )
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
        use reunwind_ptrace_backend::riscv_vector::{HEADER_SIZE, NT_RISCV_VECTOR, vlenb};

        // DEVIATION(riscv-companion-vlenb, RISC-V psABI §11): Read the
        // vector length through the DWARF callback without adding a public
        // register or indexing the fixed register offset table.
        if arg.is_null() || word.is_null() {
            return INVALID;
        }
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        let mut header = [0u8; HEADER_SIZE];
        let mut io = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: header.len(),
        };
        // SAFETY: arg is a live handle. PTRACE_GETREGSET writes at most
        // the requested prefix and returns the actual size in iov_len.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET as _,
                (*arg.cast::<Handle>()).pid,
                NT_RISCV_VECTOR as usize,
                &raw mut io,
            )
        };
        if rc != 0 || io.iov_len != header.len() {
            return UnwindError::BadReg.to_c_return();
        }
        let Some(len) = vlenb(reunwind_core::ByteOrder::NATIVE, &header) else {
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
        let Some(value) = read_extended(pid, register) else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: the caller provided a writable word on read.
        unsafe { word.write(value) };
        return 0;
    }
    // SAFETY: the callback supplies one native word.
    unsafe { transfer(arg, reg, false, word.cast(), size_of::<Word>(), write) }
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
    unsafe { transfer(arg, reg, true, value.cast(), size_of::<UnwFpreg>(), write) }
}

// SAFETY: arg identifies the stopped tracee when the target supports pointer authentication.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _UPT_ptrauth_insn_mask(_: UnwAddrSpacePtr, _arg: *mut c_void) -> Word {
    #[cfg(target_arch = "aarch64")]
    if !_arg.is_null() {
        // Linux arm64 pointer-authentication.rst: NT_ARM_PAC_MASK returns data_mask then insn_mask.
        let mut masks = [0u64; 2];
        let mut io = libc::iovec {
            iov_base: masks.as_mut_ptr().cast(),
            iov_len: size_of_val(&masks),
        };
        // SAFETY: handle is live and io describes both masks.
        if unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET as _,
                (*_arg.cast::<Handle>()).pid,
                0x406usize,
                &raw mut io,
            )
        } == 0
            && io.iov_len == size_of_val(&masks)
        {
            return masks[1];
        }
    }
    0
}

// DEVIATION(arm-ptrace-instruction-set, AAPCS32 §6.3): Continue in the instruction set that bit 0
// of the written PC selects, as an interworking return does.
// Why: The pin leaves CPSR.T alone, so Thumb code runs as Arm code or the reverse
// (commit 7980a47f).
#[cfg(target_arch = "arm")]
fn select_instruction_set(handle: &mut Handle) -> bool {
    let Some(write) = handle.pc_write.take() else {
        return true;
    };
    let mut registers = [0u32; native::GREG_SIZE / 4];
    let mut io = libc::iovec {
        iov_base: registers.as_mut_ptr().cast(),
        iov_len: native::GREG_SIZE,
    };
    let note = reunwind_ptrace_backend::NT_PRSTATUS;
    // SAFETY: io describes the writable registers.
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGSET as _, handle.pid, note, &raw mut io) };
    if rc != 0 || io.iov_len != native::GREG_SIZE {
        return false;
    }
    if !write.select_instruction_set(&mut registers) {
        return true;
    }
    // SAFETY: io describes the initialized registers.
    unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, handle.pid, note, &raw mut io) == 0 }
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
    #[cfg(target_arch = "arm")]
    // SAFETY: arg is a live handle that no other call uses.
    if !unsafe { select_instruction_set(&mut *arg.cast::<Handle>()) } {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: ptrace(2) PTRACE_CONT uses no buffer and delivers no signal here.
    unsafe {
        libc::ptrace(
            libc::PTRACE_CONT as _,
            (*arg.cast::<Handle>()).pid,
            0usize,
            0usize,
        ) as c_int
    }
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
    visit: impl FnOnce(&mut Module, MapMatch, &[u8]) -> (c_int, Option<*const UnwProcInfo>),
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
            let local = libc::iovec {
                iov_base: dst.as_mut_ptr().cast(),
                iov_len: dst.len(),
            };
            let remote = libc::iovec {
                iov_base: addr as *mut c_void,
                iov_len: dst.len(),
            };
            // SAFETY: the kernel fills at most dst.len() bytes. After a short
            // read the word accessor retries the range and retains PEEKDATA fallback.
            if unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) }
                == dst.len() as isize
            {
                return true;
            }
        }
        for (i, chunk) in dst.chunks_mut(size_of::<Word>()).enumerate() {
            let mut word = 0;
            let Some(at) = addr
                .checked_add((i * size_of::<Word>()) as u64)
                .and_then(|at| Word::try_from(at).ok())
            else {
                return false;
            };
            // SAFETY: word is writable and the callback accepts this handle.
            let rc = unsafe { read(space, at, &mut word, 0, arg) };
            if rc != 0 {
                stopped.set(rc == UnwindError::StopUnwind.to_c_return());
                return false;
            }
            chunk.copy_from_slice(&word.to_ne_bytes()[..chunk.len()]);
        }
        true
    });
    if stopped.get() {
        return UnwindError::StopUnwind.to_c_return();
    }
    let (mut module, m, reusable) = match result {
        Ok(v) => v,
        Err(e) => return e.to_c_return(),
    };
    let (rc, loan_pi) = visit(&mut module, m, &path);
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
        with_image(space, ip, arg, |module, m, path| {
            find_in_image(space, ip, pi, need, arg, module, &m, path)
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
) -> (c_int, Option<*const UnwProcInfo>) {
    let Some((base, offset)) = mapping_words(m) else {
        return (NO_INFO, None);
    };
    // SAFETY: elf_dyn_info contains only integers, raw pointers and a C union.
    let mut edi: UnwElfDynInfo = unsafe { core::mem::zeroed() };
    let file = &module.file;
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
        let read_word = |addr| {
            let mut word = 0;
            // SAFETY: arg is the live handle and word is writable.
            (unsafe { _UPT_access_mem(space, addr, &mut word, 0, arg) } == 0).then_some(word)
        };
        match module
            .index
            .find_unindexed(&main, base, offset, ip, need != 0, &read_word)
        {
            Ok(info) => {
                // SAFETY: The callback's output is writable.
                unsafe { pi.write(info) };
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
        with_image(space, ip, arg, |file, m, path| {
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
