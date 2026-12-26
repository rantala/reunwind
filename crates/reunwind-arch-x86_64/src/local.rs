// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Local x86-64 Linux unwinding (`getcontext`, `setcontext`, `resume`, `init_local`,
//! `unw_backtrace`, dynamic JIT registry, and local accessors).

use core::ffi::{c_char, c_int, c_void};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{Ordering, fence};

use reunwind_cabi_common::addr_space::AccessorMemory;
use reunwind_core::{
    UnwDynInfoFormat, UnwDynOperation, UnwDynRegionInfo, UnwInitLocal2Flags, UnwRegnum, UnwindError,
};
use reunwind_dwarf::{PointerBases, TableFormat, parse_fde, search_remote_unwind_table};
use reunwind_os_linux::local_dwarf::with_proc_name;
use reunwind_os_linux::maps::write_cstr_buf;
use reunwind_os_linux::{mem_validate, phdr};

use crate::abi::{
    UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwDynInfo, UnwDynInfoList, UnwFpreg, UnwProcInfo,
    UnwTdepProcInfo, UnwWord,
};
use crate::regs::X86_64Regnum;
use crate::remote::{
    self, DWARF_TO_LINUX_GREG, LINUX_UCONTEXT_GREGS_OFFSET, LINUX_UCONTEXT_SIGMASK_OFFSET,
};

/// Size sufficient to hold Linux x86-64 `ucontext_t` (glibc `sizeof(ucontext_t) == 968`,
/// musl `sizeof(ucontext_t) == 968`; rounded up to 1024 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct LocalUcontextBuf([u8; 1024]);

impl LocalUcontextBuf {
    /// Zero-initialized `ucontext_t`-compatible storage.
    pub const fn zeroed() -> Self {
        Self([0u8; 1024])
    }

    /// Mutable opaque pointer suitable for `getcontext_x86_64` / `init_local`.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast::<c_void>()
    }
}

/// Compact context through the Linux mcontext fpregs pointer for local_resume.
#[repr(C, align(16))]
struct ResumeUcontextBuf([u8; RESUME_BYTES]);
const RESUME_BYTES: usize = LINUX_UCONTEXT_FPREGS_OFFSET as usize + 8;

use reunwind_cabi_common::registry::{self, DynListState};
pub use reunwind_cabi_common::registry::{dyn_cancel, dyn_info_list_addr, dyn_register};

/// Resolve `_U_dyn_info_list_addr` through a weak undefined reference, returning `None` when no
/// loaded object defines it.
///
/// `libunwind-x86_64.so.11` does not define the dynamic registration API: `_U_dyn_register(3)`
/// and `_U_dyn_cancel(3)` live in `libunwind.so.11`, so the generic library must read the list
/// that `libunwind.so.11` owns. The upstream ABI baseline
/// (`src/abi/x86_64/linux-gnu/libunwind-x86_64.abi`) records `_U_dyn_info_list_addr` as a weak
/// undefined symbol of the generic library for this purpose. A weak reference keeps both static
/// archives linkable on their own, because it never pulls an archive member in (System V gABI,
/// "Symbol Table", `STB_WEAK`).
///
/// `#[inline(never)]` keeps the `.weak` directive in this crate's object: in the object that
/// defines `_U_dyn_info_list_addr` it would turn the exported definition weak.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn weak_dyn_info_list_addr_fn() -> Option<unsafe extern "C" fn() -> UnwWord> {
    let addr: usize;
    // SAFETY: Loads the GOT slot of `_U_dyn_info_list_addr` (`name@GOTPCREL`, AMD64 psABI v1.0
    // §3.5.2), which holds zero when the weak symbol stays unresolved (System V gABI, "Symbol
    // Table": "Unresolved weak symbols have a zero value"). No other memory is touched.
    unsafe {
        core::arch::asm!(
            ".weak _U_dyn_info_list_addr",
            ".type _U_dyn_info_list_addr, @function",
            "mov {addr}, qword ptr [rip + _U_dyn_info_list_addr@GOTPCREL]",
            addr = out(reg) addr,
            options(nostack, preserves_flags, pure, readonly),
        );
    }
    if addr == 0 {
        return None;
    }
    // SAFETY: A non-zero slot holds the address of a function with the
    // `unw_word_t _U_dyn_info_list_addr (void)` signature from `libunwind-dynamic.h`.
    Some(unsafe { core::mem::transmute::<usize, unsafe extern "C" fn() -> UnwWord>(addr) })
}

#[cfg(not(target_arch = "x86_64"))]
fn weak_dyn_info_list_addr_fn() -> Option<unsafe extern "C" fn() -> UnwWord> {
    None
}

/// The process-wide dynamic unwind info list: the one `_U_dyn_info_list_addr` names, or this
/// library's own list when nothing defines that symbol.
///
/// The fallback matters for static linking: `libunwind-x86_64.a` and `libunwind.a` share this
/// crate's archive members, so their registration API and lookups use the same `DYN_INFO_LIST`
/// even when no member defining `_U_dyn_info_list_addr` was linked in.
fn process_dyn_info_list() -> *const UnwDynInfoList {
    let own = dyn_info_list_addr() as usize as *const UnwDynInfoList;
    let Some(list_addr_fn) = weak_dyn_info_list_addr_fn() else {
        return own;
    };
    // SAFETY: Calls the `_U_dyn_info_list_addr` that the dynamic linker bound, which takes no
    // arguments and returns the list address.
    let addr = unsafe { list_addr_fn() };
    if addr == 0 {
        own
    } else {
        addr as usize as *const UnwDynInfoList
    }
}

/// State of the process-wide dynamic unwind info list.
///
/// This library publishes its generation atomically. For a list supplied by a
/// different DSO, copy the header through the kernel as in the external list walk.
pub(crate) fn dyn_list_state() -> DynListState {
    let list = process_dyn_info_list();
    if list as usize as u64 == dyn_info_list_addr() {
        return DynListState::own();
    }
    let mut bytes = [0u8; size_of::<UnwDynInfoList>()];
    if !mem_validate::read(list as usize as u64, &mut bytes) {
        // No lookup can use a list that cannot be read.
        return DynListState::new(0, 0, 0);
    }
    // SAFETY: `bytes` holds an initialized copy of the `#[repr(C)]` header, whose integers and
    // raw pointer are valid for any bit pattern.
    let header = unsafe { bytes.as_ptr().cast::<UnwDynInfoList>().read_unaligned() };
    DynListState::new(
        header.version,
        header.generation,
        header.first.addr() as u64,
    )
}

/// Attempts at a lookup before giving up while other threads keep changing the list.
const DYN_LOOKUP_ATTEMPTS: usize = 3;

/// Copy the `unw_dyn_info_t` at `addr` with [`mem_validate::read`], which fails instead of
/// faulting when an entry was unregistered and its memory released.
fn read_dyn_entry(addr: u64) -> Option<UnwDynInfo> {
    let mut bytes = [0u8; size_of::<UnwDynInfo>()];
    if !mem_validate::read(addr, &mut bytes) {
        return None;
    }
    // SAFETY: `bytes` holds `size_of::<UnwDynInfo>()` initialized bytes, and every field of the
    // `#[repr(C)]` `unw_dyn_info_t` (integers, raw pointers, and a union of structs of those) is
    // valid for any bit pattern. `read_unaligned` does not require the array to be aligned.
    Some(unsafe { bytes.as_ptr().cast::<UnwDynInfo>().read_unaligned() })
}

/// Walk the list at `list`, returning a copy of the first entry covering `ip` and its address.
///
/// All reads go through the kernel because the owner may cancel an entry concurrently.
fn walk_dyn_list(
    list: *const UnwDynInfoList,
    ip: UnwWord,
) -> Option<(UnwDynInfo, *mut UnwDynInfo)> {
    let first_addr = (list as usize as u64).checked_add(offset_of!(UnwDynInfoList, first) as u64)?;
    let mut cur = mem_validate::read_u64(first_addr)? as usize as *mut UnwDynInfo;
    let mut walk = registry::DynListWalk::default();
    while walk.visit(cur.addr() as u64) {
        let entry = read_dyn_entry(cur as usize as u64)?;
        if ip >= entry.start_ip && ip < entry.end_ip {
            return Some((entry, cur));
        }
        cur = entry.next;
    }
    None
}

/// A copy of the registration covering `ip`, with the list state to check it against.
pub(crate) struct DynEntry {
    info: UnwDynInfo,
    node: *mut UnwDynInfo,
    ip: UnwWord,
    list: *const UnwDynInfoList,
    version: u32,
    generation: u32,
}

impl DynEntry {
    /// Whether the registration was still linked after every read made through it so far.
    ///
    /// Our version-1 writer changes the generation on both sides of an update, so an unchanged
    /// value suffices. libunwind's writer (version 0) advances it once, before it changes a
    /// link. A walk between those steps sees the new generation and the cancelled entry, so
    /// look for the entry again, then check for an intervening registration that reused it.
    pub(crate) fn is_current(&self) -> bool {
        fence(Ordering::Acquire);
        if self.list as usize as u64 == dyn_info_list_addr() {
            return registry::generation() == self.generation;
        }
        let linked = self.version == 1
            || walk_dyn_list(self.list, self.ip).is_some_and(|(_, node)| node == self.node);
        fence(Ordering::Acquire);
        linked
            && mem_validate::read_u32(external_generation_addr(self.list)) == Some(self.generation)
    }
}

/// Find the registered entry covering `ip` in the process-wide list (async-signal-safe).
///
/// This library's own list is walked under a non-blocking try-lock. A list owned by
/// `libunwind.so.11` is reached through `_U_dyn_info_list_addr`, whose lock is private to that
/// library, so it is walked without a lock: every read is validated, and the result is discarded
/// when the list's `generation` counter changed during the walk. Only this library's
/// version-1 writer protocol (see the registry writer) also marks an update in
/// progress with an odd generation.
fn find_dyn_entry(ip: UnwWord) -> Option<DynEntry> {
    let list = process_dyn_info_list();
    if list as usize as u64 == dyn_info_list_addr() {
        // The reader lock excludes the writer, so the generation belongs to this walk.
        return registry::with_entry(ip, |di| DynEntry {
            info: *di,
            node: core::ptr::from_ref(di).cast_mut(),
            ip,
            list,
            version: 1,
            generation: registry::generation(),
        })
        .ok()
        .flatten();
    }
    find_external_entry(list, ip)
}

/// Address of the `generation` field of the list at `list`.
fn external_generation_addr(list: *const UnwDynInfoList) -> u64 {
    (list as usize as u64).wrapping_add(offset_of!(UnwDynInfoList, generation) as u64)
}

/// Walk another library's list.
fn find_external_entry(list: *const UnwDynInfoList, ip: UnwWord) -> Option<DynEntry> {
    // `version` and `generation` are the first two `uint32_t` members of
    // `unw_dyn_info_list_t` (`libunwind-dynamic.h`). libunwind's writer
    // publishes version 0 (its list is zero-initialized) and advances
    // `generation` by one per completed register/cancel, so a stable
    // odd generation still names a complete list there. Only this
    // library's version-1 writer (crates/reunwind-cabi-common/src/registry.rs)
    // keeps `generation` odd while an update is in progress, so parity
    // can only reject a walk of a version-1 list; every list is still
    // rejected when its generation changes during the walk.
    let list_addr = list as usize as u64;
    let version_addr = list_addr.wrapping_add(offset_of!(UnwDynInfoList, version) as u64);
    let generation_addr = external_generation_addr(list);
    let read_generation = || mem_validate::read_u32(generation_addr);
    for _ in 0..DYN_LOOKUP_ATTEMPTS {
        let version = mem_validate::read_u32(version_addr)?;
        let before = read_generation()?;
        fence(Ordering::Acquire);
        if version == 1 && before & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let found = walk_dyn_list(list, ip);
        fence(Ordering::Acquire);
        if read_generation()? == before {
            return found.map(|(info, node)| DynEntry {
                info,
                node,
                ip,
                list,
                version,
                generation: before,
            });
        }
    }
    None
}

/// Search dynamically registered entries for `ip` (async-signal-safe).
///
/// A cancellation can free the registered table while it is searched, so publish the
/// result only if the registration is still linked afterwards.
// SAFETY: `as_ptr` and `arg` must satisfy the local accessors, and `pi` must be writable.
unsafe fn find_dyn_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> Option<(c_int, DynEntry)> {
    for _ in 0..DYN_LOOKUP_ATTEMPTS {
        let entry = find_dyn_entry(ip)?;
        let mut found = UnwProcInfo::default();
        // SAFETY: Forwards the caller's live address space and argument.
        let rc =
            unsafe { registered_proc_info(&entry, as_ptr, ip, &mut found, need_unwind_info, arg) }?;
        if entry.is_current() {
            if rc == 0 {
                // SAFETY: The caller supplies writable procedure info.
                unsafe { pi.write(found) };
            }
            return Some((rc, entry));
        }
    }
    None
}

/// Describe the procedure of one registration, or return `None` for a format without
/// procedure info.
// SAFETY: `as_ptr` and `arg` must satisfy the local accessors.
unsafe fn registered_proc_info(
    entry: &DynEntry,
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: &mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> Option<c_int> {
    let mut di_copy = entry.info;
    let fmt = di_copy.format;
    if fmt == UnwDynInfoFormat::Table as i32
        || fmt == UnwDynInfoFormat::RemoteTable as i32
        || fmt == UnwDynInfoFormat::RemoteTable64 as i32
        || fmt == UnwDynInfoFormat::IpOffset as i32
    {
        // SAFETY: Validated pointers passed to `dwarf_search_unwind_table`.
        return Some(unsafe {
            remote::dwarf_search_unwind_table(as_ptr, ip, &mut di_copy, pi, need_unwind_info, arg)
        });
    }
    if fmt == UnwDynInfoFormat::Dynamic as i32 {
        // SAFETY: `fmt == Dynamic` selects `u.pi`.
        let dpi = unsafe { di_copy.u.pi };

        // Support `UNW_DYN_ALIAS` (`libunwind-dynamic(3)`): delegate CFI lookup to the
        // aliased template function and relocate the resulting `[start_ip, end_ip)`.
        let mut region_bytes = [0u8; size_of::<UnwDynRegionInfo<UnwWord>>()];
        if !dpi.regions.is_null()
            && mem_validate::read(dpi.regions as usize as u64, &mut region_bytes)
        {
            // SAFETY: `region_bytes` holds a full copy of the `#[repr(C)]` plain-data region
            // header, for which every bit pattern is valid.
            let region = unsafe {
                core::ptr::read_unaligned(region_bytes.as_ptr().cast::<UnwDynRegionInfo<UnwWord>>())
            };
            if region.op_count > 0 && region.op[0].tag == UnwDynOperation::Alias as i8 {
                let alias_base = region.op[0].val;
                let ip_delta = di_copy.start_ip.wrapping_sub(alias_base);
                let alias_ip = ip.wrapping_sub(ip_delta);
                // SAFETY: Forwards validated pointers to ELF `.eh_frame_hdr` lookup.
                let rc =
                    unsafe { find_phdr_proc_info(as_ptr, alias_ip, pi, need_unwind_info, arg) };
                if rc == 0 {
                    pi.start_ip = pi.start_ip.wrapping_add(ip_delta);
                    pi.end_ip = pi.end_ip.wrapping_add(ip_delta);
                    return Some(UnwindError::Success.to_c_return());
                }
            }
        }

        *pi = UnwProcInfo {
            start_ip: di_copy.start_ip,
            end_ip: di_copy.end_ip,
            lsda: 0,
            handler: dpi.handler,
            gp: di_copy.gp,
            flags: u64::from(dpi.flags),
            format: fmt,
            unwind_info_size: 0,
            unwind_info: if need_unwind_info != 0 {
                entry.node.cast::<c_void>()
            } else {
                core::ptr::null_mut()
            },
            extra: UnwTdepProcInfo::default(),
        };
        return Some(UnwindError::Success.to_c_return());
    }
    None
}

/// Resolve procedure name from the dynamic registry if `ip` belongs to a registered entry.
///
/// # Safety
///
/// When `buf_len > 0`, `buf` must be null or valid for writing `buf_len` bytes.
/// A non-null `offp` must be writable for one word.
unsafe fn find_dyn_proc_name(
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
) -> Option<c_int> {
    let list = process_dyn_info_list();
    if list as usize as u64 == dyn_info_list_addr() {
        // SAFETY: The caller supplies writable name and offset buffers.
        return unsafe { registry::lookup_name(ip, buf, buf_len, offp) }
            .ok()
            .flatten();
    }
    for _ in 0..DYN_LOOKUP_ATTEMPTS {
        let entry = find_external_entry(list, ip)?;
        let mut offset = 0;
        // SAFETY: The caller supplies the buffer. Probe the unpinned name
        // through the kernel and keep the offset private until validation.
        let rc = unsafe { registry::copy_name(&entry.info, ip, buf, buf_len, &mut offset) }?;
        if entry.is_current() {
            if !offp.is_null() {
                // SAFETY: The caller supplies a writable offset.
                unsafe { offp.write(offset) };
            }
            return Some(rc);
        }
        // SAFETY: A successful copy required at least one writable byte.
        unsafe { buf.write(0) };
    }
    None
}

/// Capture the caller's general-purpose registers, stack pointer, return IP,
/// x87 control word and MXCSR in a
/// Linux x86-64 `ucontext_t` (`_Ux86_64_getcontext`, AMD64 psABI v1.0 §3.2.1 &
/// Linux `arch/x86/include/uapi/asm/sigcontext.h`).
///
/// Offsets from `uc` (`%rdi`): `LINUX_UCONTEXT_GREGS_OFFSET` (40) + `REG_* * 8`:
/// - `REG_R8`  (0)  -> `+40`
/// - `REG_R9`  (1)  -> `+48`
/// - `REG_R10` (2)  -> `+56`
/// - `REG_R11` (3)  -> `+64`
/// - `REG_R12` (4)  -> `+72`
/// - `REG_R13` (5)  -> `+80`
/// - `REG_R14` (6)  -> `+88`
/// - `REG_R15` (7)  -> `+96`
/// - `REG_RDI` (8)  -> `+104`
/// - `REG_RSI` (9)  -> `+112`
/// - `REG_RBP` (10) -> `+120`
/// - `REG_RBX` (11) -> `+128`
/// - `REG_RDX` (12) -> `+136`
/// - `REG_RAX` (13) -> `+144`
/// - `REG_RCX` (14) -> `+152`
/// - `REG_RSP` (15) -> `+160` (caller's `%rsp` = `rsp + 8`)
/// - `REG_RIP` (16) -> `+168` (return address at `[rsp]`)
///
/// As in glibc and musl `sys/ucontext.h`, `uc_mcontext.fpregs` points
/// inside the original context. Only the two FP control slots are saved.
///
/// # Safety
///
/// `uc` must point to writable storage at least the size of Linux x86-64 `ucontext_t`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn getcontext_x86_64(_uc: *mut c_void) -> c_int {
    core::arch::naked_asm!(
        "test rdi, rdi",
        "jz 2f",
        "mov [rdi + 40], r8",
        "mov [rdi + 48], r9",
        "mov [rdi + 56], r10",
        "mov [rdi + 64], r11",
        "mov [rdi + 72], r12",
        "mov [rdi + 80], r13",
        "mov [rdi + 88], r14",
        "mov [rdi + 96], r15",
        "mov [rdi + 104], rdi",
        "mov [rdi + 112], rsi",
        "mov [rdi + 120], rbp",
        "mov [rdi + 128], rbx",
        "mov [rdi + 136], rdx",
        "mov qword ptr [rdi + 144], 0",
        "mov [rdi + 152], rcx",
        "lea rax, [rsp + 8]",
        "mov [rdi + 160], rax",
        "mov rax, [rsp]",
        "mov [rdi + 168], rax",
        // glibc and musl sys/ucontext.h: inline FP storage follows sigset_t.
        // AMD64 psABI §3.2.1 and Intel SDM Vol. 2 FXSAVE (legacy region).
        "lea rax, [rdi + 424]",
        "mov [rdi + 224], rax",
        "fnstcw [rax]",
        "stmxcsr [rax + 24]",
        "xor eax, eax",
        "ret",
        "2:",
        "mov eax, -8",
        "ret",
    );
}

/// Restore general-purpose registers, stack pointer, instruction pointer
/// and optional floating-point controls from a
/// Linux x86-64 `ucontext_t` (`_Ux86_64_setcontext`, AMD64 psABI v1.0 §3.2.1 &
/// Linux `arch/x86/include/uapi/asm/sigcontext.h`).
///
/// Returns `-UNW_EINVAL` (`-8`) only if `uc` is null; otherwise transfers control
/// directly to `uc->uc_mcontext.gregs[REG_RIP]` and never returns to its caller.
///
/// # Safety
///
/// `uc` must be null or point to a valid Linux x86-64 `ucontext_t` whose saved `RSP`
/// and `RIP` describe a live execution context with at least 8 bytes available below `RSP`.
/// If non-null, `uc_mcontext.fpregs` must still point to readable, valid
/// FXSAVE control slots for the x87 control word and MXCSR.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn setcontext_x86_64(_uc: *const c_void) -> c_int {
    core::arch::naked_asm!(
        "test rdi, rdi",
        "jz 2f",
        // Linux sigcontext_64.fpstate is optional. Restore the x87 control
        // word and MXCSR at their FXSAVE offsets (AMD64 psABI §3.2.1).
        "mov rax, [rdi + 224]",
        "test rax, rax",
        "jz 3f",
        "fldcw [rax]",
        "ldmxcsr [rax + 24]",
        "3:",
        "mov r8,  [rdi + 40]",
        "mov r9,  [rdi + 48]",
        "mov r10, [rdi + 56]",
        "mov r11, [rdi + 64]",
        "mov r12, [rdi + 72]",
        "mov r13, [rdi + 80]",
        "mov r14, [rdi + 88]",
        "mov r15, [rdi + 96]",
        "mov rsi, [rdi + 112]",
        "mov rbp, [rdi + 120]",
        "mov rbx, [rdi + 128]",
        "mov rdx, [rdi + 136]",
        "mov rax, [rdi + 144]",
        // local_resume may keep uc on the stack we're about to abandon.
        // Finish reading it before changing RSP. XMM0 and XMM1 are
        // caller-saved (AMD64 psABI v1.0 §3.2.1, §3.2.3 Figure 3.4).
        "movq xmm0, [rdi + 152]",
        "movq xmm1, [rdi + 104]",
        "mov rcx, [rdi + 168]",
        "mov rsp, [rdi + 160]",
        "push rcx",
        "movq rcx, xmm0",
        "movq rdi, xmm1",
        "ret",
        "2:",
        "mov eax, -8",
        "ret",
    );
}

// SAFETY: The caller supplies live accessor arguments and writable output.
unsafe fn find_phdr_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: The accessor receives a live address space or null.
    let custom_iter = unsafe { reunwind_cabi_common::addr_space::iterate_phdr_function(as_ptr) };

    // SAFETY: unw_set_iterate_phdr_function(3) requires a dl_iterate_phdr replacement.
    let Some(hdr) = (unsafe { phdr::find_eh_frame_hdr_for_ip_with(ip, custom_iter) }) else {
        // SAFETY: As above.
        let found = unsafe { reunwind_os_linux::local_dwarf::find_unindexed_fde(ip, custom_iter) };
        let result = found.map(|(fde, _)| (fde, 0, 0));
        let format = UnwDynInfoFormat::RemoteTable as c_int;
        // SAFETY: The caller supplied writable output, and the FDE is in the live image.
        return unsafe {
            reunwind_cabi_common::dwarf::write_table_proc_info(pi, format, need_unwind_info, result)
        };
    };

    let (format, table) = if hdr.is_64bit_table {
        (UnwDynInfoFormat::RemoteTable64, TableFormat::Sdata8Segbase)
    } else {
        (UnwDynInfoFormat::RemoteTable, TableFormat::Sdata4Segbase)
    };
    // SAFETY: The accessor caller keeps the address space and argument live.
    let mem = match unsafe { AccessorMemory::from_addr_space(as_ptr, arg) } {
        Ok(mem) => mem,
        Err(error) => return error.to_c_return(),
    };
    let bases = PointerBases::new_64(Some(hdr.segbase));
    let mut first_start = None;
    let indexed = search_remote_unwind_table(
        &mem,
        hdr.table_data,
        hdr.fde_count,
        hdr.segbase,
        table,
        ip,
        bases.addr_size,
        |addr| {
            let fde = parse_fde(&mem, addr, None, &bases)?;
            first_start.get_or_insert(fde.start_ip);
            (fde.start_ip..fde.end_ip)
                .contains(&ip)
                .then_some(fde)
                .ok_or(UnwindError::NoInfo)
        },
    );
    // DEVIATION(overlapping-fdes, DWARF 5 §6.4.1): Select the greatest
    // covering start, breaking ties in section order. After the nearest
    // entry misses, check an enclosing match against the mapped .eh_frame
    // section. If the section is unavailable, report no unwind information.
    // Interop impact: a function keeps its rows after a nested FDE, and a
    // wider record omitted from the index can supply the correct rows.
    // Callers such as perf that supply only an index lack bounds for a scan.
    // Why: Clang CFI jump tables linked by LLD contain overlapping ranges
    // (Chrome and Edge 159). LLD can drop duplicate starts even when its
    // index fills the header. The pinned search (commit f020b240) checks
    // only the closest preceding entry.
    let result = indexed.and_then(|fde| {
        if first_start.is_some_and(|start| fde.start_ip < start) {
            reunwind_os_linux::local_dwarf::scan_mapped_eh_frame(ip, hdr.segbase, Some(&fde))
                .map_err(|_| UnwindError::NoInfo)
        } else {
            Ok(fde)
        }
    });
    // SAFETY: The caller supplied writable output. All FDE addresses,
    // including the result of a mapped scan, refer to the live image.
    unsafe {
        reunwind_cabi_common::dwarf::write_table_proc_info(
            pi,
            format as c_int,
            need_unwind_info,
            result.map(|fde| (fde, hdr.segbase, 0)),
        )
    }
}

unsafe extern "C" fn local_find_proc_info(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: The accessor caller supplies a live address space and writable output.
    unsafe { find_proc_info_with_source(as_ptr, ip, pi, need_unwind_info, arg).0 }
}

/// The second result is the registration this very lookup used, if any.
/// A separate membership check could race with registration or cancellation.
// SAFETY: The caller supplies the same live pointers as local_find_proc_info.
pub(crate) unsafe fn find_proc_info_with_source(
    as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    pi: *mut UnwProcInfo,
    need_unwind_info: c_int,
    arg: *mut c_void,
) -> (c_int, Option<DynEntry>) {
    if pi.is_null() {
        return (UnwindError::Invalid.to_c_return(), None);
    }
    // SAFETY: Forwards the caller's validated accessor arguments.
    if let Some((rc, entry)) = unsafe { find_dyn_proc_info(as_ptr, ip, pi, need_unwind_info, arg) }
    {
        return (rc, Some(entry));
    }
    // SAFETY: The same arguments remain valid for the ELF fallback.
    let rc = unsafe { find_phdr_proc_info(as_ptr, ip, pi, need_unwind_info, arg) };
    (rc, None)
}

unsafe extern "C" fn local_put_unwind_info(
    _as_ptr: UnwAddrSpacePtr,
    _pi: *mut UnwProcInfo,
    _arg: *mut c_void,
) {
}

unsafe extern "C" fn local_get_dyn_info_list_addr(
    _as_ptr: UnwAddrSpacePtr,
    dilap: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    if dilap.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: `dilap` validated non-null above.
    unsafe { *dilap = process_dyn_info_list() as usize as UnwWord };
    UnwindError::Success.to_c_return()
}

// SAFETY: The caller supplies a word for the transfer and, for writes,
// permits exclusive modification of the destination.
unsafe extern "C" fn local_access_mem(
    _as_ptr: UnwAddrSpacePtr,
    addr: UnwWord,
    valp: *mut UnwWord,
    write: c_int,
    _arg: *mut c_void,
) -> c_int {
    if valp.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // Addresses come from unwound frames and may point into unmapped, `PROT_NONE`, or
    // read-only pages; `mem_validate` copies through the kernel, which fails instead of
    // raising `SIGSEGV`.
    let ok = if write != 0 {
        // SAFETY: `valp` is non-null and the caller passes a readable word.
        let val = unsafe { *valp };
        // SAFETY: The caller permits replacing this word and val is a local copy.
        unsafe { mem_validate::write(addr, &val.to_ne_bytes()) }
    } else {
        let mut buf = [0u8; size_of::<UnwWord>()];
        let ok = mem_validate::read(addr, &mut buf);
        if ok {
            // SAFETY: `valp` is non-null and the caller passes a writable word.
            unsafe { *valp = UnwWord::from_ne_bytes(buf) };
        }
        ok
    };
    if ok {
        UnwindError::Success.to_c_return()
    } else {
        UnwindError::Invalid.to_c_return()
    }
}

unsafe extern "C" fn local_access_reg(
    _as_ptr: UnwAddrSpacePtr,
    regnum: UnwRegnum,
    valp: *mut UnwWord,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if valp.is_null()
        || arg.is_null()
        || regnum < 0
        || (regnum as usize) >= DWARF_TO_LINUX_GREG.len()
    {
        return UnwindError::BadReg.to_c_return();
    }
    let greg_idx = DWARF_TO_LINUX_GREG[regnum as usize];
    let byte_off = LINUX_UCONTEXT_GREGS_OFFSET + greg_idx * 8;
    let slot = (arg as usize as u64).wrapping_add(byte_off) as usize as *mut UnwWord;
    if write != 0 {
        // SAFETY: `arg` points to a valid `ucontext_t` and `byte_off` indexes `uc_mcontext.gregs`.
        unsafe { *slot = *valp };
    } else {
        // SAFETY: `arg` points to a valid `ucontext_t` and `byte_off` indexes `uc_mcontext.gregs`.
        unsafe { *valp = *slot };
    }
    UnwindError::Success.to_c_return()
}

unsafe extern "C" fn local_access_fpreg(
    _as_ptr: UnwAddrSpacePtr,
    _regnum: UnwRegnum,
    _valp: *mut UnwFpreg,
    _write: c_int,
    _arg: *mut c_void,
) -> c_int {
    UnwindError::BadReg.to_c_return()
}

/// `__NR_rt_sigreturn` on x86-64 (Linux `arch/x86/entry/syscalls/syscall_64.tbl`).
const SYS_RT_SIGRETURN: u32 = 15;

/// `uc_mcontext.gregs` slots `unw_resume` sets: `REG_R8` (0) through `REG_RIP` (16), the
/// registers in `DWARF_TO_LINUX_GREG` (glibc and musl `sys/ucontext.h`; Linux
/// `struct sigcontext_64` field order). `REG_EFL` and the slots after it keep the values the
/// kernel saved.
const RESUME_GREGS: usize = 17;

/// Offset of `uc_mcontext.fpregs`, the pointer to the saved FPU state, in Linux x86-64
/// `ucontext_t`: `uc_mcontext` (40) + `gregs[NGREG = 23]` (glibc and musl `sys/ucontext.h`;
/// `fpstate` in Linux `struct sigcontext_64`).
const LINUX_UCONTEXT_FPREGS_OFFSET: u64 = LINUX_UCONTEXT_GREGS_OFFSET + 23 * 8;

// Linux arch/x86/{include/asm/sigframe.h,kernel/signal.c}, get_sigframe:
// below the aligned FPU save area the kernel reserves a pretcode word,
// the kernel ucontext (one mask word) and 128-byte siginfo, rounds down
// to 16 bytes, then subtracts the return word. The handler's uc follows
// that word. A standalone capture or a copy lacks this relative layout.
fn live_signal_context(uc: u64) -> bool {
    const FP_OFFSET: u64 = (8 + LINUX_UCONTEXT_SIGMASK_OFFSET + 8 + 128).next_multiple_of(16);
    let Some(fp) = uc.checked_add(FP_OFFSET) else {
        return false;
    };
    // Both 8 and LINUX_UCONTEXT_FPREGS_OFFSET are < FP_OFFSET, so the
    // checked_add above rules out overflow in the offsets below.
    fp.is_multiple_of(64)
        && mem_validate::read_u64(uc + 8) == Some(0) // uc_link
        && mem_validate::read_u64(uc + LINUX_UCONTEXT_FPREGS_OFFSET) == Some(fp)
}

/// Size of the legacy `FXSAVE` area at the start of every x86-64 signal FPU state
/// (Intel SDM Vol. 1 §10.5.1, 512 bytes).
const FXSAVE_AREA_SIZE: usize = 512;

/// Resume the context saved in a Linux x86-64 signal frame with `rt_sigreturn(2)`.
///
/// The kernel finds the frame from the stack pointer: when the handler returns into the
/// signal trampoline, its return address (`pretcode`) has been popped and `%rsp` points at
/// the frame's `ucontext_t` (Linux `struct rt_sigframe`, `sigreturn(2)`). From it the kernel
/// restores the general-purpose registers, `%rip`, `%rflags`, the FPU state, the alternate
/// signal stack, and the signal mask in one step, and only then delivers pending signals.
///
/// # Safety
///
/// `uc` must be the `ucontext_t` of a live signal frame of the calling thread, laid out as
/// the kernel wrote it. The current stack is abandoned.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn sigreturn_x86_64(_uc: u64) -> ! {
    core::arch::naked_asm!(
        "mov rsp, rdi",
        "mov eax, {nr}",
        "syscall",
        "ud2",
        nr = const SYS_RT_SIGRETURN,
    );
}

/// Store the target frame's registers into the signal frame's `ucontext_t` at `uc`, keeping
/// the saved values of registers the cursor could not recover.
///
/// Returns `false` unless the parts of the frame the kernel reads back (`uc_flags` through
/// `uc_sigmask` and the start of the FPU state) are readable and the saved registers are
/// writable. Do not switch to ordinary restoration on failure, as it uses the red zone.
// SAFETY: The caller must own the live signal context and permit register updates.
unsafe fn prepare_sigreturn_frame(uc: u64, gregs: &[Option<UnwWord>; RESUME_GREGS]) -> bool {
    let Some(gregs_addr) = uc.checked_add(LINUX_UCONTEXT_GREGS_OFFSET) else {
        return false;
    };
    // `uc_sigmask` holds the 8-byte kernel `sigset_t` on x86-64.
    let ucontext_len = LINUX_UCONTEXT_SIGMASK_OFFSET + 8;
    if !mem_validate::is_readable(uc, ucontext_len as usize) {
        return false;
    }
    let Some(fpstate) = uc
        .checked_add(LINUX_UCONTEXT_FPREGS_OFFSET)
        .and_then(mem_validate::read_u64)
    else {
        return false;
    };
    if fpstate != 0 && !mem_validate::is_readable(fpstate, FXSAVE_AREA_SIZE) {
        return false;
    }

    let mut saved = [[0u8; 8]; RESUME_GREGS];
    if !mem_validate::read(gregs_addr, saved.as_flattened_mut()) {
        return false;
    }
    for (slot, val) in saved.iter_mut().zip(gregs) {
        if let Some(val) = val {
            *slot = val.to_ne_bytes();
        }
    }
    // SAFETY: The caller authorizes writes to this context's general registers.
    unsafe { mem_validate::write(gregs_addr, saved.as_flattened()) }
}

// SAFETY: The caller permits control transfer and modification of the live signal frame.
#[inline(never)]
unsafe extern "C" fn local_resume(
    _as_ptr: UnwAddrSpacePtr,
    cursor: *mut UnwCursor,
    arg: *mut c_void,
) -> c_int {
    if cursor.is_null() {
        return UnwindError::Invalid.to_c_return();
    }

    // Recover every general-purpose register plus RSP and RIP from `cursor`, indexed by
    // Linux `REG_*` number.
    // DEVIATION(x86-resume-write-error, unw_resume man page): On x86-64 and
    // i386, return any failed register recovery or installation to the caller
    // without invoking resume or transferring control. Earlier remote writes
    // may already have reached the target.
    // Why: The pinned implementation (commit 7980a47f) ignores non-IP/SP
    // read errors and invokes resume even after a rejected IP or SP write.
    // Continuing with a partially restored frame causes silent register
    // corruption.

    // SAFETY: `cursor` is validated non-null above.
    let snapshot = match unsafe { remote::snapshot_regs(cursor) } {
        Ok(snapshot) => snapshot,
        Err(e) => return e.to_c_return(),
    };
    let mut gregs: [Option<UnwWord>; RESUME_GREGS] = [None; RESUME_GREGS];
    for (dwarf_reg, &greg_idx) in DWARF_TO_LINUX_GREG.iter().enumerate() {
        gregs[greg_idx as usize] = snapshot[dwarf_reg];
    }

    // After stepping through a signal frame, resume through that frame like the signal
    // trampoline does (`sigreturn(2)`): the kernel restores the registers and the signal mask
    // the signal interrupted together. Restoring the mask first and then jumping would let a
    // signal the handler kept blocked run nested inside the abandoned handler. The FPU state
    // and the alternate signal stack also return to their interrupted values.
    // SAFETY: `cursor` was validated non-null above.
    let sigctx = unsafe { remote::cursor_sigcontext_addr(cursor) };
    if sigctx != 0 {
        // SAFETY: The caller resumes its own live frame, with exclusive access to its context.
        if !unsafe { prepare_sigreturn_frame(sigctx, &gregs) } {
            return UnwindError::BadFrame.to_c_return();
        }
        // SAFETY: The direct or walked signal frame now holds the target registers.
        unsafe { sigreturn_x86_64(sigctx) }
    }

    let mut uc = ResumeUcontextBuf([0; RESUME_BYTES]);
    for (idx, val) in gregs.iter().enumerate() {
        let off = LINUX_UCONTEXT_GREGS_OFFSET as usize + idx * 8;
        uc.0[off..off + 8].copy_from_slice(&val.unwrap_or(0).to_ne_bytes());
    }
    // Copy only the initialized FXSAVE controls. The captured context can
    // be on the stack we're about to leave (Intel SDM Vol. 2, FXSAVE).
    let mut controls = [0u8; 28];
    let Some(fp) = (arg as u64)
        .checked_add(LINUX_UCONTEXT_FPREGS_OFFSET)
        .and_then(mem_validate::read_u64)
    else {
        return UnwindError::BadFrame.to_c_return();
    };
    if fp != 0 {
        if !mem_validate::read(fp, &mut controls[..2])
            || !fp
                .checked_add(24)
                .is_some_and(|mx| mem_validate::read(mx, &mut controls[24..]))
        {
            return UnwindError::BadFrame.to_c_return();
        }
        uc.0[LINUX_UCONTEXT_FPREGS_OFFSET as usize..]
            .copy_from_slice(&(controls.as_ptr() as usize).to_ne_bytes());
    }
    // SAFETY: The GPRs and optional control slots stay live until the transfer.
    unsafe { setcontext_x86_64(uc.0.as_ptr().cast::<c_void>()) }
}

/// Resolve a name with the registry and ELF readers in this library.
///
/// # Safety
/// SAFETY: The caller must provide writable outputs per unw_get_proc_name(3).
pub unsafe extern "C" fn local_get_proc_name(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    // 1. Check dynamically registered JIT symbols first.
    // SAFETY: Caller supplies `(buf, buf_len, offp)`.
    if let Some(rc) = unsafe { find_dyn_proc_name(ip, buf, buf_len, offp) } {
        return rc;
    }

    // Keep the verified image or separate debuginfo mapped through the copy.
    with_proc_name(ip, |sym| {
        if !offp.is_null() {
            // SAFETY: The caller supplies writable offset storage when non-null.
            unsafe { *offp = sym.offset };
        }
        // SAFETY: Caller supplies writable `(buf, buf_len)`.
        if unsafe { write_cstr_buf(sym.name, buf, buf_len) } {
            UnwindError::Success.to_c_return()
        } else {
            UnwindError::NoMem.to_c_return()
        }
    })
    .unwrap_or_else(|err| match err {
        UnwindError::NoMem => err.to_c_return(),
        _ => UnwindError::NoInfo.to_c_return(),
    })
}

unsafe extern "C" fn local_get_elf_filename(
    _as_ptr: UnwAddrSpacePtr,
    ip: UnwWord,
    buf: *mut c_char,
    buf_len: usize,
    offp: *mut UnwWord,
    _arg: *mut c_void,
) -> c_int {
    // DEVIATION(empty-name-buffer, unw_get_proc_name_by_ip man page): Reject zero-length
    // procedure name and ELF filename buffers with `-UNW_ENOMEM` before invoking accessors
    // or writing the name or offset. The pinned x86-64 libraries can write outside
    // the buffer even when returning the same error.
    // Why: A zero-length buffer has no room for a terminator. Upstream fixed the
    // analogous coredump filename lookup in commit e5237be0. The same bound applies
    // to both by-IP lookups (see also `unw_get_elf_filename_by_ip(3)`).
    if buf.is_null() || buf_len == 0 {
        return UnwindError::NoMem.to_c_return();
    }
    // SAFETY: The caller supplies `buf_len` writable bytes at non-null `buf`. Streaming the
    // pathname straight into them avoids a second `PATH_MAX` buffer on the stack.
    let Some(m) =
        (unsafe { reunwind_os_linux::maps::find_mapping_for_ip_raw(-1, ip, buf, buf_len) })
    else {
        return UnwindError::NoInfo.to_c_return();
    };
    if m.path_len == 0 && !m.path_truncated {
        return UnwindError::NoInfo.to_c_return();
    }
    // DEVIATION(x86-64-truncated-filename-offset, unw_get_elf_filename_by_ip man page): For a
    // nonempty buffer, return the file offset even when the local filename is truncated. The pinned
    // x86-64 lookup leaves `offp` unchanged on `-UNW_ENOMEM`.
    // Why: The filename contract (commit 536e9d51) specifies a truncated name but leaves
    // the offset on error unspecified. The mapping already determines the offset
    // independently of the space available for the name.
    if !offp.is_null() {
        let img_off = ip.wrapping_sub(m.segbase).wrapping_add(m.mapoff);
        // SAFETY: `offp` validated non-null above.
        unsafe { *offp = img_off };
    }
    // A pathname longer than `buf` leaves a NUL-terminated prefix and fails with
    // `-UNW_ENOMEM` (`unw_get_elf_filename(3)` ERRORS).
    if m.path_truncated {
        UnwindError::NoMem.to_c_return()
    } else {
        UnwindError::Success.to_c_return()
    }
}

/// Default local-process x86-64 `unw_accessors_t` table.
pub const fn local_accessors() -> UnwAccessors {
    UnwAccessors {
        find_proc_info: Some(local_find_proc_info),
        put_unwind_info: Some(local_put_unwind_info),
        get_dyn_info_list_addr: Some(local_get_dyn_info_list_addr),
        access_mem: Some(local_access_mem),
        access_reg: Some(local_access_reg),
        access_fpreg: Some(local_access_fpreg),
        resume: Some(local_resume),
        get_proc_name: Some(local_get_proc_name),
        get_elf_filename: Some(local_get_elf_filename),
        get_proc_ip_range: None,
        ptrauth_insn_mask: None,
    }
}

/// Initialize a local unwind cursor from `uc` (`unw_init_local` / `unw_init_local2`).
///
/// # Safety
///
/// The caller grants exclusive access to writable, aligned cursor storage.
/// The local address space and the context selected by `flags` must remain
/// live while the cursor or any copy is used.
pub unsafe fn init_local(
    cursor: *mut UnwCursor,
    local_as: UnwAddrSpacePtr,
    uc: *mut c_void,
    flags: c_int,
) -> c_int {
    if uc.is_null() || (flags != 0 && flags != UnwInitLocal2Flags::SignalFrame as c_int) {
        return UnwindError::Invalid.to_c_return();
    }
    // DEVIATION(direct-signal-resume, unw_resume man page): Restore the live signal context even without walking a trampoline.
    // Why: Direct resume crashes on x86-64 or loses registers and the mask on s390x at commit 7980a47f.
    let capture = if flags == UnwInitLocal2Flags::SignalFrame as c_int {
        remote::Capture::Signal {
            resume_context: if live_signal_context(uc as u64) {
                uc as u64
            } else {
                0
            },
        }
    } else {
        remote::Capture::Local
    };
    // SAFETY: The caller supplies exclusive storage and keeps the address
    // space and its ucontext_t callback argument live for the cursor.
    unsafe { remote::init_cursor(cursor, local_as, uc, capture) }
}

/// Collect up to `size` return addresses starting from the caller of the context captured in `uc`
/// (skipping frame 0 in `uc`, which is `unw_backtrace` itself).
///
/// Capturing `uc` directly in `unw_backtrace` and calling this helper makes the frame count
/// completely independent of debug vs. release tail-call optimization.
///
/// # Safety
///
/// `local_as` and `uc` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
pub unsafe fn backtrace_skip_first(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
) -> c_int {
    if buffer.is_null() || size <= 0 || uc.is_null() {
        return 0;
    }
    let mut cursor = UnwCursor::default();
    // SAFETY: `cursor`, `local_as`, and `uc` are valid.
    if unsafe { init_local(&mut cursor, local_as, uc, 0) } < 0 {
        return 0;
    }

    let mut count: c_int = 0;
    while count < size {
        // SAFETY: `cursor` is valid.
        if unsafe { remote::step(&mut cursor) } <= 0 {
            break;
        }
        let mut ip: UnwWord = 0;
        // SAFETY: `cursor` and `&mut ip` are valid.
        if unsafe { remote::get_reg(&mut cursor, X86_64Regnum::Rip as c_int, &mut ip) } < 0 {
            break;
        }
        // SAFETY: `count < size` and caller guarantees `buffer` holds `size` slots.
        unsafe {
            *buffer.add(count as usize) = ip as usize as *mut c_void;
        }
        count += 1;
    }
    count
}

/// Collect up to `size` return addresses starting from the caller of `backtrace_local`.
///
/// # Safety
///
/// `local_as` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
#[inline(never)]
pub unsafe fn backtrace_local(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    let mut uc = LocalUcontextBuf::zeroed();
    // SAFETY: `uc` is 1024-byte aligned storage for Linux x86-64 `ucontext_t`.
    if unsafe { getcontext_x86_64(uc.as_mut_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: `uc` captured `backtrace_local`'s own frame; skip it so slot 0 is our caller.
    unsafe { backtrace_skip_first(local_as, buffer, size, uc.as_mut_ptr()) }
}

/// Collect up to `size` instruction pointers starting from an explicit `ucontext_t` (`unw_backtrace2`).
///
/// # Safety
///
/// `local_as` must be valid, and when `size > 0`, `buffer` must point to `size` writable pointers.
pub unsafe fn backtrace2_local(
    local_as: UnwAddrSpacePtr,
    buffer: *mut *mut c_void,
    size: c_int,
    uc: *mut c_void,
    flag: c_int,
) -> c_int {
    if buffer.is_null() || size <= 0 {
        return 0;
    }
    if uc.is_null() {
        // SAFETY: Caller guarantees `buffer` holds `size` writable slots.
        return unsafe { backtrace_local(local_as, buffer, size) };
    }
    let mut cursor = UnwCursor::default();
    // SAFETY: `cursor`, `local_as`, and `uc` are valid.
    if unsafe { init_local(&mut cursor, local_as, uc, flag) } < 0 {
        return 0;
    }

    let mut ip: UnwWord = 0;
    // SAFETY: `cursor` and `&mut ip` are valid.
    if unsafe { remote::get_reg(&mut cursor, X86_64Regnum::Rip as c_int, &mut ip) } < 0 {
        return 0;
    }
    // SAFETY: `size > 0` and `buffer` is non-null.
    unsafe {
        *buffer = ip as usize as *mut c_void;
    }
    let mut count: c_int = 1;
    while count < size {
        // SAFETY: `cursor` is valid.
        if unsafe { remote::step(&mut cursor) } <= 0 {
            break;
        }
        // SAFETY: `cursor` and `&mut ip` are valid.
        if unsafe { remote::get_reg(&mut cursor, X86_64Regnum::Rip as c_int, &mut ip) } < 0 {
            break;
        }
        // SAFETY: `count < size` and `buffer` holds `size` slots.
        unsafe {
            *buffer.add(count as usize) = ip as usize as *mut c_void;
        }
        count += 1;
    }
    count
}
