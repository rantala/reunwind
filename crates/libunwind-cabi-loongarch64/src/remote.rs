// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Cursors backed by a foreign loongarch64 address space and the caller's accessors.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use reunwind_arch_loongarch64::{CFA, Cursor, PC, RA, SP};
use reunwind_cabi_common::addr_space::{self, AccessorMemory, accessor_result, register_error};
use reunwind_cabi_common::dwarf;
use reunwind_common_loongarch64::{
    CURSOR_WORDS, UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo,
    UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord,
};
use reunwind_core::{MemoryAccess, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};

// Internal marker to distinguish an initialized loongarch64 cursor in the C buffer.
pub(super) const CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RULA64RC");

#[derive(Clone, Copy)]
struct Target {
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
}

impl Target {
    fn accessors(self) -> UnwAccessors {
        // SAFETY: The address space outlives the cursor.
        unsafe { (*self.as_ptr).accessors }
    }

    fn memory(self) -> Result<AccessorMemory<CURSOR_WORDS, UnwWord, UnwFpreg>, UnwindError> {
        // SAFETY: The initialized target holds a live address space and its accessor argument.
        unsafe { AccessorMemory::from_addr_space(self.as_ptr, self.arg) }
    }

    fn register(self, reg: c_int, value: &mut UnwWord, write: c_int) -> c_int {
        let Some(access) = self.accessors().access_reg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The register accessor receives a valid word pointer and its original argument.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    /// An explicit -UNW_ESTOPUNWIND from the accessor ends the walk; any
    /// other failure means the start is unknown.
    fn procedure_start(self, ip: u64) -> Result<Option<u64>, UnwindError> {
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): When a frame has no
        // CFI, -UNW_ESTOPUNWIND from get_proc_name, or from access_mem while the prologue is
        // scanned, is returned by unw_step(3), like the same signal from find_proc_info.
        // On RISC-V, libunwind treats any failure of either callback as an unusable scan and
        // continues with the live ra; on LoongArch it calls neither and returns 0. Interop
        // impact: an accessor that ends the walk this way makes unw_step fail with its error
        // instead of yielding one more frame (RISC-V) or ending the walk with 0 (LoongArch).
        // Why: the RISC-V scan added in commit 85558977 returns 0 for every get_proc_name or
        // read_insn_parcel failure, and the LoongArch port (commit c5f1d12c) has no scan; only
        // find_proc_info's stop is documented.
        // unw_create_addr_space(3): the optional get_proc_name accessor
        // reports the distance from the procedure start on success.
        let Some(get_name) = self.accessors().get_proc_name else {
            return Ok(None);
        };
        let mut name = [0; 256];
        let mut offset = 0;
        // SAFETY: Both outputs are writable and the cursor keeps the target live.
        let rc = unsafe {
            get_name(
                self.as_ptr,
                ip,
                name.as_mut_ptr(),
                name.len(),
                &mut offset,
                self.arg,
            )
        };
        match UnwindError::from_c_return(rc) {
            Some(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
            _ if rc != 0 => Ok(None),
            _ => Ok(ip.checked_sub(offset)),
        }
    }

    fn write_memory(self, address: UnwWord, value: UnwWord) -> c_int {
        self.memory()
            .map_or_else(UnwindError::to_c_return, |memory| {
                memory.write_word(address, value)
            })
    }
}

impl RegisterReader for Target {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        let reg = c_int::try_from(reg).map_err(|_| UnwindError::BadReg)?;
        let mut value = 0;
        let rc = self.register(reg, &mut value, 0);
        // unw_create_addr_space(3): only zero is success for accessor calls.
        if rc != 0 {
            Err(register_error(rc))
        } else {
            Ok(value)
        }
    }
}

#[repr(C)]
struct RemoteCursor {
    magic: u64,
    frame: Cursor,
    target: Target,
}

const _: () = assert!(size_of::<RemoteCursor>() <= size_of::<UnwCursor>());
const _: () = assert!(align_of::<RemoteCursor>() <= align_of::<UnwCursor>());

impl RemoteCursor {
    /// SAFETY: The caller keeps the initialized cursor live and read-only
    /// for 'a and keeps its target and callback argument live.
    unsafe fn from_raw<'a>(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::ClaimedShared<'a, Self>, UnwindError> {
        if cursor.is_null() || !cursor.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        let raw = cursor.cast::<Self>();
        // SAFETY: The C API supplies a full cursor buffer, and initialized cursors have this marker.
        if unsafe { ptr::addr_of!((*raw).magic).read() } != CURSOR_MAGIC {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: The caller grants shared access to this backend's initialized
        // cursor for the returned lifetime. Its size and alignment are checked above.
        Ok(reunwind_cabi_common::cursor_claim::ClaimedShared::new(
            unsafe { &*raw },
            claim,
        ))
    }

    /// SAFETY: The caller grants exclusive access to an initialized cursor
    /// for 'a and keeps its target and callback argument live.
    unsafe fn from_raw_mut<'a>(
        cursor: *mut UnwCursor,
    ) -> Result<reunwind_cabi_common::cursor_claim::Claimed<'a, Self>, UnwindError> {
        if cursor.is_null() || !cursor.is_aligned() {
            return Err(UnwindError::Invalid);
        }
        // Claim the storage before reading any of it (debug builds only).
        let claim = reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor)?;
        let raw = cursor.cast::<Self>();
        // SAFETY: The C API supplies a full cursor buffer, and initialized cursors have this marker.
        if unsafe { ptr::addr_of!((*raw).magic).read() } != CURSOR_MAGIC {
            return Err(UnwindError::Invalid);
        }
        // SAFETY: The caller grants exclusive access to this backend's initialized
        // cursor for the returned lifetime. Its size and alignment are checked above.
        Ok(reunwind_cabi_common::cursor_claim::Claimed::new(
            unsafe { &mut *raw },
            claim,
        ))
    }

    fn apply(
        &mut self,
        row: &CfiRegState,
        expressions: Option<&dyn MemoryAccess>,
    ) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        let cfi_memory = expressions.unwrap_or(&memory);
        self.frame
            .step_dwarf_remote(row, cfi_memory, &memory, &target)
    }

    fn try_step(&mut self) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        if self.frame.pc() == 0 {
            if !self.frame.is_activation() {
                return Ok(false);
            }
            let stepped = self.frame.step_without_info_public(None, &memory, &target);
            return reunwind_arch_loongarch64::dwarf_step_result(stepped);
        }
        if let Some(stepped) = self.frame.try_step_linux_signal(&memory)? {
            return Ok(stepped);
        }
        // SAFETY: The cursor keeps the target and its accessor argument live through apply.
        let result = unsafe {
            dwarf::with_frame_cfi(
                target.as_ptr,
                target.arg,
                self.frame.lookup_ip(),
                false,
                |_, row, expressions| self.apply(row, expressions),
            )
        };
        let result = match result {
            Ok(step) => step,
            // Without CFI, scan from the start that get_proc_name reports.
            // Other lookup failures end the walk as before.
            Err(UnwindError::NoInfo) => {
                let start = target.procedure_start(self.frame.lookup_ip())?;
                self.frame.step_without_info_public(start, &memory, &target)
            }
            Err(error) => Err(error),
        };
        reunwind_arch_loongarch64::dwarf_step_result(result)
    }

    fn read_location(&self, location: RegisterLocation) -> Result<UnwWord, UnwindError> {
        match location {
            RegisterLocation::Val(value) => Ok(value),
            RegisterLocation::Reg(reg) => self.target.read_dwarf_reg(reg as u64),
            RegisterLocation::Mem(address) => self.target.memory()?.read_u64(address),
            RegisterLocation::Null => Err(UnwindError::BadReg),
        }
    }

    fn get_reg(&self, reg: u64) -> Result<UnwWord, UnwindError> {
        // Intended: `$r0` goes to the accessor like any GPR, although the PCS fixes it at
        // zero. libunwind asks too, and the accessor's value or error reaches the caller.
        // See docs/intended-behaviour.md.
        match reg {
            RA => Ok(self.frame.pc()),
            SP | CFA => Ok(self.frame.sp()),
            _ => self
                .frame
                .eh_reg(reg)
                .map_or_else(|| self.read_location(self.frame.location(reg)), Ok),
        }
    }

    /// Read every changed register before writing one, because a write could change
    /// another register's source, then install them all.
    fn restore(&self) -> Result<(), UnwindError> {
        // DEVIATION(misaligned-ip, unw_step man page): Report an ordinary caller at a
        // misaligned address as -UNW_EINVALIDIP, and refuse to resume at one.
        // Why: libunwind (commit 80cf9885) steps to and resumes at odd return addresses on
        // RISC-V, LoongArch64 and Arm, and resumes at them on s390x.
        // Vol. 1 §1.2: instructions are word aligned.
        // DEVIATION(resume-zero-ip, unw_resume man page): Refuse a zero IP likewise.
        if self.frame.pc() == 0 || !self.frame.pc().is_multiple_of(4) {
            return Err(UnwindError::InvalidIp);
        }
        let mut values = [None; 32];
        // LoongArch Procedure Call Standard, "General-purpose registers": r0 is zero.
        for (index, value) in values.iter_mut().enumerate().skip(1) {
            let reg = index as u64;
            // libunwind-loongarch64.h declares r0..r31 followed by the separate PC. The
            // logical IP goes there, and r1 receives the recovered link value.
            let location = match (self.frame.eh_reg(reg), reg) {
                (Some(argument), _) => RegisterLocation::Val(argument),
                (None, RA) => self.frame.link_location(),
                (None, _) => self.frame.location(reg),
            };
            // A register the walk left in place, or has no value for, keeps its contents.
            if location != RegisterLocation::Null && location != RegisterLocation::Reg(index as i32)
            {
                *value = Some(self.read_location(location)?);
            }
        }
        // DEVIATION(remote-resume-errors, unw_resume man page): Return a register's
        // read or write error without invoking the resume callback, which can run a
        // thread that has a caller's PC and another frame's registers. Earlier writes
        // may already have reached the stopped thread.
        // Why: libunwind (commit 80cf9885) skips unreadable registers and ignores failed
        // writes on RISC-V, LoongArch64 and s390x.
        for (index, value) in values.into_iter().enumerate() {
            if let Some(mut value) = value {
                accessor_result(self.target.register(index as c_int, &mut value, 1))?;
            }
        }
        let mut pc = self.frame.pc();
        accessor_result(self.target.register(PC as c_int, &mut pc, 1))
    }

    fn set_reg(&mut self, reg: u64, mut value: UnwWord) -> c_int {
        if matches!(reg, SP | CFA) {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if self.frame.set_eh_reg(reg, value) {
            return 0;
        }
        let requested = value;
        let result = match self.frame.location(reg) {
            RegisterLocation::Reg(n) => self.target.register(n, &mut value, 1),
            RegisterLocation::Mem(address) => self.target.write_memory(address, value),
            RegisterLocation::Val(_) => UnwindError::ReadOnlyReg.to_c_return(),
            RegisterLocation::Null => UnwindError::BadReg.to_c_return(),
        };
        // unw_set_reg(3): commit the logical IP only after the write succeeds.
        if result == 0 && matches!(reg, RA | PC) {
            self.frame.set_pc(requested);
        }
        result
    }
}

// SAFETY: All functions taking a C cursor require the caller's initialized, exclusive buffer,
// except init_remote, which accepts uninitialized storage of the same size and alignment.
/// # Safety
/// `cursor` must point to writable `unw_cursor_t` storage. The address space,
/// its callbacks, and their argument must remain valid while the cursor is used.
pub unsafe fn init_remote(
    cursor: *mut UnwCursor,
    as_ptr: UnwAddrSpacePtr,
    arg: *mut c_void,
) -> c_int {
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Reject a
    // foreign space before the first callback. A cursor retains its space
    // for private cache and register access.
    if cursor.is_null() || !cursor.is_aligned()
        // SAFETY: The caller keeps a non-null handle live for the cursor.
        || !unsafe { reunwind_cabi_common::abi::UnwAddrSpace::is_own(as_ptr) }
    {
        return UnwindError::Invalid.to_c_return();
    }
    // Reinitializing storage another thread is using is overlapping use:
    // in debug builds hold a claim on the storage for the whole
    // initialization. Claiming never reads the possibly uninitialized
    // storage.
    let _claim = match reunwind_cabi_common::cursor_claim::CursorClaim::enter(cursor) {
        Ok(claim) => claim,
        Err(e) => return e.to_c_return(),
    };
    let target = Target { as_ptr, arg };
    // libunwind-loongarch64.h gives PC its own register number; r1 is the live RA.
    let pc = match target.read_dwarf_reg(PC) {
        Ok(pc) => pc,
        Err(e) => return e.to_c_return(),
    };
    let sp = match target.read_dwarf_reg(SP) {
        Ok(sp) => sp,
        Err(e) => return e.to_c_return(),
    };
    let frame = Cursor::new(pc, sp);
    // SAFETY: Layout assertions ensure the internal cursor fits the supplied C buffer.
    unsafe {
        cursor.cast::<RemoteCursor>().write(RemoteCursor {
            magic: CURSOR_MAGIC,
            frame,
            target,
        });
    }
    0
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw_mut(cursor) }
        .and_then(|mut c| {
            reunwind_cabi_common::step_trace::traced(
                "loongarch64",
                &mut *c,
                |c| c.frame.pc(),
                RemoteCursor::try_step,
            )
        })
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn get_reg(cursor: *mut UnwCursor, reg: c_int, value: *mut UnwWord) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    match unsafe { RemoteCursor::from_raw(cursor) }.and_then(|c| c.get_reg(reg as u64)) {
        Ok(reg_value) => {
            // SAFETY: The C caller supplies a writable word at this non-null pointer.
            unsafe { *value = reg_value };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn set_reg(cursor: *mut UnwCursor, reg: c_int, value: UnwWord) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw_mut(cursor) }.map_or_else(UnwindError::to_c_return, |mut c| {
        c.set_reg(reg as u64, value)
    })
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn get_save_loc(cursor: *mut UnwCursor, reg: c_int, loc: *mut UnwSaveLoc) -> c_int {
    if loc.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    let cursor = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(cursor) => cursor,
        Err(e) => return e.to_c_return(),
    };
    let location = cursor.frame.save_location(reg as u64);
    let (kind, u) = match location {
        RegisterLocation::Reg(regnum) => {
            let mut u = UnwSaveLocUnion { addr: 0 };
            u.regnum = regnum;
            (UnwSaveLocType::Reg, u)
        }
        RegisterLocation::Mem(addr) => (UnwSaveLocType::Memory, UnwSaveLocUnion { addr }),
        _ => (UnwSaveLocType::None, UnwSaveLocUnion { addr: 0 }),
    };
    // SAFETY: The C caller supplies a writable descriptor at this non-null pointer.
    unsafe {
        *loc = UnwSaveLoc {
            kind,
            u,
            extra: UnwTdepSaveLoc::default(),
        }
    };
    0
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw(cursor) }
        .and_then(|c| c.frame.signal_trampoline(&c.target.memory()?))
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // The loongarch64 backend does not distinguish PLT entries in this public query.
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw(cursor) }.map_or_else(UnwindError::to_c_return, |_| 0)
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn get_proc_info(cursor: *mut UnwCursor, pi: *mut UnwProcInfo) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies shared access to its cursor. Drop the borrow before
    // invoking accessor callbacks, which may re-enter cursor queries.
    let (target, ip, pc) = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => (c.target, c.frame.lookup_ip(), c.frame.pc()),
        Err(e) => return e.to_c_return(),
    };
    // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Report
    // a remote DYNAMIC registration's metadata for a cursor too.

    // SAFETY: The initialized target is live and the output pointer belongs to the caller.
    let rc = unsafe { addr_space::get_proc_info_by_ip(target.as_ptr, ip, pi, target.arg) };
    if rc == 0 {
        return rc;
    }
    // SAFETY: The caller supplies writable procedure info storage.
    unsafe { pi.write(reunwind_common_loongarch64::fallback_proc_info(pc)) };
    0
}

// SAFETY: The caller owns an initialized cursor and supplies writable
// offset storage if non-null. The lookup borrows the live target.
unsafe fn cursor_name(
    cursor: *mut UnwCursor,
    offset: *mut UnwWord,
    lookup: impl FnOnce(Target, UnwWord, *mut UnwWord) -> c_int,
) -> c_int {
    // SAFETY: The C caller supplies shared access to its cursor.
    let (target, ip, pc) = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => (c.target, c.frame.lookup_ip(), c.frame.pc()),
        Err(e) => return e.to_c_return(),
    };
    // DWARF 5 §6.4.4: identify an ordinary caller inside the call, but
    // return the offset of its saved PC. Interrupted PCs are already exact.
    // On truncation an accessor may supply an unadjusted offset or leave
    // it untouched. Pass the caller's storage through for both cases.
    // Intended, as in libunwind: see docs/intended-behaviour.md.
    let mut dummy = 0;
    let out = if offset.is_null() { &mut dummy } else { offset };
    let rc = lookup(target, ip, out);
    if rc == 0 && !offset.is_null() && ip != pc {
        // SAFETY: Per unw_create_addr_space(3), a successful accessor
        // initialized the caller's writable offset word.
        unsafe { offset.write(offset.read().wrapping_add(pc.wrapping_sub(ip))) };
    }
    rc
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn get_proc_name(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offset: *mut UnwWord,
) -> c_int {
    // SAFETY: The target and argument are live. The caller supplies len
    // writable bytes and a writable offset word when requested.
    unsafe {
        cursor_name(cursor, offset, |target, ip, off| {
            addr_space::get_proc_name_by_ip(target.as_ptr, ip, buf, len, off, target.arg)
        })
    }
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn get_elf_filename(
    cursor: *mut UnwCursor,
    buf: *mut c_char,
    len: usize,
    offset: *mut UnwWord,
) -> c_int {
    // SAFETY: The target and argument are live. The caller supplies len
    // writable bytes and a writable offset word when requested.
    unsafe {
        cursor_name(cursor, offset, |target, ip, off| {
            addr_space::get_elf_filename_by_ip(target.as_ptr, ip, buf, len, off, target.arg)
        })
    }
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn reg_states_iterate(
    cursor: *mut UnwCursor,
    cb: UnwRegStatesCallback,
    token: *mut c_void,
) -> c_int {
    // SAFETY: The caller provides an initialized cursor. Drop the borrow before invoking
    // the callback, which may re-enter the public API on the same cursor.
    let (target, ip) = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => (c.target, c.frame.lookup_ip()),
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The cursor retains its live target and argument. The callback
    // accepts the token and a temporary row for the reported IP range.
    unsafe { dwarf::reg_states_iterate(target.as_ptr, target.arg, ip, 1, cb, token) }
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn apply_reg_state(cursor: *mut UnwCursor, state: *mut c_void) -> c_int {
    if state.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    let mut c = match unsafe { RemoteCursor::from_raw_mut(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The caller supplies an intact, live copy of the callback payload.
    unsafe { dwarf::apply_saved_state(state, |_, row, memory| c.apply(row, Some(memory))) }
}

/// # Safety
/// The caller supplies an initialized, exclusive cursor and any output storage.
pub unsafe fn resume(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies shared access to its cursor.
    let c = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    let target = c.target;
    let Some(resume) = target.accessors().resume else {
        return UnwindError::Invalid.to_c_return();
    };
    if let Err(e) = c.restore() {
        return e.to_c_return();
    }

    // End both the mutable borrow and debug claim before the transfer, which may
    // re-enter cursor queries or never return.
    drop(c);
    // SAFETY: The caller's callback receives its address space, cursor and original argument.
    unsafe { resume(target.as_ptr, cursor, target.arg) }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe {
        find_calls: usize,
        find_need: Option<c_int>,
        put_calls: usize,
        stop_dyn: bool,
        resume_pc: UnwWord,
    }

    unsafe extern "C" fn read_reg(
        _: UnwAddrSpacePtr,
        reg: c_int,
        value: *mut UnwWord,
        write: c_int,
        _: *mut c_void,
    ) -> c_int {
        if write != 0 {
            return 0;
        }
        // SAFETY: Caller supplies one writable register word.
        unsafe { *value = if reg == PC as c_int { 0x1000 } else { 0x8000 } };
        0
    }

    unsafe extern "C" fn dyn_list(_: UnwAddrSpacePtr, _: *mut UnwWord, arg: *mut c_void) -> c_int {
        // SAFETY: Test passes a valid `&mut Probe`.
        let probe = unsafe { &*(arg as *const Probe) };
        if probe.stop_dyn {
            UnwindError::StopUnwind.to_c_return()
        } else {
            UnwindError::NoInfo.to_c_return()
        }
    }

    unsafe extern "C" fn find_proc(
        _: UnwAddrSpacePtr,
        ip: UnwWord,
        pi: *mut UnwProcInfo,
        need: c_int,
        arg: *mut c_void,
    ) -> c_int {
        // SAFETY: Test passes a valid `&mut Probe` and writable `pi`.
        let probe = unsafe { &mut *(arg as *mut Probe) };
        probe.find_calls += 1;
        probe.find_need = Some(need);
        let info = UnwProcInfo {
            start_ip: ip,
            end_ip: ip + 0x20,
            ..Default::default()
        };
        // SAFETY: `pi` is writable per find_proc_info contract.
        unsafe { pi.write(info) };
        0
    }

    unsafe extern "C" fn put_proc(_: UnwAddrSpacePtr, _: *mut UnwProcInfo, arg: *mut c_void) {
        // SAFETY: Test passes a valid `&mut Probe`.
        let probe = unsafe { &mut *(arg as *mut Probe) };
        probe.put_calls += 1;
    }

    unsafe extern "C" fn resume_cb(
        _: UnwAddrSpacePtr,
        cursor: *mut UnwCursor,
        arg: *mut c_void,
    ) -> c_int {
        let mut pc = 0;
        // Re-enter get_reg and set_reg on the active cursor from resume.
        // SAFETY: `cursor` is live and no borrow is held across this callback.
        let rc = unsafe { get_reg(cursor, PC as c_int, &mut pc) };
        assert_eq!(rc, 0);
        // SAFETY: Test passes a valid `&mut Probe`.
        unsafe { (*(arg as *mut Probe)).resume_pc = pc };
        0
    }

    #[test]
    fn get_proc_info_is_metadata_only_and_respects_dynamic_stop() {
        let mut acc = UnwAccessors::empty();
        acc.access_reg = Some(read_reg);
        acc.get_dyn_info_list_addr = Some(dyn_list);
        acc.find_proc_info = Some(find_proc);
        acc.put_unwind_info = Some(put_proc);
        acc.resume = Some(resume_cb);
        let mut probe = Probe {
            find_calls: 0,
            find_need: None,
            put_calls: 0,
            stop_dyn: false,
            resume_pc: 0,
        };
        let mut cursor = UnwCursor::default();
        let arg = (&raw mut probe).cast::<c_void>();
        // SAFETY: Remote address space, probe and cursor stay live for the test.
        unsafe {
            let space = addr_space::create_addr_space(&mut acc, 0);
            assert!(!space.is_null());
            assert_eq!(init_remote(&mut cursor, space, arg), 0);
            let mut pi = UnwProcInfo::default();
            assert_eq!(get_proc_info(&mut cursor, &mut pi), 0);
            assert_eq!(probe.find_calls, 1);
            assert_eq!(probe.find_need, Some(0));
            assert_eq!(probe.put_calls, 0);
            assert_eq!((pi.start_ip, pi.end_ip), (0x1000, 0x1020));

            // StopUnwind from get_dyn_info_list_addr stops lookup without calling find_proc_info,
            // returning the documented 4-byte fallback range.
            probe.stop_dyn = true;
            assert_eq!(get_proc_info(&mut cursor, &mut pi), 0);
            assert_eq!(probe.find_calls, 1);
            assert_eq!((pi.start_ip, pi.end_ip), (0x1000, 0x1004));

            // Resume callback can re-enter get_reg without aliasing UB.
            assert_eq!(resume(&mut cursor), 0);
            assert_eq!(probe.resume_pc, 0x1000);
            addr_space::destroy_addr_space(space);
        }
    }
}
