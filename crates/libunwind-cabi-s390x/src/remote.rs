// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Cursors backed by a foreign s390x address space and the caller's accessors.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use reunwind_arch_s390x::{CFA, Cursor, PC, SP};
use reunwind_cabi_common::addr_space::{
    self, AccessorMemory, accessor_result, fp_rule_error, register_error,
};
use reunwind_cabi_common::dwarf;
use reunwind_common_s390x::{
    CURSOR_WORDS, UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo,
    UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord, is_fpreg,
};
use reunwind_core::{MemoryAccess, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};

// Internal marker to distinguish an initialized s390x cursor in the C buffer.
pub(super) const CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RUS390XC");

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

    fn fpreg(self, reg: c_int, value: &mut UnwFpreg, write: c_int) -> c_int {
        let Some(access) = self.accessors().access_fpreg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The caller supplies a readable or writable C double as required by write.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    fn write_register(self, reg: c_int, mut value: UnwWord) -> c_int {
        if is_fpreg(reg) {
            self.fpreg(reg, &mut UnwFpreg::from_bits(value), 1)
        } else {
            self.register(reg, &mut value, 1)
        }
    }

    fn write_memory(self, address: UnwWord, value: UnwWord) -> c_int {
        self.memory()
            .map_or_else(UnwindError::to_c_return, |memory| {
                memory.write_word(address, value)
            })
    }
}

impl Target {
    /// Read a register by public (`s390x_regnum_t`) number through the accessors.
    fn read_public_reg(&self, reg: c_int) -> Result<u64, UnwindError> {
        let (rc, value) = if is_fpreg(reg) {
            let mut value = 0.0;
            let rc = self.fpreg(reg, &mut value, 0);
            (rc, value.to_bits())
        } else {
            let mut value = 0;
            let rc = self.register(reg, &mut value, 0);
            (rc, value)
        };
        // unw_create_addr_space(3): only zero is success for accessor calls.
        if rc != 0 {
            Err(register_error(rc))
        } else {
            Ok(value)
        }
    }
}

impl RegisterReader for Target {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        // `read_dwarf_reg` is DWARF-keyed; the accessor ABI uses public numbering.
        let public = reunwind_arch_s390x::public_reg(reg).ok_or(UnwindError::BadReg)?;
        let reg = c_int::try_from(public).map_err(|_| UnwindError::BadReg)?;
        self.read_public_reg(reg).map_err(|error| {
            if is_fpreg(reg) {
                fp_rule_error(error)
            } else {
                error
            }
        })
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
            if !self.frame.is_interrupted() {
                return Ok(false);
            }
            return self.frame.step_null_activation(&memory, &target);
        }
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Return
        // a stop from the trampoline probe. Other failures leave the row to decide.
        match self.frame.signal_trampoline(&memory) {
            Ok(true) => return self.frame.step_linux_signal(&memory),
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => {}
        }
        // SAFETY: The cursor keeps the target and its accessor argument live through apply.
        let result = unsafe {
            dwarf::with_frame_cfi(
                target.as_ptr,
                target.arg,
                self.frame.step_lookup_ip(),
                false,
                |_, row, expressions| self.apply(row, expressions),
            )
        };
        match result {
            Ok(stepped) => stepped,
            Err(UnwindError::NoInfo) => {
                // In the s390x generic ABI an unavailable row ends the walk.
                self.frame.step_without_info_remote(&memory, &target)
            }
            Err(error) => Err(error),
        }
    }

    fn get_reg(&self, reg: u64) -> Result<UnwWord, UnwindError> {
        if reg == PC {
            return Ok(self.frame.pc());
        }
        match self.frame.location(reg) {
            RegisterLocation::Val(value) => Ok(value),
            // Locations hold public register numbers, not DWARF columns.
            RegisterLocation::Reg(reg) => self.target.read_public_reg(reg),
            RegisterLocation::Mem(address) => self.target.memory()?.read_u64(address),
            RegisterLocation::Null => Err(UnwindError::BadReg),
        }
    }

    /// Read every changed register before writing one, because a write could change
    /// another register's source, then install them all.
    fn restore(&self) -> Result<(), UnwindError> {
        // DEVIATION(misaligned-ip, unw_step man page): z/Architecture
        // Principles of Operation §5.
        if !self.frame.pc().is_multiple_of(2) {
            return Err(UnwindError::InvalidIp);
        }
        // DEVIATION(s390x-resume-ip, unw_resume man page): Include the logical
        // PC in the snapshot and require the target to accept it before resume.
        // Why: libunwind (commit 80cf9885) reinstalls the original PSW address
        // with an older frame's stack pointer after a DWARF step.
        let mut values = [None; PC as usize + 1];
        for (index, value) in values.iter_mut().enumerate() {
            let reg = index as u64;
            let location = self.frame.location(reg);
            // A register the walk left in place, or has no value for, keeps its contents.
            if reg == PC
                || (location != RegisterLocation::Null
                    && location != RegisterLocation::Reg(index as i32))
            {
                *value = Some(self.get_reg(reg)?);
            }
        }
        // DEVIATION(remote-resume-errors, unw_resume man page): Stop at an error.
        for (index, value) in values.into_iter().enumerate() {
            if let Some(value) = value {
                accessor_result(self.target.write_register(index as c_int, value))?;
            }
        }
        Ok(())
    }

    fn set_reg(&mut self, reg: u64, value: UnwWord) -> c_int {
        // libunwind-s390x.h and unw_set_reg(3): both CFA and SP are read-only.
        if reg == SP || reg == CFA {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        let result = match self.frame.location(reg) {
            RegisterLocation::Reg(reg) => self.target.write_register(reg, value),
            RegisterLocation::Mem(address) => self.target.write_memory(address, value),
            RegisterLocation::Val(_) if reg == PC => 0,
            RegisterLocation::Val(_) => UnwindError::ReadOnlyReg.to_c_return(),
            RegisterLocation::Null => UnwindError::BadReg.to_c_return(),
        };
        if reg == PC && result == 0 {
            self.frame.set_pc(value);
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
    let frame = match Cursor::new(&target) {
        Ok(frame) => frame,
        Err(e) => return e.to_c_return(),
    };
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn step(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw_mut(cursor) }
        .and_then(|mut c| {
            reunwind_cabi_common::step_trace::traced(
                "s390x",
                &mut *c,
                |c| c.frame.pc(),
                RemoteCursor::try_step,
            )
        })
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn get_reg(cursor: *mut UnwCursor, reg: c_int, value: *mut UnwWord) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    if is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn set_reg(cursor: *mut UnwCursor, reg: c_int, value: UnwWord) -> c_int {
    if is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw_mut(cursor) }.map_or_else(UnwindError::to_c_return, |mut c| {
        c.set_reg(reg as u64, value)
    })
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn get_fpreg(cursor: *mut UnwCursor, reg: c_int, value: *mut UnwFpreg) -> c_int {
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    if !is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: The caller supplies the initialized, exclusive cursor.
    match unsafe { RemoteCursor::from_raw(cursor) }.and_then(|c| c.get_reg(reg as u64)) {
        Ok(bits) => {
            // SAFETY: The caller supplies a writable double at this non-null pointer.
            unsafe { *value = UnwFpreg::from_bits(bits) };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn set_fpreg(cursor: *mut UnwCursor, reg: c_int, value: UnwFpreg) -> c_int {
    if !is_fpreg(reg) {
        return UnwindError::BadReg.to_c_return();
    }
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw_mut(cursor) }.map_or_else(UnwindError::to_c_return, |mut c| {
        c.set_reg(reg as u64, value.to_bits())
    })
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn is_signal_frame(cursor: *mut UnwCursor) -> c_int {
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw(cursor) }
        .and_then(|c| c.frame.signal_frame_kind(&c.target.memory()?))
        .unwrap_or_else(UnwindError::to_c_return)
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // The s390x backend does not distinguish PLT entries in this public query.
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw(cursor) }.map_or_else(UnwindError::to_c_return, |_| 0)
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn get_proc_info(cursor: *mut UnwCursor, pi: *mut UnwProcInfo) -> c_int {
    if pi.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The C caller supplies shared access to its cursor.
    let (target, ip) = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => (c.target, c.frame.lookup_ip()),
        Err(e) => return e.to_c_return(),
    };
    // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Report
    // a remote DYNAMIC registration's metadata for a cursor too.

    // DEVIATION(s390x-proc-info, unw_get_proc_info man page): Propagate lookup failures.
    // Why: libunwind (commit 80cf9885) fabricates a one-byte range even for a rejected FDE.

    // SAFETY: The cursor retains the live target and pi is writable.
    unsafe { addr_space::get_proc_info_by_ip(target.as_ptr, ip, pi, target.arg) }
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
