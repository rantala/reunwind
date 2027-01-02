// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Cursors backed by a foreign RV64 address space and the caller's accessors.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use reunwind_arch_riscv::regnum::{UNW_RISCV_F31, UNW_RISCV_PC, UNW_RISCV_X0};
use reunwind_arch_riscv::{Cursor, PC, SP};
use reunwind_cabi_common::addr_space::{
    self, AccessorMemory, accessor_result, fp_rule_error, register_error,
};
use reunwind_cabi_common::dwarf;
use reunwind_common_riscv::{
    CURSOR_WORDS, UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo,
    UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord, is_fpreg,
};
use reunwind_core::{MemoryAccess, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};

// Internal marker to distinguish an initialized RV64 cursor in the C buffer.
pub(super) const CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RURV64C!");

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

    /// An explicit -UNW_ESTOPUNWIND from the accessor ends the walk; any
    /// other failure means the start is unknown.
    fn procedure_start(self, ip: u64) -> Result<Option<u64>, UnwindError> {
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): When a frame has no
        // CFI, -UNW_ESTOPUNWIND from get_proc_name, or from access_mem while the prologue is
        // scanned, is returned by unw_step(3), like the same signal from find_proc_info.
        // libunwind treats any failure of either callback as an unusable scan and continues
        // with the live ra. Interop impact: an accessor that ends the walk this way stops
        // here instead of yielding one more frame.
        // Why: the scan added in commit 85558977 returns 0 for every get_proc_name or
        // read_insn_parcel failure; only find_proc_info's stop is documented.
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

    fn read_saved_pc(
        self,
        address: UnwWord,
        memory: &dyn MemoryAccess,
    ) -> Result<u64, UnwindError> {
        // Only naturally aligned 64-bit word slots can be read in a single `access_mem`
        // call to honor perf's word-sized short-read convention; unaligned addresses
        // fall back to `AccessorMemory` so no partial words are silently zeroed.
        if !address.is_multiple_of(size_of::<UnwWord>() as u64) {
            return memory.read_u64(address);
        }
        // Linux perf util/unwind-libunwind.c: access_dso_mem returns 1
        // for a short read and __libunwind__access_mem clears the word.
        // Match pinned RV64 unw_step: a cleared return PC ends the walk.
        // Never cache a short read, use it to evaluate a DWARF rule, or
        // feed it to prologue instruction scanning.
        let access = self.accessors().access_mem.ok_or(UnwindError::Invalid)?;
        // Require an explicit zero from the callback on a short read.
        let mut value = UnwWord::MAX;
        // SAFETY: The target and argument are live and value is writable.
        let rc = unsafe { access(self.as_ptr, address, &mut value, 0, self.arg) };
        if rc == 0 || (rc == 1 && value == 0) {
            Ok(value)
        } else {
            Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::Unspecified))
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
        if reg == UNW_RISCV_X0 {
            return Ok(0);
        }
        if is_fpreg(reg) {
            let mut value = 0.0;
            return accessor_result(self.fpreg(reg, &mut value, 0))
                .map(|()| value.to_bits())
                .map_err(fp_rule_error);
        }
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

    fn location(&self, reg: u64) -> RegisterLocation {
        if reg == PC {
            self.frame.pc_location()
        } else {
            self.frame.location(reg)
        }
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
            .step_dwarf_remote_with(row, cfi_memory, &memory, &target, |address| {
                // Signal CFI rows set activation = true, so coercing a perf short read
                // to PC = 0 would emit a bogus PC = 0 frame and trigger null-call recovery.
                // Let memory.read_u64 return OutsideSample so the walk ends cleanly.
                if row.is_signal_frame {
                    memory.read_u64(address)
                } else {
                    target.read_saved_pc(address, &memory)
                }
            })
    }

    fn try_step(&mut self) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        if self.frame.pc() == 0 {
            if !self.frame.is_activation() {
                return Ok(false);
            }
            return self
                .frame
                .step_without_info_with(None, &memory, &target, |address| {
                    target.read_saved_pc(address, &memory)
                });
        }
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): Return
        // a stop from the trampoline probe. Other failures leave the row to decide.
        match self.frame.try_is_signal_trampoline(&memory) {
            Ok(true) => return self.frame.step_signal(&memory),
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            _ => {}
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
        match result {
            // A decoded row takes precedence (DWARF 5 §6.4.4). If its
            // saved RA is outside a perf sample, propagate the read error
            // instead of consuming the previous frame's RA a second time.
            // Likewise, OutsideSample from CFI lookup (perf -22 / truncated FDE)
            // ends the walk cleanly rather than falling back to prologue/RA.
            Ok(step) => step,
            Err(error @ (UnwindError::StopUnwind | UnwindError::OutsideSample)) => Err(error),
            Err(_) => {
                let start = target.procedure_start(self.frame.lookup_ip())?;
                self.frame
                    .step_without_info_with(start, &memory, &target, |address| {
                        target.read_saved_pc(address, &memory)
                    })
            }
        }
    }

    fn get_reg(&self, reg: u64) -> Result<UnwWord, UnwindError> {
        if reg == SP {
            return Ok(self.frame.sp());
        }
        match self.frame.location(reg) {
            RegisterLocation::Val(value) => Ok(value),
            RegisterLocation::Reg(reg) => self.target.read_dwarf_reg(reg as u64),
            RegisterLocation::Mem(address) => self.target.memory()?.read_u64(address),
            RegisterLocation::Null => Err(UnwindError::BadReg),
        }
    }

    /// Read every changed register before writing one, because a write could change
    /// another register's source, then install them all.
    fn restore(&self) -> Result<(), UnwindError> {
        // DEVIATION(misaligned-ip, unw_step man page): Unprivileged ISA 20260120 §1.5.
        if !self.frame.pc().is_multiple_of(2) {
            return Err(UnwindError::InvalidIp);
        }
        let mut values = [None; UNW_RISCV_F31 as usize + 1];
        // x0 is immutable (RISC-V psABI, Integer Register Convention).
        for (index, value) in values.iter_mut().enumerate().skip(1) {
            let reg = index as u64;
            let location = self.frame.location(reg);
            // A register the walk left in place, or has no value for, keeps its contents.
            if location != RegisterLocation::Null && location != RegisterLocation::Reg(index as i32)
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
        accessor_result(self.target.write_register(UNW_RISCV_PC, self.frame.pc()))
    }

    fn set_reg(&mut self, reg: u64, value: UnwWord) -> c_int {
        // SP is also the CFA (libunwind-riscv.h).
        // x0 is immutable (RISC-V psABI, Integer Register Convention).
        if reg == SP || reg == UNW_RISCV_X0 as u64 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if reg == PC {
            // unw_set_reg(3): the change belongs to this frame's cursor until unw_resume.
            self.frame.set_pc(value);
            return 0;
        }
        match self.location(reg) {
            RegisterLocation::Reg(reg) => self.target.write_register(reg, value),
            RegisterLocation::Mem(address) => self.target.write_memory(address, value),
            RegisterLocation::Val(_) => UnwindError::ReadOnlyReg.to_c_return(),
            RegisterLocation::Null => UnwindError::BadReg.to_c_return(),
        }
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
                "riscv",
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
    // The pinned RV64 ABI exposes FP values through the FP register accessors
    // while get_save_loc reports UNW_SLT_NONE for those registers.
    let location = if is_fpreg(reg) {
        RegisterLocation::Null
    } else {
        cursor.location(reg as u64)
    };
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
        .and_then(|c| c.frame.try_is_signal_trampoline(&c.target.memory()?))
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn is_plt_entry(cursor: *mut UnwCursor) -> c_int {
    // The pinned RV64 backend reports zero for this query, including for RV64 PLT entries.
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
    // SAFETY: The C caller supplies writable procedure info storage.
    unsafe { pi.write(reunwind_common_riscv::fallback_proc_info(pc)) };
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

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_cabi_common::abi::LocalSpace;

    unsafe extern "C" fn read_reg(
        _: UnwAddrSpacePtr,
        reg: c_int,
        value: *mut UnwWord,
        write: c_int,
        _: *mut c_void,
    ) -> c_int {
        if write != 0 {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        // SAFETY: The caller provides one writable register word.
        unsafe { *value = if reg == UNW_RISCV_PC { 0x1000 } else { 0x8000 } };
        0
    }

    #[test]
    fn typed_cursor_copy_keeps_independent_pc() {
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static SPACE: LocalSpace<CURSOR_WORDS, UnwFpreg> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(read_reg);
            LocalSpace::new(acc, &CACHE)
        };
        let mut cursor = UnwCursor::default();
        // SAFETY: Both cursors use a static address space with no user data.
        unsafe {
            assert_eq!(init_remote(&mut cursor, SPACE.as_ptr(), ptr::null_mut()), 0);
            let mut copy = cursor;
            assert_eq!(set_reg(&mut copy, UNW_RISCV_PC, 0x2000), 0);
            for (c, expected) in [(&mut cursor, 0x1000), (&mut copy, 0x2000)] {
                let mut value = 0;
                assert_eq!(get_reg(c, UNW_RISCV_PC, &mut value), 0);
                assert_eq!(value, expected);
                assert_eq!(get_reg(c, SP as c_int, &mut value), 0);
                assert_eq!(value, 0x8000);
            }
        }
    }

    unsafe extern "C" fn rw_reg(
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
        unsafe { *value = if reg == UNW_RISCV_PC { 0x1000 } else { 0x8000 } };
        0
    }

    unsafe extern "C" fn reentrant_name(
        _: UnwAddrSpacePtr,
        _: UnwWord,
        buf: *mut c_char,
        len: usize,
        off: *mut UnwWord,
        arg: *mut c_void,
    ) -> c_int {
        let cursor = arg.cast::<UnwCursor>();
        let mut pc = 0;
        // Re-enter get_reg and set_reg on the active cursor from get_proc_name.
        // SAFETY: No borrow of `cursor` is live across this callback.
        unsafe {
            assert_eq!(get_reg(cursor, UNW_RISCV_PC, &mut pc), 0);
            assert_eq!(pc, 0x1000);
            assert_eq!(set_reg(cursor, UNW_RISCV_PC, 0x1000), 0);
            if !buf.is_null() && len >= 2 {
                buf.write(b'f' as c_char);
                buf.add(1).write(0);
            }
            if !off.is_null() {
                off.write(0);
            }
        }
        0
    }

    unsafe extern "C" fn reentrant_resume(
        _: UnwAddrSpacePtr,
        cursor: *mut UnwCursor,
        _: *mut c_void,
    ) -> c_int {
        let mut pc = 0;
        // SAFETY: No borrow of `cursor` is live across this callback.
        unsafe {
            assert_eq!(get_reg(cursor, UNW_RISCV_PC, &mut pc), 0);
            assert_eq!(pc, 0x1000);
            assert_eq!(set_reg(cursor, UNW_RISCV_PC, 0x2000), 0);
        }
        0
    }

    #[test]
    fn callbacks_may_reenter_cursor_without_aliasing() {
        static CACHE: reunwind_cabi_common::cache::RsCache =
            reunwind_cabi_common::cache::RsCache::new();
        static SPACE: LocalSpace<CURSOR_WORDS, UnwFpreg> = {
            let mut acc = UnwAccessors::empty();
            acc.access_reg = Some(rw_reg);
            acc.get_proc_name = Some(reentrant_name);
            acc.resume = Some(reentrant_resume);
            LocalSpace::new(acc, &CACHE)
        };
        let mut cursor = UnwCursor::default();
        let cursor_ptr = &raw mut cursor;
        let arg = cursor_ptr.cast::<c_void>();
        // SAFETY: Static address space and live cursor for the test.
        unsafe {
            assert_eq!(init_remote(cursor_ptr, SPACE.as_ptr(), arg), 0);
            let mut name = [0 as c_char; 8];
            let mut off = 99;
            assert_eq!(
                get_proc_name(cursor_ptr, name.as_mut_ptr(), name.len(), &mut off),
                0
            );
            assert_eq!(off, 0);
            assert_eq!(resume(cursor_ptr), 0);
            let mut pc = 0;
            assert_eq!(get_reg(cursor_ptr, UNW_RISCV_PC, &mut pc), 0);
            assert_eq!(pc, 0x2000);
        }
    }
}
