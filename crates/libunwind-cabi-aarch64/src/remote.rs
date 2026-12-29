// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Cursors backed by a foreign AArch64 address space and the caller's accessors.

mod vector;

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use reunwind_arch_aarch64::{Cursor, LR, PC, PSTATE, SP, VG};
use reunwind_cabi_common::addr_space::{self, AccessorMemory, fp_rule_error, register_error};
use reunwind_cabi_common::dwarf;
use reunwind_common_aarch64::{
    CURSOR_WORDS, FPCR, FPSR, UnwAccessors, UnwAddrSpacePtr, UnwCursor, UnwFpreg, UnwProcInfo,
    UnwRegStatesCallback, UnwSaveLoc, UnwSaveLocUnion, UnwTdepSaveLoc, UnwWord, V0, V31,
};
use reunwind_core::{MemoryAccess, UnwSaveLocType, UnwindError};
use reunwind_dwarf::{CfiRegState, RegisterLocation, RegisterReader};

// Internal marker to distinguish an initialized AArch64 cursor in the C buffer.
pub(super) const CURSOR_MAGIC: u64 = u64::from_le_bytes(*b"RUARM64C");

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

    fn memory(self) -> Result<AccessorMemory<CURSOR_WORDS>, UnwindError> {
        // SAFETY: The initialized target holds a live address space and its accessor argument.
        unsafe { AccessorMemory::from_addr_space(self.as_ptr, self.arg) }
    }

    fn instruction_mask(self) -> u64 {
        // libunwind-common.h, ptrauth_insn_mask: a missing callback leaves all bits intact.
        self.accessors().ptrauth_insn_mask.map_or(0, |get_mask| {
            // SAFETY: The optional callback receives its initialized target and argument.
            unsafe { get_mask(self.as_ptr, self.arg) }
        })
    }

    fn procedure_start(self, pc: u64) -> Result<Option<u64>, UnwindError> {
        // DEVIATION(fallback-stop-unwind, unw_create_addr_space man page): When a frame has no
        // CFI, -UNW_ESTOPUNWIND from get_proc_name, from access_mem while scanning an AArch64 leaf
        // or RISC-V/LoongArch prologue, from AArch64 signal vector-record reads, from i386 signal
        // probes or EBP-chain reads, from any accessor probed by the x86-64 heuristics, from RISC-V
        // and s390x signal probes, or from remote dynamic-list reads and searches is returned by
        // unw_step(3), like the same signal from find_proc_info. Interop impact: an accessor that
        // ends the walk this way stops unw_step with -UNW_ESTOPUNWIND without advancing the cursor.
        // Why: libunwind drops these stops in fallback and dynamic-list paths (commits 85558977,
        // c5f1d12c, and 80cf9885); only find_proc_info's stop is documented. unw_create_addr_space(3):
        // the optional get_proc_name accessor reports the distance from the procedure start on success.
        // unw_create_addr_space(3): on success offp gives the distance
        // from the procedure start. A missing or truncated name is optional.
        let Some(get_name) = self.accessors().get_proc_name else {
            return Ok(None);
        };
        let mut name = [0; 256];
        let mut offset = 0;
        // SAFETY: Both outputs are writable and the cursor owns a live target.
        let rc = unsafe {
            get_name(
                self.as_ptr,
                pc,
                name.as_mut_ptr(),
                name.len(),
                &mut offset,
                self.arg,
            )
        };
        match UnwindError::from_c_return(rc) {
            Some(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
            _ if rc != 0 => Ok(None),
            _ => Ok(pc.checked_sub(offset)),
        }
    }

    fn register(self, reg: c_int, value: &mut UnwWord, write: c_int) -> c_int {
        let Some(access) = self.accessors().access_reg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The register accessor receives a valid word pointer and its original argument.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }

    unsafe fn fpreg(self, reg: c_int, value: *mut UnwFpreg, write: c_int) -> c_int {
        if !(V0..=V31).contains(&reg) {
            return UnwindError::BadReg.to_c_return();
        }
        let Some(access) = self.accessors().access_fpreg else {
            return UnwindError::BadReg.to_c_return();
        };
        // SAFETY: The C caller supplies a readable or writable long double as required by write.
        unsafe { access(self.as_ptr, reg, value, write, self.arg) }
    }
}

fn accessor_result(rc: c_int) -> Result<(), UnwindError> {
    if rc == 0 {
        Ok(())
    } else {
        Err(UnwindError::from_c_code(rc).unwrap_or(UnwindError::BadReg))
    }
}

impl RegisterReader for Target {
    fn read_dwarf_reg(&self, reg: u64) -> Result<u64, UnwindError> {
        let reg = c_int::try_from(reg).map_err(|_| UnwindError::BadReg)?;
        if (V0..=V31).contains(&reg) {
            let mut low = [0; 8];
            let vector = self.live_vector(reg).map_err(fp_rule_error)?;
            low.copy_from_slice(&vector.0[..8]);
            return Ok(u64::from_le_bytes(low));
        }
        let mut value = 0;
        match self.register(reg, &mut value, 0) {
            0 => Ok(value),
            rc => Err(register_error(rc)),
        }
    }
}

#[repr(C)]
struct RemoteCursor {
    magic: u64,
    frame: Cursor,
    target: Target,
    pc_location: RegisterLocation,
    stepped: bool,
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
            self.pc_location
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
        let mask = if row.ra_sign_state.is_signed() {
            target.instruction_mask()
        } else {
            0
        };
        self.frame
            .step_dwarf(row, cfi_memory, &memory, &target, Some(mask))
    }

    fn try_step(&mut self) -> Result<bool, UnwindError> {
        let target = self.target;
        let memory = target.memory()?;
        if self.frame.pc() == 0 {
            if !self.frame.is_activation() {
                return Ok(false);
            }
            return self.frame.step_frame_pointer_masked(
                &memory,
                &target,
                None,
                target.instruction_mask(),
            );
        }
        if let Some(stepped) = self.frame.try_step_signal(&memory)? {
            self.pc_location = self.frame.location(PC);
            return Ok(stepped);
        }
        // Unlike the signal path above, a DWARF or frame-pointer step must not refresh
        // the shadow PC location: register 32 keeps the sampled PC while UNW_REG_IP
        // (the X30 alias) follows the unwind (tests/c-abi/test_aarch64_remote.c).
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
            Ok(stepped) => stepped,
            Err(UnwindError::NoInfo) => {
                let start = if self.frame.is_activation() {
                    target.procedure_start(self.frame.pc())?
                } else {
                    None
                };
                self.frame.step_frame_pointer_masked(
                    &memory,
                    &target,
                    start,
                    target.instruction_mask(),
                )
            }
            Err(e) => Err(e),
        }
    }

    fn get_reg(&self, reg: u64) -> Result<UnwWord, UnwindError> {
        // libunwind-aarch64.h aliases the generic IP register to X30.
        if reg == LR {
            return Ok(self.frame.pc());
        }
        // libunwind-aarch64.h exposes FPSR (96) and FPCR (97) as integer registers
        // distinct from AADWARF64 columns 96..=97 (Z0..=Z1). Route them directly to access_reg.
        if reg == FPSR as u64 || reg == FPCR as u64 {
            let mut value = 0;
            accessor_result(self.target.register(reg as c_int, &mut value, 0))?;
            return Ok(value);
        }
        self.read_location(self.location(reg))
    }

    fn read_location(&self, location: RegisterLocation) -> Result<u64, UnwindError> {
        match location {
            RegisterLocation::Val(value) => Ok(value),
            RegisterLocation::Reg(reg) => self.target.read_dwarf_reg(reg as u64),
            RegisterLocation::Mem(address) => self.target.memory()?.read_u64(address),
            RegisterLocation::Null => Err(UnwindError::BadReg),
        }
    }

    fn restore(&self) -> Result<(), UnwindError> {
        // DEVIATION(resume-zero-ip, unw_resume man page): Report an instruction pointer of zero
        // as -UNW_EINVALIDIP.
        // Why: On AArch64, Arm and LoongArch64, libunwind (commit 80cf9885) refuses to resume
        // there too, but returns -UNW_EINVAL, which the man page does not list.
        if self.frame.pc() == 0 {
            return Err(UnwindError::InvalidIp);
        }
        // DEVIATION(misaligned-ip, unw_step man page): Arm ARM A64 requires
        // 4-byte PC alignment; reject misaligned remote resume targets before
        // writing any registers.
        // Why: Executing at a misaligned PC raises an immediate PC alignment fault,
        // matching local AArch64 resume and the RV64/LoongArch64/s390x remote resume checks.
        if !self.frame.pc().is_multiple_of(4) {
            return Err(UnwindError::InvalidIp);
        }
        // Snapshot all changed sources before installing any of them. A CFI
        // rule can redirect one register to another about to be overwritten.
        let mut words = [None; PSTATE as usize + 1];
        for (index, word) in words.iter_mut().enumerate() {
            let reg = index as u64;
            // Linux user_pt_regs stores PC independently of LR. Register 32
            // in the public cursor can still point at the original sample.
            if reg == PC {
                continue;
            }
            let location = self.frame.location(reg);
            if location == RegisterLocation::Null || location == RegisterLocation::Reg(index as i32)
            {
                continue;
            }
            *word = Some(self.read_location(location)?);
        }
        // DEVIATION(aarch64-resume-write-error, unw_resume man page): Reject
        // failed register installations before invoking the resume callback.
        // Why: libunwind (commit 80cf9885) can continue after a failed write.
        // unw_create_addr_space(3) allows the callback to resume immediately.
        // Previous writes may already have reached the stopped thread.
        self.restore_vectors()?;
        for (index, word) in words.into_iter().enumerate() {
            if let Some(mut value) = word {
                accessor_result(self.target.register(index as c_int, &mut value, 1))?;
            }
        }
        let mut pc = self.frame.pc();
        accessor_result(self.target.register(PC as c_int, &mut pc, 1))
    }

    fn set_reg(&mut self, reg: u64, mut value: UnwWord) -> c_int {
        if reg == SP {
            return UnwindError::ReadOnlyReg.to_c_return();
        }
        if reg == VG {
            return UnwindError::BadReg.to_c_return();
        }
        if reg == FPSR as u64 || reg == FPCR as u64 {
            return self.target.register(reg as c_int, &mut value, 1);
        }
        let target = self.target;
        let requested = value;
        let rc = match self.location(reg) {
            RegisterLocation::Reg(src @ V0..=V31) => {
                let mut vector = match target.live_vector(src) {
                    Ok(v) => v,
                    Err(e) => return e.to_c_return(),
                };
                vector.0[..8].copy_from_slice(&value.to_le_bytes());
                // SAFETY: The live vector snapshot preserves the upper lane.
                unsafe { target.fpreg(src, &mut vector, 1) }
            }
            RegisterLocation::Reg(reg) => target.register(reg, &mut value, 1),
            RegisterLocation::Mem(address) => target
                .memory()
                .map_or_else(UnwindError::to_c_return, |memory| {
                    memory.write_word(address, value)
                }),
            RegisterLocation::Val(_) => UnwindError::ReadOnlyReg.to_c_return(),
            RegisterLocation::Null => UnwindError::BadReg.to_c_return(),
        };
        // libunwind-aarch64.h: X30 aliases UNW_REG_IP. Publish the new
        // logical PC only after the backing location accepted the write.
        if rc == 0
            && reg == LR
            && let Err(e) = self.frame.set_reg(PC, requested)
        {
            return e.to_c_return();
        }
        rc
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
    // DEVIATION(foreign-addr-space, unw_create_addr_space man page): Interpret
    // only the public accessor table of another implementation's address
    // space. Reject cursor initialization and private cache, memory and
    // iterator operations with -UNW_EINVAL or a no-op. A Rust generic library
    // gives a foreign base its own local space and searches its remote spaces
    // itself. On Linux, unw_flush_cache works in both directions across mixed
    // pairs: libunwind's flush writes into reserved storage in this library's
    // spaces, and this library's flush forwards foreign spaces to the peer
    // libunwind DSO.
    // Why: unw_create_addr_space(3) publishes only unw_accessors_t; every
    // later field is private, so a mixed install pairing libunwind's local
    // and generic libraries with this library's would otherwise read cache
    // pointers from unrelated bytes.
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
    let frame = match Cursor::new_remote(&target) {
        Ok(frame) => frame,
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: Layout assertions ensure the internal cursor fits the supplied C buffer.
    unsafe {
        cursor.cast::<RemoteCursor>().write(RemoteCursor {
            magic: CURSOR_MAGIC,
            frame,
            target,
            pc_location: RegisterLocation::Reg(PC as c_int),
            stepped: false,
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
            let advanced = reunwind_cabi_common::step_trace::traced(
                "aarch64",
                &mut *c,
                |c| c.frame.pc(),
                RemoteCursor::try_step,
            )?;
            // Mark stepped on actual advancement or when a terminal row installs a
            // caller CFA and clears `activation` (PC zero), not on sample-truncated stops.
            c.stepped |= advanced || (c.frame.pc() == 0 && !c.frame.is_activation());
            Ok(advanced)
        })
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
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
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn set_reg(cursor: *mut UnwCursor, reg: c_int, value: UnwWord) -> c_int {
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
    // SAFETY: The cursor and writable floating-point register are supplied by the C caller.
    match unsafe { RemoteCursor::from_raw(cursor) }.and_then(|c| c.read_vector(reg)) {
        Ok(v) => {
            // SAFETY: The caller provided a writable unw_fpreg_t.
            unsafe { value.write(v) };
            0
        }
        Err(e) => e.to_c_return(),
    }
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn set_fpreg_by_ptr(
    cursor: *mut UnwCursor,
    reg: c_int,
    value: *mut UnwFpreg,
) -> c_int {
    // SAFETY: The trampoline supplies the argument's address in the caller's stack frame.
    match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => {
            // SAFETY: The trampoline keeps the input slot readable through the target call.
            unsafe { c.write_vector(reg, value) }.map_or_else(UnwindError::to_c_return, |()| 0)
        }
        Err(e) => e.to_c_return(),
    }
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
    // The pinned AArch64 ABI exposes the sampled SP as register 31.
    // A computed CFA has no backing slot. A Linux signal save has one.
    // FPSR (96) and FPCR (97) have no DWARF save-location slot (matching the
    // pinned AArch64 library, which returns UNW_SLT_NONE).
    let location = if reg == FPSR || reg == FPCR {
        RegisterLocation::Null
    } else if reg == SP as c_int && !cursor.stepped {
        RegisterLocation::Reg(reg)
    } else {
        cursor
            .frame
            .fpreg_location(reg as u64)
            .map_or_else(|_| cursor.location(reg as u64), |slot| slot.0)
    };
    let (kind, u) = match location {
        RegisterLocation::Reg(regnum) => (UnwSaveLocType::Reg, UnwSaveLocUnion { regnum }),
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
    // SAFETY: The C caller supplies exclusive access to its cursor.
    unsafe { RemoteCursor::from_raw(cursor) }
        .and_then(|c| Ok(c.frame.is_plt_entry(&c.target.memory()?)))
        .map_or_else(UnwindError::to_c_return, c_int::from)
}

/// # Safety
/// `cursor` must point to initialized `unw_cursor_t` storage owned exclusively by the caller for the call. Output pointers must be valid and writable for their element types for the call. All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe fn get_proc_info(cursor: *mut UnwCursor, pi: *mut UnwProcInfo) -> c_int {
    // DEVIATION(remote-dyn-cursor-proc-info, unw_get_proc_info_by_ip man page): Report
    // the registered range, GP, handler and flags of a remote DYNAMIC
    // procedure both by IP and for a cursor. libunwind's by-IP query
    // reports a zero handler and flags. Its cursor query returns
    // -UNW_ENOINFO on AArch64 and Arm. On the other targets it reports one
    // byte at the IP (four on LoongArch64) with zero metadata. Interop
    // impact: both queries agree for JIT frames.
    // Why: unw_get_proc_info_by_ip(3) returns the same kind of information
    // as unw_get_proc_info(), looked up by IP instead of a cursor. Measured
    // against libunwind on every target (commit 7980a47f).

    // SAFETY: The C caller supplies shared access to its cursor.
    let (target, ip) = match unsafe { RemoteCursor::from_raw(cursor) } {
        Ok(c) => (c.target, c.frame.lookup_ip()),
        Err(e) => return e.to_c_return(),
    };
    // SAFETY: The initialized target is live and the output pointer belongs to the caller.
    unsafe { addr_space::get_proc_info_by_ip(target.as_ptr, ip, pi, target.arg) }
}

// SAFETY: The caller owns an initialized cursor and supplies writable
// offset storage if non-null. The lookup borrows the live target.
unsafe fn cursor_name(
    cursor: *mut UnwCursor,
    offset: *mut UnwWord,
    lookup: impl FnOnce(Target, UnwWord, *mut UnwWord) -> c_int,
) -> c_int {
    // SAFETY: The C caller provides shared access to an initialized cursor.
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
    // SAFETY: The cursor retains the target. The caller provides a
    // writable buffer of len bytes and optional offset storage.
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
    // SAFETY: The cursor retains the target. The caller provides a
    // writable buffer of len bytes and optional offset storage.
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
    unsafe {
        dwarf::apply_saved_state(state, |_, row, memory| {
            let advanced = c.apply(row, Some(memory))?;
            c.stepped |= advanced || (c.frame.pc() == 0 && !c.frame.is_activation());
            Ok(advanced)
        })
    }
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
