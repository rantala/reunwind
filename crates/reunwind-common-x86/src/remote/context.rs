// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! GNU/Linux i386 ucontext accessors and kernel signal return.

use crate::{UnwAddrSpacePtr, UnwCursor, UnwFpreg};
use core::ffi::{c_int, c_void};
use reunwind_arch_x86::{
    DWARF_TO_UNW, EAX, ECX, EDX, EIP, ESP, RegisterLocation, linux::greg_offset,
};
use reunwind_core::UnwindError;
use reunwind_os::mem_validate;

use super::RemoteCursor;

/// Read one integer or segment register from a captured i386 Linux `ucontext_t`.
///
/// Returns [`UnwindError::BadReg`] for unknown register numbers or inaccessible
/// context memory, and [`UnwindError::Invalid`] when `context` is zero.
pub(super) fn read_reg(context: usize, reg: c_int) -> Result<u32, UnwindError> {
    // DEVIATION(x86-selector-width, unw_set_reg man page): Read and write
    // only the low halfword of an i386 segment slot, including when a
    // ucontext supplies the interrupted frame directly or through the
    // local address-space register accessor.
    // Why: Linux UAPI asm/sigcontext.h, sigcontext_32 separates the six
    // selectors from their padding. libunwind (commit 80cf9885) exposes and
    // overwrites both halves of the greg even for a single selector.

    // GNU/Linux sys/ucontext.h: uc_mcontext follows uc_flags, uc_link and stack_t.
    let (slot, width) =
        super::signal::greg_slot(context as u64 + 20, reg).ok_or(UnwindError::BadReg)?;
    if context == 0 {
        return Err(UnwindError::Invalid);
    }
    let mut bytes = [0u8; 4];
    mem_validate::read(slot, &mut bytes[..width])
        .then(|| u32::from_ne_bytes(bytes))
        .ok_or(UnwindError::BadReg)
}

/// Write one integer or segment register in a captured i386 Linux `ucontext_t`.
///
/// # Safety
/// When `reg` is a valid i386 general or segment register and `context` is
/// nonzero and points to writable memory, the caller must permit exclusive
/// modification of the selected slot (`2` bytes for segment selectors
/// `44..=49`, `4` bytes otherwise). Invalid register numbers, a zero `context`,
/// and inaccessible or read-only addresses are rejected without writing.
pub(super) unsafe fn write_reg(context: usize, reg: c_int, value: u32) -> Result<(), UnwindError> {
    // GNU/Linux sys/ucontext.h: uc_mcontext follows uc_flags, uc_link and stack_t.
    let (slot, width) =
        super::signal::greg_slot(context as u64 + 20, reg).ok_or(UnwindError::BadReg)?;
    if context == 0 {
        return Err(UnwindError::Invalid);
    }
    // SAFETY: The caller permits exclusive modification of the selected context slot.
    if unsafe { mem_validate::write(slot, &value.to_ne_bytes()[..width]) } {
        Ok(())
    } else {
        Err(UnwindError::BadReg)
    }
}

/// Read or write one integer or segment register in a local cursor's captured context.
///
/// Matches the libunwind local address-space `access_reg` callback contract, where
/// `arg` is an initialized local `unw_cursor_t *`.
///
/// # Safety
/// Invalid registers return `-UNW_EBADREG` before either pointer is inspected.
/// A null `value`, null or misaligned `arg`, mismatched magic word, or live
/// remote cursor returns `-UNW_EINVAL`.
///
/// For a valid i386 general or segment register and non-null `value`:
/// - A non-null aligned `arg` must point to an initialized, readable leading
///   `u32`. If it equals `CURSOR_MAGIC`, the storage must contain a complete,
///   valid `RemoteCursor` initialized by this library. Its target and callback
///   argument must remain live and the caller must have exclusive access to
///   the cursor for this call. The magic word alone cannot validate a cursor.
/// - If `value` is non-null and `arg` identifies a valid local cursor, `value`
///   must be writable when `write == 0` and readable/initialized when `write != 0`.
/// - In write mode, if the cursor's captured context points to writable memory,
///   the caller must permit exclusive modification of the selected context slot.
pub unsafe extern "C" fn access_reg(
    _: UnwAddrSpacePtr,
    reg: c_int,
    value: *mut u32,
    write: c_int,
    arg: *mut c_void,
) -> c_int {
    if super::signal::greg_slot(0, reg).is_none() {
        return UnwindError::BadReg.to_c_return();
    }
    if value.is_null() {
        return UnwindError::Invalid.to_c_return();
    }
    // SAFETY: The caller guarantees a readable initialized magic word for
    // aligned non-null pointers and a valid live cursor whenever it matches.
    let c = match unsafe { RemoteCursor::load(arg.cast()) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    let Some(local) = c.local else {
        return UnwindError::Invalid.to_c_return();
    };
    if write == 0 {
        match read_reg(local.context, reg) {
            Ok(word) => {
                // SAFETY: The caller supplied writable output for this read.
                unsafe { value.write(word) };
                0
            }
            Err(e) => e.to_c_return(),
        }
    } else {
        // SAFETY: The caller supplied initialized input and permits exclusive
        // modification of the selected context slot.
        match unsafe { write_reg(local.context, reg, value.read()) } {
            Ok(()) => 0,
            Err(e) => e.to_c_return(),
        }
    }
}

// The pinned i386 local address-space accessor supplies no floating registers.
// Signal-frame FP spills are exposed as memory locations by the cursor itself.
/// Return the i386 local accessor’s bad-register result for floating-point registers.
///
/// # Safety
/// This callback ignores its arguments.
pub unsafe extern "C" fn access_fpreg(
    _: UnwAddrSpacePtr,
    _: c_int,
    _: *mut UnwFpreg,
    _: c_int,
    _: *mut c_void,
) -> c_int {
    UnwindError::BadReg.to_c_return()
}

/// Restore a live i386 cursor through the kernel signal frame or the local
/// library's ordinary context-restoration routine.
///
/// # Safety
/// The cursor must denote a valid continuation on this thread. The supplied
/// function must implement the i386 libunwind setcontext ABI.
pub unsafe fn resume_local(
    cursor: *mut UnwCursor,
    setcontext: unsafe extern "C" fn(*const c_void) -> c_int,
) -> c_int {
    // SAFETY: The caller supplied a cursor initialized by this backend.
    let mut c = match unsafe { RemoteCursor::load(cursor) } {
        Ok(c) => c,
        Err(e) => return e.to_c_return(),
    };
    let Some(local) = c.local else {
        return UnwindError::Invalid.to_c_return();
    };
    // DEVIATION(x86-resume-write-error, unw_resume man page): Return register-recovery,
    // MXCSR-validation and signal-frame installation errors before invoking setcontext
    // or sigreturn.
    // Why: The i386 libunwind (commit 80cf9885) ignores failed register restores on resume.
    // Snapshot the sources before writing to a possibly aliased signal frame.
    // The frame used for sigreturn can outlive the interrupted activation.
    let mut registers = [None; DWARF_TO_UNW.len()];
    for (column, reg) in DWARF_TO_UNW.into_iter().enumerate() {
        let dwarf = column as u64;
        match c.get_reg(reg) {
            Ok(0) if dwarf == EIP => return UnwindError::InvalidIp.to_c_return(),
            Ok(0) if dwarf == ESP => return UnwindError::BadFrame.to_c_return(),
            Ok(value) => registers[column] = Some(value),
            // Intel386 psABI §2.2.1. A caller need not recover volatile
            // registers. An explicit exception argument above still wins.
            Err(UnwindError::BadReg)
                if !c.frame.is_activation()
                    && matches!(dwarf, EAX | ECX | EDX)
                    && c.frame.location(dwarf) == RegisterLocation::Null => {}
            Err(e) => return e.to_c_return(),
        }
    }
    let simd = match c.simd_snapshot() {
        Ok(state) => state,
        Err(e) => return e.to_c_return(),
    };
    // Without a signal frame, setcontext restores no flags, x87 state or selectors.
    let others = if c.signal.is_some() {
        match c.other_snapshot(|_| Ok(true)) {
            Ok(state) => state,
            Err(e) => return e.to_c_return(),
        }
    } else {
        super::saves::Snapshot::default()
    };
    if simd.mask & (1 << 8) != 0 && !valid_mxcsr(simd.mxcsr) {
        return UnwindError::BadReg.to_c_return();
    }
    // Intended: only a signal frame reached by stepping resumes through sigreturn. A cursor
    // initialized from a signal context with UNW_INIT_SIGNAL_FRAME restores neither EFLAGS
    // nor XMM/MXCSR, as in libunwind: that context need not be the kernel's live frame.
    // See docs/intended-behaviour.md.
    if let Some(signal) = c.signal {
        // Linux arch/x86/kernel/signal_32.c reads sigcontext at ESP for
        // sigreturn and ESP + 160 for rt_sigreturn.
        let (sp, nr) = if signal.realtime {
            let Some(sp) = signal.sigcontext.checked_sub(160) else {
                return UnwindError::BadFrame.to_c_return();
            };
            (sp, 173)
        } else {
            (signal.sigcontext, 119)
        };
        // SAFETY: This thread owns the live frame. Keep the saved mask,
        // selectors, extension pointer and alternate-stack descriptor.
        if let Err(e) = install_signal(signal, registers, &simd, &others, |addr, bytes| unsafe {
            mem_validate::write(addr, bytes)
        }) {
            return e.to_c_return();
        }
        c.release_claim();
        // SAFETY: This state was recovered from a recognized live signal frame.
        unsafe { sigreturn(sp as usize, nr) }
    }
    // GNU/Linux sys/ucontext.h. Ordinary restoration needs the prefix
    // through mcontext.fpregs and has no saved volatile slots to retain.
    let mut uc = [0u32; 25];
    for (reg, value) in DWARF_TO_UNW.into_iter().zip(registers) {
        let offset = greg_offset(reg).unwrap_or_default() as usize;
        uc[(20 + offset) / 4] = value.unwrap_or_default();
    }
    // GNU/Linux sys/ucontext.h: offset 96 is uc_mcontext.fpregs; preserve it for setcontext.
    // The signal mask starts at offset 108 (uc_sigmask) and is restored only by sigreturn.
    uc[96 / 4] = mem_validate::read_u32(local.context as u64 + 96).unwrap_or(0);
    c.release_claim();
    if simd.mask != 0 {
        // SAFETY: The snapshot and context are live through the tail call.
        return unsafe { restore_simd(uc.as_ptr().cast(), &simd, setcontext) };
    }
    // SAFETY: The register collection above populated the fields used by setcontext.
    unsafe { setcontext(uc.as_ptr().cast()) }
}

// A failed resume returns to the handler, which may still return via
// this very frame. Save all affected slots, including the original bytes
// of a store that could fail after a partial transfer.
fn install_signal(
    signal: super::SignalFrame,
    registers: [Option<u32>; DWARF_TO_UNW.len()],
    simd: &super::simd::Snapshot,
    others: &super::saves::Snapshot,
    mut write: impl FnMut(u64, &[u8]) -> bool,
) -> Result<(), UnwindError> {
    #[derive(Clone, Copy, Default)]
    struct Edit {
        addr: u64,
        width: usize,
        before: [u8; 16],
        after: [u8; 16],
    }
    // Intel386 psABI §2.4.2, Table 2.14. GPRs, MXCSR, eight XMMs, EFLAGS, eight STs, FCW, FSW
    // and six selectors.
    let mut edits = [Edit::default(); DWARF_TO_UNW.len() + 1 + 8 + 17];
    let mut count = 0;
    let mut stage = |reg, bytes: &[u8]| {
        let (addr, width) = super::signal::slot(signal, reg, |addr| {
            mem_validate::read_u32(addr).ok_or(UnwindError::BadFrame)
        })?
        .ok_or(UnwindError::BadReg)?;
        let edit = &mut edits[count];
        if width != bytes.len() || !mem_validate::read(addr, &mut edit.before[..width]) {
            return Err(UnwindError::BadFrame);
        }
        edit.addr = addr;
        edit.width = width;
        edit.after[..width].copy_from_slice(bytes);
        count += 1;
        Ok(())
    };
    if simd.mask & (1 << 8) != 0 {
        stage(super::simd::MXCSR, &simd.mxcsr.to_ne_bytes())?;
    }
    for (i, value) in simd.xmm.iter().enumerate() {
        if simd.mask & (1 << i) != 0 {
            stage(crate::XMM0 + i as i32, &value.0)?;
        }
    }
    // DEVIATION(x86-signal-eflags, unw_resume man page): Stage explicit saves including
    // EFLAGS into the live sigcontext before sigreturn.
    // Why: The i386 libunwind (commit 80cf9885) omits EFLAGS on resume, so a resumed
    // conditional branch can take the wrong path.
    others.each(|reg, value| match value {
        // Linux asm/sigcontext.h: a selector has a two-byte slot, EFLAGS, cw and sw four.
        super::saves::Saved::Word(word) => {
            stage(reg, &word.to_ne_bytes()[..if reg >= 44 { 2 } else { 4 }])
        }
        super::saves::Saved::X87(value) => stage(reg, &value.0[..10]),
    })?;
    for (reg, value) in DWARF_TO_UNW.into_iter().zip(registers) {
        if let Some(value) = value {
            stage(reg, &value.to_ne_bytes())?;
        }
    }
    for (i, edit) in edits[..count].iter().enumerate() {
        if !write(edit.addr, &edit.after[..edit.width]) {
            // Best effort if the OS has also revoked earlier mappings.
            for undo in edits[..=i].iter().rev() {
                write(undo.addr, &undo.before[..undo.width]);
            }
            return Err(UnwindError::BadFrame);
        }
    }
    Ok(())
}

// Intel SDM Vol. 1 §11.6.6 and Vol. 2 FXSAVE. Check MXCSR_MASK
// before modifying either kind of continuation, including sigreturn.
fn valid_mxcsr(value: u32) -> bool {
    #[repr(align(16))]
    struct Fx([u32; 128]);
    let mut fx = Fx([0; 128]);
    // SAFETY: The i686 target supports SSE. The 16-byte aligned, writable
    // area accommodates the entire 512-byte FXSAVE image.
    unsafe {
        core::arch::asm!("fxsave [{}]", in(reg) fx.0.as_mut_ptr(), options(nostack, preserves_flags));
    }
    let mask = if fx.0[7] == 0 { 0xffbf } else { fx.0[7] };
    value & !mask == 0
}

// SAFETY: The caller provides a complete snapshot and a live setcontext
// continuation. Tail-call setcontext so no compiler code can clobber XMM.
#[unsafe(naked)]
unsafe extern "C" fn restore_simd(
    _: *const c_void,
    _: &super::simd::Snapshot,
    _: unsafe extern "C" fn(*const c_void) -> c_int,
) -> c_int {
    // Intel386 psABI §2.2.3 and Intel SDM Vol. 2, MOVUPS and LDMXCSR.
    core::arch::naked_asm!(
        "mov edx, [esp+8]",
        "test byte ptr [edx+1], 1",
        "jz 2f",
        "ldmxcsr [edx+4]",
        "2:",
        "test byte ptr [edx], 1",
        "jz 5f",
        "movups xmm0, [edx+8]",
        "5:",
        "test byte ptr [edx], 2",
        "jz 5f",
        "movups xmm1, [edx+24]",
        "5:",
        "test byte ptr [edx], 4",
        "jz 5f",
        "movups xmm2, [edx+40]",
        "5:",
        "test byte ptr [edx], 8",
        "jz 5f",
        "movups xmm3, [edx+56]",
        "5:",
        "test byte ptr [edx], 16",
        "jz 5f",
        "movups xmm4, [edx+72]",
        "5:",
        "test byte ptr [edx], 32",
        "jz 5f",
        "movups xmm5, [edx+88]",
        "5:",
        "test byte ptr [edx], 64",
        "jz 5f",
        "movups xmm6, [edx+104]",
        "5:",
        "test byte ptr [edx], 128",
        "jz 5f",
        "movups xmm7, [edx+120]",
        "5:",
        "jmp dword ptr [esp+12]",
    )
}

// SAFETY: sp is the kernel restore stack, nr is the corresponding i386 syscall.
#[unsafe(naked)]
unsafe extern "C" fn sigreturn(_: usize, _: u32) -> ! {
    // Linux arch/x86/entry/syscalls/syscall_32.tbl and signal_32.c.
    core::arch::naked_asm!(
        "mov eax, [esp + 8]",
        "mov esp, [esp + 4]",
        "int 0x80",
        "ud2"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UnwAccessors, native::LocalSpace};
    use core::ptr;

    static TEST_LOCAL_CACHE: reunwind_cabi_common::cache::RsCache =
        reunwind_cabi_common::cache::RsCache::new();
    static TEST_LOCAL_SPACE: LocalSpace = LocalSpace::new(UnwAccessors::empty(), &TEST_LOCAL_CACHE);

    unsafe extern "C" fn stub_remote_reg(
        _: UnwAddrSpacePtr,
        _: c_int,
        value: *mut u32,
        write: c_int,
        _: *mut c_void,
    ) -> c_int {
        if write == 0 && !value.is_null() {
            // SAFETY: `init_remote` supplies a writable word for reads.
            unsafe { value.write(0) };
        }
        0
    }

    static TEST_REMOTE_CACHE: reunwind_cabi_common::cache::RsCache =
        reunwind_cabi_common::cache::RsCache::new();
    static TEST_REMOTE_SPACE: LocalSpace = LocalSpace::new(
        UnwAccessors {
            access_reg: Some(stub_remote_reg),
            ..UnwAccessors::empty()
        },
        &TEST_REMOTE_CACHE,
    );

    fn make_local_cursor(uc: &mut [u32; 25]) -> UnwCursor {
        let mut cursor = UnwCursor::default();
        // SAFETY: `cursor` is writable, `TEST_LOCAL_SPACE` is process-static, and `uc`
        // covers the full i386 gregset prefix.
        let rc = unsafe {
            super::super::init_local(
                &mut cursor,
                TEST_LOCAL_SPACE.as_ptr(),
                uc.as_mut_ptr().cast(),
                0,
                false,
            )
        };
        assert_eq!(rc, 0);
        cursor
    }

    #[test]
    fn failed_signal_store_restores_prior_and_partial_slots() {
        // Linux asm/sigcontext.h, sigcontext_32 and _fpstate_32.
        let mut sc = [0x5555_5555u32; 22];
        let mut fp = [0u32; 128];
        sc[76 / 4] = fp.as_mut_ptr() as u32;
        let signal = super::super::SignalFrame {
            sigcontext: sc.as_mut_ptr() as u64,
            realtime: true,
        };
        let mut simd = super::super::simd::Snapshot {
            mask: (1 << 8) | 1,
            mxcsr: 0x1f80,
            ..Default::default()
        };
        simd.xmm[0].0.fill(0x33);
        let mut writes = 0;
        let result = install_signal(
            signal,
            [Some(1); DWARF_TO_UNW.len()],
            &simd,
            &Default::default(),
            |addr, bytes| {
                writes += 1;
                // Fail halfway through the first general register.
                let partial = writes == 3;
                let data = if partial { &bytes[..2] } else { bytes };
                // SAFETY: The signal and FP buffers are writable test storage.
                assert!(unsafe { mem_validate::write(addr, data) });
                !partial
            },
        );
        assert_eq!(result, Err(UnwindError::BadFrame));
        assert_eq!(writes, 6);
        assert_eq!(fp, [0; 128]);
        assert_eq!(
            sc[greg_offset(DWARF_TO_UNW[0]).unwrap() as usize / 4],
            0x5555_5555
        );
    }

    #[test]
    fn context_reg_selector_width() {
        let mut uc = [0u32; 25];
        for reg in 44..=49 {
            let idx = (20 + greg_offset(reg).unwrap() as usize) / 4;
            uc[idx] = 0x5a5a_1234;

            assert_eq!(read_reg(uc.as_ptr() as usize, reg), Ok(0x0000_1234));
            assert_eq!(
                // SAFETY: `uc` is exclusively borrowed for this write.
                unsafe { write_reg(uc.as_mut_ptr() as usize, reg, 0x1122_4321) },
                Ok(())
            );
            assert_eq!(uc[idx], 0x5a5a_4321);
            assert_eq!(read_reg(uc.as_ptr() as usize, reg), Ok(0x0000_4321));
        }

        // Addresses below MIN_USER_ADDR and overflowing the 32-bit address space
        // are rejected by `mem_validate::user_range` before any kernel transfer.
        for bad_addr in [0x100usize, usize::MAX] {
            for reg in [0, 44] {
                assert_eq!(read_reg(bad_addr, reg), Err(UnwindError::BadReg));
                assert_eq!(
                    // SAFETY: `bad_addr` is rejected by `mem_validate::user_range` without writing.
                    unsafe { write_reg(bad_addr, reg, 0x1122_4321) },
                    Err(UnwindError::BadReg)
                );
            }
        }
        assert_eq!(read_reg(0, 0), Err(UnwindError::Invalid));
        assert_eq!(read_reg(0, -1), Err(UnwindError::BadReg));
        // SAFETY: Zero context and invalid registers are rejected without writing.
        unsafe {
            assert_eq!(write_reg(0, 44, 0), Err(UnwindError::Invalid));
            assert_eq!(write_reg(0, -1, 0), Err(UnwindError::BadReg));
        }
    }

    fn cursor_bytes(cursor: &UnwCursor) -> [u8; size_of::<UnwCursor>()] {
        let mut bytes = [0u8; size_of::<UnwCursor>()];
        assert!(mem_validate::read(
            ptr::from_ref(cursor) as usize as u64,
            &mut bytes
        ));
        bytes
    }

    #[test]
    fn access_reg_selector_width() {
        let mut uc = [0u32; 25];
        let mut cursor = make_local_cursor(&mut uc);
        let cursor_before = cursor_bytes(&cursor);

        for reg in 44..=49 {
            let idx = (20 + greg_offset(reg).unwrap() as usize) / 4;
            uc[idx] = 0x5a5a_1234;

            let mut out = 0xdead_beef;
            // SAFETY: `cursor` is an initialized local cursor backed by `uc`, and `out` is writable.
            let rc = unsafe {
                access_reg(
                    ptr::null_mut(),
                    reg,
                    &mut out,
                    0,
                    (&mut cursor as *mut UnwCursor).cast(),
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(out, 0x0000_1234);

            let mut update = 0x1122_4321;
            // SAFETY: `cursor` is an initialized local cursor, `uc` is exclusively owned,
            // and `update` is initialized.
            let rc = unsafe {
                access_reg(
                    ptr::null_mut(),
                    reg,
                    &mut update,
                    1,
                    (&mut cursor as *mut UnwCursor).cast(),
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(uc[idx], 0x5a5a_4321);

            out = 0xdead_beef;
            // SAFETY: `cursor` is an initialized local cursor backed by `uc`, and `out` is writable.
            let rc = unsafe {
                access_reg(
                    ptr::null_mut(),
                    reg,
                    &mut out,
                    0,
                    (&mut cursor as *mut UnwCursor).cast(),
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(out, 0x0000_4321);
            assert_eq!(cursor_bytes(&cursor), cursor_before);
        }
    }

    #[test]
    fn access_reg_full_width_gprs() {
        let mut uc = [0u32; 25];
        let mut cursor = make_local_cursor(&mut uc);
        let cursor_before = cursor_bytes(&cursor);

        for reg in 0..=10 {
            let idx = (20 + greg_offset(reg).unwrap() as usize) / 4;
            let initial = 0x89ab_cdef ^ (reg as u32 * 0x0101_0101);
            let updated = 0x1357_9bdf ^ (reg as u32 * 0x0202_0202);
            uc[idx] = initial;

            let mut out = 0;
            // SAFETY: `cursor` is an initialized local cursor backed by `uc`, and `out` is writable.
            let rc = unsafe {
                access_reg(
                    ptr::null_mut(),
                    reg,
                    &mut out,
                    0,
                    (&mut cursor as *mut UnwCursor).cast(),
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(out, initial);

            let mut write_val = updated;
            // SAFETY: `cursor` is an initialized local cursor, `uc` is exclusively owned,
            // and `write_val` is initialized.
            let rc = unsafe {
                access_reg(
                    ptr::null_mut(),
                    reg,
                    &mut write_val,
                    1,
                    (&mut cursor as *mut UnwCursor).cast(),
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(uc[idx], updated);
            assert_eq!(cursor_bytes(&cursor), cursor_before);
        }
    }

    #[test]
    fn access_reg_error_precedence() {
        let mut uc = [0u32; 25];
        let mut cursor = make_local_cursor(&mut uc);
        // SAFETY: `UnwCursor` is a `#[repr(C)]` array of `MaybeUninit<u32>`, so all-zeros is valid
        // and initializes the leading magic word required by `access_reg`.
        let mut zeroed: UnwCursor = unsafe { core::mem::zeroed() };
        // SAFETY: Same as `zeroed`, with a non-zero non-magic leading word.
        let mut bad_magic: UnwCursor = unsafe { core::mem::zeroed() };
        bad_magic.opaque[0] = core::mem::MaybeUninit::new(0x1234_5678);
        let mut remote = UnwCursor::default();
        assert_eq!(
            // SAFETY: `remote` is writable and `TEST_REMOTE_SPACE` is process-static.
            unsafe {
                super::super::init_remote(&mut remote, TEST_REMOTE_SPACE.as_ptr(), ptr::null_mut())
            },
            0
        );

        let mut word = 0xdead_beef;
        let bad_reg = UnwindError::BadReg.to_c_return();
        let invalid = UnwindError::Invalid.to_c_return();

        // Invalid register takes precedence over null value/arg.
        for reg in [-1, 11, 50, 52, 999] {
            // SAFETY: `access_reg`'s contract permits invalid register numbers with any pointers.
            unsafe {
                assert_eq!(
                    access_reg(
                        ptr::null_mut(),
                        reg,
                        &mut word,
                        0,
                        (&mut cursor as *mut UnwCursor).cast()
                    ),
                    bad_reg
                );
                assert_eq!(
                    access_reg(ptr::null_mut(), reg, ptr::null_mut(), 0, ptr::null_mut()),
                    bad_reg
                );
                assert_eq!(
                    access_reg(ptr::null_mut(), reg, ptr::null_mut(), 1, ptr::null_mut()),
                    bad_reg
                );
            }
        }

        // Null value, null arg, zeroed/non-magic cursor, and non-local remote cursor yield
        // -UNW_EINVAL.
        for reg in [0, 44] {
            for write in [0, 1] {
                // SAFETY: `access_reg`'s contract permits null, initialized non-cursor (zeroed or
                // wrong magic), and non-local `UnwCursor` buffers and rejects them with
                // `-UNW_EINVAL`.
                unsafe {
                    assert_eq!(
                        access_reg(
                            ptr::null_mut(),
                            reg,
                            ptr::null_mut(),
                            write,
                            (&mut cursor as *mut UnwCursor).cast()
                        ),
                        invalid
                    );
                    assert_eq!(
                        access_reg(ptr::null_mut(), reg, &mut word, write, ptr::null_mut()),
                        invalid
                    );
                    assert_eq!(
                        access_reg(
                            ptr::null_mut(),
                            reg,
                            &mut word,
                            write,
                            (&mut zeroed as *mut UnwCursor).cast()
                        ),
                        invalid
                    );
                    assert_eq!(
                        access_reg(
                            ptr::null_mut(),
                            reg,
                            &mut word,
                            write,
                            (&mut bad_magic as *mut UnwCursor).cast()
                        ),
                        invalid
                    );
                    assert_eq!(
                        access_reg(
                            ptr::null_mut(),
                            reg,
                            &mut word,
                            write,
                            (&mut remote as *mut UnwCursor).cast()
                        ),
                        invalid
                    );
                }
            }
        }
    }

    #[test]
    fn resume_local_rejects_zero_eip_with_invalid_ip_and_zero_esp_with_bad_frame() {
        unsafe extern "C" fn unreachable_setcontext(_: *const c_void) -> c_int {
            panic!("setcontext must not be called for zero EIP or ESP");
        }
        let eip_idx = (20 + greg_offset(DWARF_TO_UNW[EIP as usize]).unwrap() as usize) / 4;
        let esp_idx = (20 + greg_offset(DWARF_TO_UNW[ESP as usize]).unwrap() as usize) / 4;
        for (zero_eip, expected) in [
            (true, UnwindError::InvalidIp),
            (false, UnwindError::BadFrame),
        ] {
            let mut uc = [0u32; 25];
            uc[eip_idx] = if zero_eip { 0 } else { 0x1000 };
            uc[esp_idx] = if zero_eip { 0x2000 } else { 0 };
            let mut cursor = make_local_cursor(&mut uc);
            // SAFETY: `cursor` is an initialized local cursor backed by `uc`.
            let rc = unsafe { resume_local(&mut cursor, unreachable_setcontext) };
            assert_eq!(rc, expected.to_c_return(), "zero_eip={zero_eip}");
        }
    }
}
