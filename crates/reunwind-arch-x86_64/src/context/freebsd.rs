// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! FreeBSD amd64 `ucontext_t` and signal frame.

#[cfg(target_arch = "x86_64")]
use core::ffi::{c_int, c_void};

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_os::mem_validate;
use reunwind_os::sigtramp::SignalTrampoline;

/// Offset of `uc_mcontext`, after the 16 bytes of `uc_sigmask` (`<sys/_ucontext.h>`).
const MCONTEXT: u64 = 16;

/// Offsets of the registers in `ucontext_t` by DWARF number (`mcontext_t` in
/// `<x86/ucontext.h>`, AMD64 psABI v1.0 §3.6.2).
pub(crate) const REG_OFFSETS: [u64; 17] = [
    MCONTEXT + 56,  // 0: RAX
    MCONTEXT + 24,  // 1: RDX
    MCONTEXT + 32,  // 2: RCX
    MCONTEXT + 64,  // 3: RBX
    MCONTEXT + 16,  // 4: RSI
    MCONTEXT + 8,   // 5: RDI
    MCONTEXT + 72,  // 6: RBP
    MCONTEXT + 184, // 7: RSP
    MCONTEXT + 40,  // 8: R8
    MCONTEXT + 48,  // 9: R9
    MCONTEXT + 80,  // 10: R10
    MCONTEXT + 88,  // 11: R11
    MCONTEXT + 96,  // 12: R12
    MCONTEXT + 104, // 13: R13
    MCONTEXT + 112, // 14: R14
    MCONTEXT + 120, // 15: R15
    MCONTEXT + 160, // 16: RIP
];

/// Offset of `mc_rflags` inside `ucontext_t` (`mcontext_t` in `<x86/ucontext.h>`).
pub(crate) const RFLAGS_OFFSET: u64 = MCONTEXT + 176;

/// Offset of `mc_len`, which `setcontext(2)` and `sigreturn(2)` compare with the size of
/// `mcontext_t`.
const LEN_OFFSET: u64 = MCONTEXT + 200;
const MCONTEXT_SIZE: u64 = 800;
/// Offset of `mc_ownedfp`.
const OWNEDFP_OFFSET: u64 = MCONTEXT + 216;
/// `_MC_FPOWNED_FPU` and `_MC_FPOWNED_PCB`: `mc_fpstate` holds the FPU state.
const FPOWNED: core::ops::RangeInclusive<u64> = 0x2_0001..=0x2_0002;
/// Offset of `mc_fpstate`, an `FXSAVE` area.
const FPSTATE_OFFSET: u64 = MCONTEXT + 224;

#[cfg(all(target_os = "freebsd", target_arch = "x86_64"))]
const _: () = {
    use core::mem::offset_of;
    use libc::{mcontext_t, ucontext_t};
    assert!(offset_of!(ucontext_t, uc_mcontext) as u64 == MCONTEXT);
    assert!(size_of::<mcontext_t>() as u64 == MCONTEXT_SIZE);
    let offsets = [
        offset_of!(mcontext_t, mc_rax),
        offset_of!(mcontext_t, mc_rdx),
        offset_of!(mcontext_t, mc_rcx),
        offset_of!(mcontext_t, mc_rbx),
        offset_of!(mcontext_t, mc_rsi),
        offset_of!(mcontext_t, mc_rdi),
        offset_of!(mcontext_t, mc_rbp),
        offset_of!(mcontext_t, mc_rsp),
        offset_of!(mcontext_t, mc_r8),
        offset_of!(mcontext_t, mc_r9),
        offset_of!(mcontext_t, mc_r10),
        offset_of!(mcontext_t, mc_r11),
        offset_of!(mcontext_t, mc_r12),
        offset_of!(mcontext_t, mc_r13),
        offset_of!(mcontext_t, mc_r14),
        offset_of!(mcontext_t, mc_r15),
        offset_of!(mcontext_t, mc_rip),
    ];
    let mut reg = 0;
    while reg < offsets.len() {
        assert!(MCONTEXT + offsets[reg] as u64 == REG_OFFSETS[reg]);
        reg += 1;
    }
    assert!(MCONTEXT + offset_of!(mcontext_t, mc_rflags) as u64 == RFLAGS_OFFSET);
    assert!(MCONTEXT + offset_of!(mcontext_t, mc_len) as u64 == LEN_OFFSET);
    assert!(MCONTEXT + offset_of!(mcontext_t, mc_ownedfp) as u64 == OWNEDFP_OFFSET);
    assert!(MCONTEXT + offset_of!(mcontext_t, mc_fpstate) as u64 == FPSTATE_OFFSET);
};

/// Size of the context through the FPU controls.
pub(crate) const RESUME_BYTES: usize = FPSTATE_OFFSET as usize + 32;

/// Address of the FPU state in the context at `uc`, or 0 if it holds none. `None` means that
/// the context is not readable.
pub(crate) fn fp_state(uc: u64) -> Option<u64> {
    let owned = mem_validate::read_u64(uc.checked_add(OWNEDFP_OFFSET)?)?;
    let fp = uc.checked_add(FPSTATE_OFFSET)?;
    Some(if FPOWNED.contains(&owned) { fp } else { 0 })
}

/// Store a copy of the FPU controls in the context `out`.
pub(crate) fn set_fp_controls(out: &mut [u8; RESUME_BYTES], controls: &[u8; 28]) {
    let (owned, fp) = (OWNEDFP_OFFSET as usize, FPSTATE_OFFSET as usize);
    out[owned..owned + 8].copy_from_slice(&FPOWNED.start().to_ne_bytes());
    out[fp..fp + controls.len()].copy_from_slice(controls);
}

/// Whether the kernel can read the whole context back and accepts its size.
pub(crate) fn is_restorable(uc: u64) -> bool {
    // `sys_sigreturn` copies the whole `ucontext_t`.
    const UCONTEXT_SIZE: usize = 880;
    mem_validate::is_readable(uc, UCONTEXT_SIZE)
        && uc.checked_add(LEN_OFFSET).and_then(mem_validate::read_u64) == Some(MCONTEXT_SIZE)
}

/// Offset of `sf_uc` in `struct sigframe` (`<machine/sigframe.h>`), after the handler's address
/// and padding.
const SIGFRAME_UC: u64 = 16;

/// The trampoline after its call to the handler (`sys/amd64/amd64/sigtramp.S`), with the
/// distance from `%rsp` to the start of the frame at each instruction.
///
/// `lea 16(%rsp), %rdi; push $0; mov $417, %rax; syscall` (`SYS_sigreturn`,
/// `<sys/syscall.h>`).
const SIGRETURN_INSNS: [u8; 16] = [
    0x48, 0x8d, 0x7c, 0x24, 0x10, 0x6a, 0x00, 0x48, 0xc7, 0xc0, 0xa1, 0x01, 0x00, 0x00, 0x0f, 0x05,
];
const SIGRETURN_BOUNDARIES: [(u64, u64); 4] = [(0, 0), (5, 0), (7, 8), (14, 8)];

/// Detect the signal trampoline by its code. Returns the distance from `%rsp` to the
/// `ucontext_t` of its frame.
///
/// The kernel's vDSO supplies CFI, so this is for address spaces that do not find it.
pub(crate) fn trampoline_context(
    mem: &dyn MemoryAccess,
    ip: u64,
    _rsp: impl FnOnce() -> Result<u64, UnwindError>,
) -> Result<Option<u64>, UnwindError> {
    if ip == 0 {
        return Ok(None);
    }
    let first = match mem.read_u8(ip) {
        Ok(byte) => byte,
        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
        Err(_) => return Ok(None),
    };
    for (at, pushed) in SIGRETURN_BOUNDARIES {
        if SIGRETURN_INSNS[at as usize] != first {
            continue;
        }
        let Some(start) = ip.checked_sub(at) else {
            continue;
        };
        let mut matched = true;
        for (off, &byte) in SIGRETURN_INSNS.iter().enumerate() {
            let Some(addr) = start.checked_add(off as u64) else {
                matched = false;
                break;
            };
            match mem.read_u8(addr) {
                Ok(b) if b == byte => {}
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Ok(_) | Err(_) => {
                    matched = false;
                    break;
                }
            }
        }
        if matched {
            return Ok(Some(pushed + SIGFRAME_UC));
        }
    }
    Ok(None)
}

/// Address of the `ucontext_t` of a signal frame that CFI has stepped through, or 0.
/// `rip_slot` is where the frame saved the interrupted IP. The trampoline moves `%rsp`.
pub(crate) fn unwound_context(_rsp: Option<u64>, rip_slot: Option<u64>) -> u64 {
    rip_slot
        .and_then(|slot| slot.checked_sub(REG_OFFSETS[16]))
        .unwrap_or(0)
}

/// The CFA of the trampoline is the start of `struct sigframe`, not the interrupted stack
/// pointer.
pub(crate) const SIGNAL_CFA_IS_SP: bool = false;

/// Whether `uc` is the context the kernel passed to a running signal handler.
///
/// The trampoline calls the handler with the stack pointer at the frame, so the return address
/// lies just below it. A standalone capture or a copy lacks this layout.
pub(crate) fn live_signal_context(uc: u64) -> bool {
    let ra = uc
        .checked_sub(SIGFRAME_UC + 8)
        .and_then(mem_validate::read_u64);
    // SAFETY: `getpid` has no preconditions.
    let pid = unsafe { libc::getpid() };
    ra.is_some_and(|ra| SignalTrampoline::query(pid).is_some_and(|code| code.contains(ra)))
}

/// `SYS_sigreturn` (`<sys/syscall.h>`).
#[cfg(target_arch = "x86_64")]
const SYS_SIGRETURN: u32 = 417;

/// Resume the context saved in a signal frame with `sigreturn(2)`.
///
/// The kernel restores the general-purpose registers, `%rip`, `%rflags`, the FPU state and the
/// signal mask in one step, and only then delivers pending signals.
///
/// # Safety
///
/// `uc` must be the `ucontext_t` of a live signal frame of the calling thread, laid out as
/// the kernel wrote it. The current stack is abandoned.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn sigreturn_x86_64(_uc: u64) -> ! {
    core::arch::naked_asm!(
        "mov eax, {nr}",
        "syscall",
        "ud2",
        nr = const SYS_SIGRETURN,
    );
}

/// Capture the caller's general-purpose registers, stack pointer, return IP, x87 control word
/// and MXCSR in a FreeBSD amd64 `ucontext_t` (`_Ux86_64_getcontext`, AMD64 psABI v1.0 §3.2.1).
///
/// See [`REG_OFFSETS`] for the layout. Of the FPU state, only the two control slots in
/// `mc_fpstate` are saved, and `mc_ownedfp` marks them as present. `mc_len` is zero, so that
/// `setcontext(2)` rejects this partial context instead of loading the rest of `mc_fpstate`.
///
/// # Safety
///
/// `uc` must point to writable storage at least the size of `ucontext_t`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn getcontext_x86_64(_uc: *mut c_void) -> c_int {
    core::arch::naked_asm!(
        "test rdi, rdi",
        "jz 2f",
        "mov [rdi + 24], rdi",
        "mov [rdi + 32], rsi",
        "mov [rdi + 40], rdx",
        "mov [rdi + 48], rcx",
        "mov [rdi + 56], r8",
        "mov [rdi + 64], r9",
        "mov qword ptr [rdi + 72], 0",
        "mov [rdi + 80], rbx",
        "mov [rdi + 88], rbp",
        "mov [rdi + 96], r10",
        "mov [rdi + 104], r11",
        "mov [rdi + 112], r12",
        "mov [rdi + 120], r13",
        "mov [rdi + 128], r14",
        "mov [rdi + 136], r15",
        "mov rax, [rsp]",
        "mov [rdi + 176], rax",
        "lea rax, [rsp + 8]",
        "mov [rdi + 200], rax",
        "mov qword ptr [rdi + 216], 0",
        // Intel SDM Vol. 2 FXSAVE (legacy region).
        "mov qword ptr [rdi + 232], {owned}",
        "fnstcw [rdi + 240]",
        "stmxcsr [rdi + 264]",
        "xor eax, eax",
        "ret",
        "2:",
        "mov eax, -8",
        "ret",
        owned = const *FPOWNED.start(),
    );
}

/// Restore general-purpose registers, stack pointer, instruction pointer and, if present,
/// floating-point controls from a FreeBSD amd64 `ucontext_t` (`_Ux86_64_setcontext`, AMD64
/// psABI v1.0 §3.2.1).
///
/// Returns `-UNW_EINVAL` (`-8`) only if `uc` is null; otherwise transfers control directly to
/// the saved `RIP` and never returns to its caller.
///
/// # Safety
///
/// `uc` must be null or point to a valid `ucontext_t` whose saved `RSP` and `RIP` describe a
/// live execution context with at least 8 bytes available below `RSP`. If `mc_ownedfp` marks the
/// FPU state as present, `mc_fpstate` must hold valid control slots.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn setcontext_x86_64(_uc: *const c_void) -> c_int {
    core::arch::naked_asm!(
        "test rdi, rdi",
        "jz 2f",
        // `_MC_FPOWNED_FPU` or `_MC_FPOWNED_PCB`.
        "mov rax, [rdi + 232]",
        "sub rax, {owned}",
        "cmp rax, 1",
        "ja 3f",
        "fldcw [rdi + 240]",
        "ldmxcsr [rdi + 264]",
        "3:",
        "mov rsi, [rdi + 32]",
        "mov rdx, [rdi + 40]",
        "mov r8,  [rdi + 56]",
        "mov r9,  [rdi + 64]",
        "mov rax, [rdi + 72]",
        "mov rbx, [rdi + 80]",
        "mov rbp, [rdi + 88]",
        "mov r10, [rdi + 96]",
        "mov r11, [rdi + 104]",
        "mov r12, [rdi + 112]",
        "mov r13, [rdi + 120]",
        "mov r14, [rdi + 128]",
        "mov r15, [rdi + 136]",
        // local_resume may keep uc on the stack we're about to abandon.
        // Finish reading it before changing RSP. XMM0 and XMM1 are
        // caller-saved (AMD64 psABI v1.0 §3.2.1, §3.2.3 Figure 3.4).
        "movq xmm0, [rdi + 48]",
        "movq xmm1, [rdi + 24]",
        "mov rcx, [rdi + 176]",
        "mov rsp, [rdi + 200]",
        "push rcx",
        "movq rcx, xmm0",
        "movq rdi, xmm1",
        "ret",
        "2:",
        "mov eax, -8",
        "ret",
        owned = const *FPOWNED.start(),
    );
}
