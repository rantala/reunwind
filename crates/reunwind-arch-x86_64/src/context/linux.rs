// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Linux x86-64 `ucontext_t` and signal frame.

#[cfg(target_arch = "x86_64")]
use core::ffi::{c_int, c_void};

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_os::mem_validate;

/// `uc_link` follows the eight bytes of `uc_flags`.
const LINK_OFFSET: u64 = 8;

/// Linux x86-64 `rt_sigreturn` trampoline bytes:
/// `mov $0xf, %rax; syscall` (`48 c7 c0 0f 00 00 00 0f 05`; Linux `NR_rt_sigreturn = 15`,
/// `arch/x86/entry/syscalls/syscall_64.tbl` & `sigreturn(2)`).
const RT_SIGRETURN_INSNS: [u8; 9] = [0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05];

/// Offset of `uc_mcontext.gregs` inside `struct ucontext_t`
/// (glibc `sysdeps/unix/sysv/linux/x86/sys/ucontext.h`, Linux `arch/x86/include/uapi/asm/sigcontext.h`:
/// `uc_flags`(8) + `uc_link`(8) + `uc_stack`(24) = 40 bytes).
const GREGS_OFFSET: u64 = 40;

/// Mapping from `X86_64Regnum` (`0..=16`, AMD64 psABI §3.6.2) to Linux `gregset_t` indices
/// (`REG_R8 = 0 .. REG_RIP = 16`, Linux `arch/x86/include/uapi/asm/sigcontext.h` / `sys/ucontext.h`).
const DWARF_TO_GREG: [u64; 17] = [
    13, // 0: RAX -> REG_RAX (13)
    12, // 1: RDX -> REG_RDX (12)
    14, // 2: RCX -> REG_RCX (14)
    11, // 3: RBX -> REG_RBX (11)
    9,  // 4: RSI -> REG_RSI (9)
    8,  // 5: RDI -> REG_RDI (8)
    10, // 6: RBP -> REG_RBP (10)
    15, // 7: RSP -> REG_RSP (15)
    0,  // 8: R8  -> REG_R8  (0)
    1,  // 9: R9  -> REG_R9  (1)
    2,  // 10: R10 -> REG_R10 (2)
    3,  // 11: R11 -> REG_R11 (3)
    4,  // 12: R12 -> REG_R12 (4)
    5,  // 13: R13 -> REG_R13 (5)
    6,  // 14: R14 -> REG_R14 (6)
    7,  // 15: R15 -> REG_R15 (7)
    16, // 16: RIP -> REG_RIP (16)
];

/// Offsets of the registers in `ucontext_t` by DWARF number.
pub(crate) const REG_OFFSETS: [u64; 17] = {
    let mut offsets = [0; 17];
    let mut reg = 0;
    while reg < offsets.len() {
        offsets[reg] = GREGS_OFFSET + DWARF_TO_GREG[reg] * 8;
        reg += 1;
    }
    offsets
};

/// Offset of `uc_mcontext.gregs[REG_EFL]` (`sigcontext_64::flags`, `REG_EFL = 17`,
/// Linux `arch/x86/include/uapi/asm/sigcontext.h`).
pub(crate) const RFLAGS_OFFSET: u64 = GREGS_OFFSET + 17 * 8;

/// Offset of `uc_mcontext.fpregs`, the pointer to the saved FPU state, in
/// `ucontext_t`: `uc_mcontext` (40) + `gregs[NGREG = 23]` (glibc and musl `sys/ucontext.h`;
/// `fpstate` in Linux `struct sigcontext_64`).
const FPREGS_OFFSET: u64 = GREGS_OFFSET + 23 * 8;

/// Offset of `uc_sigmask` inside `struct ucontext_t`
/// (glibc `sysdeps/unix/sysv/linux/x86/sys/ucontext.h`, Linux `arch/x86/include/uapi/asm/ucontext.h`:
/// `uc_flags`(8) + `uc_link`(8) + `uc_stack`(24) + `uc_mcontext`(256) = 296 bytes).
const SIGMASK_OFFSET: u64 = 296;

/// Size of the legacy `FXSAVE` area at the start of every x86-64 signal FPU state
/// (Intel SDM Vol. 1 §10.5.1, 512 bytes).
const FXSAVE_AREA_SIZE: usize = 512;

/// Size of the context through the pointer to the FPU state.
pub(crate) const RESUME_BYTES: usize = FPREGS_OFFSET as usize + 8;

/// Address of the FPU state in the context at `uc`, or 0 if it holds none. `None` means that
/// the context is not readable.
pub(crate) fn fp_state(uc: u64) -> Option<u64> {
    mem_validate::read_u64(uc.checked_add(FPREGS_OFFSET)?)
}

/// Point the context `out` at a copy of the FPU controls, which must outlive it.
pub(crate) fn set_fp_controls(out: &mut [u8; RESUME_BYTES], controls: &[u8; 28]) {
    out[FPREGS_OFFSET as usize..].copy_from_slice(&(controls.as_ptr() as usize).to_ne_bytes());
}

/// Whether the parts of the frame the kernel reads back (`uc_flags` through `uc_sigmask` and the
/// start of the FPU state) are readable.
pub(crate) fn is_restorable(uc: u64) -> bool {
    // `uc_sigmask` holds the 8-byte kernel `sigset_t` on x86-64.
    let ucontext_len = SIGMASK_OFFSET + 8;
    mem_validate::is_readable(uc, ucontext_len as usize)
        && fp_state(uc).is_some_and(|fp| fp == 0 || mem_validate::is_readable(fp, FXSAVE_AREA_SIZE))
}

/// Address of the `ucontext_t` of a signal frame that CFI has stepped through, or 0. `rsp` is
/// the stack pointer in the trampoline.
pub(crate) fn unwound_context(rsp: Option<u64>, _rip_slot: Option<u64>) -> u64 {
    rsp.unwrap_or(0)
}

/// The CFA of the trampoline is the interrupted stack pointer.
pub(crate) const SIGNAL_CFA_IS_SP: bool = true;

/// Offset of packed `cs`, `gs`, `fs`, `ss` (`REG_CSGSFS = 18` in `<sys/ucontext.h>`,
/// `sigcontext_64::{cs, gs, fs, ss}` in Linux `arch/x86/include/uapi/asm/sigcontext.h`).
const CSGSFS_OFFSET: u64 = GREGS_OFFSET + 18 * 8;

/// Whether `uc` matches fields `x64_setup_rt_frame` / `__unsafe_setup_sigcontext` always
/// write (`arch/x86/kernel/signal_64.c`): `uc_link` is NULL, `cs` is a non-null CPL-3
/// selector (`RPL == 3`, Intel SDM Vol. 3A §3.4.2), and `gs`/`fs` are zero.
fn has_signal_cs(mem: &dyn MemoryAccess, uc: u64) -> Result<bool, UnwindError> {
    let Some(link_addr) = uc.checked_add(LINK_OFFSET) else {
        return Ok(false);
    };
    let Some(cs_addr) = uc.checked_add(CSGSFS_OFFSET) else {
        return Ok(false);
    };
    let link = match mem.read_u64(link_addr) {
        Ok(v) => v,
        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
        Err(_) => return Ok(false),
    };
    if link != 0 {
        return Ok(false);
    }
    let csgsfs = match mem.read_u64(cs_addr) {
        Ok(v) => v,
        Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
        Err(_) => return Ok(false),
    };
    let cs = csgsfs as u16;
    let gs_fs = (csgsfs >> 16) as u32;
    Ok((cs & !3) != 0 && (cs & 3) == 3 && gs_fs == 0)
}

/// Detect the `__restore_rt` signal trampoline (`mov $15, %rax; syscall`), including the saved
/// IP immediately following `syscall`. Returns the distance from `%rsp` to the `ucontext_t` of
/// its frame, which `%rsp` addresses.
pub(crate) fn trampoline_context(
    mem: &dyn MemoryAccess,
    ip: u64,
    rsp: impl FnOnce() -> Result<u64, UnwindError>,
) -> Result<Option<u64>, UnwindError> {
    if ip == 0 {
        return Ok(None);
    }
    let matches_at = |start: u64| -> Result<bool, UnwindError> {
        for (offset, &byte) in RT_SIGRETURN_INSNS.iter().enumerate() {
            let Some(addr) = start.checked_add(offset as u64) else {
                return Ok(false);
            };
            match mem.read_u8(addr) {
                Ok(b) if b == byte => {}
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Ok(_) | Err(_) => return Ok(false),
            }
        }
        Ok(true)
    };
    // DEVIATION(x86-64-restorer-syscall, sigreturn man page): Recognize
    // both instruction boundaries of the Linux rt_sigreturn sequence and
    // the saved IP immediately after syscall.
    // Why: At commit 80cf9885, a stop or sample at or just after syscall
    // loses the interrupted frame if the restorer has no CFI. Require the
    // complete preceding sequence, and for the post-syscall IP require a
    // saved user cs (with zero uc_link, gs and fs) in the ucontext_t at
    // %rsp so an adjacent function without padding or CFI (such as musl's
    // sigsetjmp) is not mistaken for rt_sigreturn.
    //
    // Intel SDM Vol. 2, SYSCALL: %rcx holds the address following syscall,
    // which Linux saves as pt_regs->ip on kernel entry. Check the trailing
    // syscall bytes first so ip itself need not be mapped.
    if let Some(start) = ip.checked_sub(RT_SIGRETURN_INSNS.len() as u64) {
        let matched = match mem.read_u8(ip - 2) {
            Ok(b) if b == RT_SIGRETURN_INSNS[7] => match mem.read_u8(ip - 1) {
                Ok(b) if b == RT_SIGRETURN_INSNS[8] => matches_at(start)?,
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Ok(_) | Err(_) => false,
            },
            Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
            Ok(_) | Err(_) => false,
        };
        if matched {
            match rsp() {
                Ok(uc) => {
                    if has_signal_cs(mem, uc)? {
                        return Ok(Some(0));
                    }
                }
                Err(UnwindError::StopUnwind) => return Err(UnwindError::StopUnwind),
                Err(_) => {}
            }
        }
    }
    match mem.read_u8(ip) {
        Ok(b) if b == RT_SIGRETURN_INSNS[0] => Ok(matches_at(ip)?.then_some(0)),
        Ok(b) if b == RT_SIGRETURN_INSNS[7] => match ip.checked_sub(7) {
            Some(start) => Ok(matches_at(start)?.then_some(0)),
            None => Ok(None),
        },
        Err(UnwindError::StopUnwind) => Err(UnwindError::StopUnwind),
        Ok(_) | Err(_) => Ok(None),
    }
}

// Linux arch/x86/{include/asm/sigframe.h,kernel/signal.c}, get_sigframe:
// below the aligned FPU save area the kernel reserves a pretcode word,
// the kernel ucontext (one mask word) and 128-byte siginfo, rounds down
// to 16 bytes, then subtracts the return word. The handler's uc follows
// that word. A standalone capture or a copy lacks this relative layout.
pub(crate) fn live_signal_context(uc: u64) -> bool {
    const FP_OFFSET: u64 = (8 + SIGMASK_OFFSET + 8 + 128).next_multiple_of(16);
    let Some(fp) = uc.checked_add(FP_OFFSET) else {
        return false;
    };
    // Both LINK_OFFSET and FPREGS_OFFSET are < FP_OFFSET, so the
    // checked_add above rules out overflow in the offsets below.
    fp.is_multiple_of(64)
        && mem_validate::read_u64(uc + LINK_OFFSET) == Some(0)
        && mem_validate::read_u64(uc + FPREGS_OFFSET) == Some(fp)
}

/// `__NR_rt_sigreturn` on x86-64 (Linux `arch/x86/entry/syscalls/syscall_64.tbl`).
#[cfg(target_arch = "x86_64")]
const SYS_RT_SIGRETURN: u32 = 15;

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
pub(crate) unsafe extern "C" fn sigreturn_x86_64(_uc: u64) -> ! {
    core::arch::naked_asm!(
        "mov rsp, rdi",
        "mov eax, {nr}",
        "syscall",
        "ud2",
        nr = const SYS_RT_SIGRETURN,
    );
}

/// Capture the caller's general-purpose registers, stack pointer, return IP,
/// x87 control word and MXCSR in a
/// Linux x86-64 `ucontext_t` (`_Ux86_64_getcontext`, AMD64 psABI v1.0 §3.2.1 &
/// Linux `arch/x86/include/uapi/asm/sigcontext.h`).
///
/// Offsets from `uc` (`%rdi`): `GREGS_OFFSET` (40) + `REG_* * 8`:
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
