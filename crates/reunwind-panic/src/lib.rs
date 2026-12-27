// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

// The handler below traps with a per-architecture instruction. An architecture
// without a known trapping instruction must fail at compile time instead of
// silently spinning forever inside a panic.
#[cfg(not(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "s390x",
    target_arch = "loongarch64"
)))]
compile_error!(
    "reunwind-panic: no trapping instruction for this target_arch; add one before enabling a backend for it"
);

#[cfg(not(test))]
use core::panic::PanicInfo;

#[cfg(not(test))]
#[panic_handler]
fn panic_handler(_info: &PanicInfo<'_>) -> ! {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    // SAFETY: Unwinding must never panic across FFI boundaries; trap immediately.
    unsafe {
        core::arch::asm!("ud2", options(noreturn, nomem, nostack));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: A64 BRK generates a synchronous exception and does not return.
    unsafe {
        core::arch::asm!("brk #0", options(noreturn, nomem, nostack));
    }
    #[cfg(target_arch = "arm")]
    // SAFETY: Armv7-A UDF raises the undefined-instruction exception.
    unsafe {
        core::arch::asm!("udf #0", options(noreturn, nomem, nostack));
    }
    #[cfg(target_arch = "riscv64")]
    // SAFETY: UNIMP raises an illegal instruction exception (RISC-V Assembly Programmer's Manual).
    unsafe {
        core::arch::asm!("unimp", options(noreturn, nomem, nostack));
    }
    #[cfg(target_arch = "s390x")]
    // SAFETY: The zero opcode raises an operation exception (z/Architecture Principles of Operation).
    unsafe {
        core::arch::asm!(".short 0", options(noreturn, nomem, nostack));
    }
    #[cfg(target_arch = "loongarch64")]
    // SAFETY: BREAK raises a break exception and does not return (LoongArch Reference Manual).
    unsafe {
        core::arch::asm!("break 0", options(noreturn, nomem, nostack));
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )))]
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "arm"
))]
// SAFETY: Even with panic=abort, libgcc can visit a compiler-builtins
// frame during a virtual backtrace. Decline the frame with _URC_FAILURE
// (EHABI32, "Language-independent unwinding types and functions"). AAPCS32
// §6.4 returns the reason code in r0. No arguments or stack are accessed.
core::arch::global_asm!(
    ".weak rust_eh_personality",
    ".hidden rust_eh_personality",
    ".type rust_eh_personality, %function",
    "rust_eh_personality:",
    "mov r0, #9",
    "bx lr",
    ".size rust_eh_personality, .-rust_eh_personality",
);

#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "freebsd"),
    any(target_arch = "x86", target_arch = "x86_64")
))]
// SAFETY: Reachable only if a panic tries to unwind, which panic=abort precludes;
// the trap never returns, so any calling-convention mismatch is moot.
core::arch::global_asm!(
    ".weak rust_eh_personality",
    ".hidden rust_eh_personality",
    ".type rust_eh_personality, @function",
    "rust_eh_personality:",
    "ud2",
    ".size rust_eh_personality, .-rust_eh_personality",
);

#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "aarch64"
))]
// SAFETY: Reachable only if a panic tries to unwind, which panic=abort precludes;
// the trap never returns, so any calling-convention mismatch is moot.
core::arch::global_asm!(
    ".weak rust_eh_personality",
    ".hidden rust_eh_personality",
    ".type rust_eh_personality, %function",
    "rust_eh_personality:",
    "brk #0",
    ".size rust_eh_personality, .-rust_eh_personality",
);

#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "riscv64"
))]
// SAFETY: Reachable only if a panic tries to unwind, which panic=abort precludes;
// the trap never returns, so any calling-convention mismatch is moot.
core::arch::global_asm!(
    ".weak rust_eh_personality",
    ".hidden rust_eh_personality",
    ".type rust_eh_personality, @function",
    "rust_eh_personality:",
    "unimp",
    ".size rust_eh_personality, .-rust_eh_personality",
);

#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "s390x"
))]
// SAFETY: Reachable only if a panic tries to unwind, which panic=abort precludes;
// the trap never returns, so any calling-convention mismatch is moot.
core::arch::global_asm!(
    ".weak rust_eh_personality",
    ".hidden rust_eh_personality",
    ".type rust_eh_personality, @function",
    "rust_eh_personality:",
    ".short 0",
    ".size rust_eh_personality, .-rust_eh_personality",
);

// SAFETY: Reachable only if a panic tries to unwind, which panic=abort precludes;
// the trap never returns, so any calling-convention mismatch is moot.
#[cfg(all(
    not(test),
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "loongarch64"
))]
core::arch::global_asm!(
    ".weak rust_eh_personality",
    ".hidden rust_eh_personality",
    ".type rust_eh_personality, @function",
    "rust_eh_personality:",
    "break 0",
    ".size rust_eh_personality, .-rust_eh_personality",
);
