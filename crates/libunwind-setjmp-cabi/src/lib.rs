// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![no_std]
#![doc = include_str!("../README.md")]

#[cfg(not(any(
    all(
        target_os = "freebsd",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )
    ),
    all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "loongarch64"
        )
    )
)))]
compile_error!("libunwind-setjmp-cabi requires a supported native Linux or FreeBSD target");

#[cfg(not(test))]
extern crate reunwind_panic;

pub use reunwind_native_debug::DEBUG_LEVEL;

#[cfg(any(
    test,
    target_os = "freebsd",
    all(target_arch = "x86_64", target_env = "musl")
))]
mod active;
#[cfg(all(not(test), target_os = "freebsd"))]
mod freebsd;
#[cfg(all(
    not(test),
    any(
        target_os = "freebsd",
        all(target_arch = "x86_64", target_env = "musl")
    )
))]
mod jump;
#[cfg(all(
    not(test),
    any(
        target_os = "freebsd",
        all(target_arch = "x86_64", target_env = "musl")
    )
))]
mod machine;
#[cfg(all(not(test), target_arch = "x86_64", target_env = "musl"))]
mod musl;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
macro_rules! trap {
    () => {
        core::arch::naked_asm!("ud2")
    };
}
#[cfg(target_arch = "aarch64")]
macro_rules! trap {
    () => {
        core::arch::naked_asm!("brk #0")
    };
}

/// Exported only because the ABI baseline (`libunwind-setjmp.abi`) lists it.
///
/// libunwind resumes here from inside its own `longjmp`. This library does not need such a
/// landing point, and no program can call it, so it traps.
#[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn _UI_longjmp_cont() -> ! {
    trap!()
}

/// Exported only because the ABI baseline (`libunwind-setjmp.abi`) lists it.
///
/// See [`_UI_longjmp_cont`].
#[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn _UI_siglongjmp_cont() -> ! {
    trap!()
}
