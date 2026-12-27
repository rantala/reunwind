// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

// Unsupported targets have no modules below and would silently build an empty
// cdylib; fail loudly instead so a mis-targeted build cannot mask missing
// exports until link or run time.
#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "loongarch64",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "x86"
        )
    ),
    all(
        target_os = "freebsd",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    )
)))]
compile_error!(
    "libunwind-cabi supports Linux x86_64, aarch64, arm, loongarch64, riscv64, s390x, and x86, \
     and FreeBSD x86_64, aarch64, arm, and riscv64 only"
);

#[cfg(not(test))]
extern crate reunwind_panic;

#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "aarch64"
))]
mod aarch64;
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "riscv64"
))]
mod riscv64;
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "x86_64"
))]
mod x86_64;
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "aarch64"
))]
pub use aarch64::*;
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "riscv64"
))]
pub use riscv64::*;
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_arch = "x86_64"
))]
pub use x86_64::*;

#[cfg(all(any(target_os = "linux", target_os = "freebsd"), target_arch = "arm"))]
mod arm;
#[cfg(all(any(target_os = "linux", target_os = "freebsd"), target_arch = "arm"))]
pub use arm::*;

#[cfg(all(target_os = "linux", target_arch = "x86"))]
mod x86;
#[cfg(all(target_os = "linux", target_arch = "x86"))]
pub use x86::*;

#[cfg(all(target_os = "linux", target_arch = "s390x"))]
mod s390x;
#[cfg(all(target_os = "linux", target_arch = "s390x"))]
pub use s390x::*;

#[cfg(all(target_os = "linux", target_arch = "loongarch64"))]
mod loongarch64;
#[cfg(all(target_os = "linux", target_arch = "loongarch64"))]
pub use loongarch64::*;

#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "loongarch64")
    ),
    all(target_os = "freebsd", target_arch = "aarch64")
))]
#[path = "native64/signal_edits.rs"]
mod signal_edits;
