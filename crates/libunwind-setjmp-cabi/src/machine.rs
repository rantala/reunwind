// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! What the jump functions need from each architecture: the names and constants of the local
//! unwinder, and `jump_function`.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "arm")]
mod arm;
#[cfg(target_arch = "riscv64")]
mod riscv64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::*;
#[cfg(target_arch = "arm")]
pub use arm::*;
#[cfg(target_arch = "riscv64")]
pub use riscv64::*;
#[cfg(target_arch = "x86_64")]
pub use x86_64::*;

#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::jump_function;
#[cfg(target_arch = "arm")]
pub(crate) use arm::jump_function;
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::jump_function;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::jump_function;
