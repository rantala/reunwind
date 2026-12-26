// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

// Unsupported targets have no modules below and would silently build an empty
// cdylib; fail loudly instead so a mis-targeted build cannot mask missing
// exports until link or run time.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("libunwind-cabi supports Linux x86_64 only");

#[cfg(not(test))]
extern crate reunwind_panic;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod x86_64;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use x86_64::*;
