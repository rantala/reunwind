// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]
#![no_std]

pub mod abi;
pub mod addr_space;
pub mod cache;
pub mod cursor_claim;
pub mod debug_frame;
mod decoded;
pub mod dwarf;
pub mod dwarf32;
pub mod elf;
pub mod frame_scan;
pub mod native_generic;
pub mod registry;
pub mod x86_64_extended;

/// Error values returned by libunwind-compatible entry points.
pub use reunwind_core::UnwindError;

// The generic ABI accepts both kinds of cursor. Local calls use the base
// library's cursor, including its registry, cache, and signal-resume path.
#[macro_export]
macro_rules! cursor_entry {
    ($export:ident, $local:ident, $remote:ident $(, $arg:ident: $ty:ty)*) => {
        // SAFETY: The caller supplies an initialized cursor and any required output storage.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $export(cursor: *mut UnwCursor, $($arg: $ty),*) -> c_int {
            #[cfg(any(target_arch = "aarch64", target_arch = "loongarch64", target_arch = "riscv64", target_arch = "s390x"))]
            {
                unsafe extern "C" {
                    fn $local(cursor: *mut UnwCursor, $($arg: $ty),*) -> c_int;
                }
                // SAFETY: An initialized cursor has a readable backend marker.
                if unsafe { generic::is_local_cursor(cursor) } {
                    // SAFETY: Forward the original C ABI arguments to the local entry point.
                    return unsafe { $local(cursor, $($arg),*) };
                }
            }
            // SAFETY: The remote backend validates its cursor and output pointers.
            unsafe { remote::$remote(cursor, $($arg),*) }
        }
    };
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "s390x"
))]
pub mod companion;
pub mod step_trace;
