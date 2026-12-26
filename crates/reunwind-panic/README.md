<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-panic

Panic runtime for the `no_std` libunwind C libraries. Linking this crate
installs one Rust panic handler that traps and a hidden weak personality
symbol on supported Linux targets. Its separate archive member lets a C
program link the local and generic static libraries together.

A `no_std` final library selects the runtime with `extern crate reunwind_panic;`
and sets `panic = "abort"` in the build profile of the root manifest. Link
only one panic handler into the final binary. Applications using Rust
`std` already have a handler. This crate has no callable API.
