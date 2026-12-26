<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-riscv

Shared RV64 LP64D C ABI support for `libunwind-cabi` and
`libunwind-cabi-riscv`. The target ABI uses 64-bit integer words and double-precision floating-point registers.
Both libraries link this Rust crate to keep overlapping `_Uriscv_*`
symbols in a separate archive member when a C application links statically.

```rust
use reunwind_common_riscv::{CURSOR_WORDS, UnwCursor, UnwWord};

assert_eq!(size_of::<UnwCursor>(), CURSOR_WORDS * size_of::<UnwWord>());
```

The raw C entry points follow `libunwind-riscv.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-riscv`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
