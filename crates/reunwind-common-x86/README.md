<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-x86

Shared i386 C ABI support for `libunwind-cabi` and
`libunwind-cabi-x86`. The target ABI uses 32-bit words and the i386 floating-point register union.
Both libraries link this Rust crate to keep overlapping `_Ux86_*`
symbols in a separate archive member when a C application links statically.

The `remote` module provides the callback-driven i386 cursor.

```rust
use reunwind_common_x86::{CURSOR_WORDS, UnwCursor, UnwWord};

assert_eq!(size_of::<UnwCursor>(), CURSOR_WORDS * size_of::<UnwWord>());
```

The raw C entry points follow `libunwind-x86.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-x86`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
