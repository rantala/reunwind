<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-arm

Shared 32-bit Arm C ABI support for `libunwind-cabi` and
`libunwind-cabi-arm`. The target ABI uses 32-bit words, Arm and Thumb instruction addresses, and VFP register numbers.
Both libraries link this Rust crate to keep overlapping `_Uarm_*`
symbols in a separate archive member when a C application links statically.

The `remote` module provides the callback-driven cursor, and `tables` handles DWARF and Arm EHABI lookup.

```rust
use reunwind_common_arm::{CURSOR_WORDS, UnwCursor, UnwWord};

assert_eq!(size_of::<UnwCursor>(), CURSOR_WORDS * size_of::<UnwWord>());
```

The raw C entry points follow `libunwind-arm.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-arm`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
