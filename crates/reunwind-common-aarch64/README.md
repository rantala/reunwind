<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-aarch64

Shared AArch64 C ABI support for `libunwind-cabi` and
`libunwind-cabi-aarch64`. The target ABI uses 64-bit words and AArch64 vector register slots.
Both libraries link this Rust crate to keep overlapping `_Uaarch64_*`
symbols in a separate archive member when a C application links statically.

```rust
use reunwind_common_aarch64::{CURSOR_WORDS, UnwCursor, UnwWord};

assert_eq!(size_of::<UnwCursor>(), CURSOR_WORDS * size_of::<UnwWord>());
```

The raw C entry points follow `libunwind-aarch64.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-aarch64`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
