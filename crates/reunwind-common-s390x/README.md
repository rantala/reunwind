<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-s390x

Shared s390x C ABI support for `libunwind-cabi` and
`libunwind-cabi-s390x`. The target ABI uses big-endian 64-bit target words and double-precision floating-point registers.
Both libraries link this Rust crate to keep overlapping `_Us390x_*`
symbols in a separate archive member when a C application links statically.

```rust
use reunwind_common_s390x::{CURSOR_WORDS, UnwCursor, UnwWord};

assert_eq!(size_of::<UnwCursor>(), CURSOR_WORDS * size_of::<UnwWord>());
```

The raw C entry points follow `libunwind-s390x.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-s390x`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
