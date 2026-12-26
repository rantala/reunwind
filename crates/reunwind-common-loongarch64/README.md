<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-loongarch64

Shared loongarch64 C ABI support for `libunwind-cabi` and
`libunwind-cabi-loongarch64`. The target ABI uses little-endian 64-bit words. Its floating-point accessor takes C `long double`, and the public register set contains integer registers.
Both libraries link this Rust crate to keep overlapping `_Uloongarch64_*`
symbols in a separate archive member when a C application links statically.

```rust
use reunwind_common_loongarch64::{CURSOR_WORDS, UnwCursor, UnwWord};

assert_eq!(size_of::<UnwCursor>(), CURSOR_WORDS * size_of::<UnwWord>());
```

The raw C entry points follow `libunwind-loongarch64.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-loongarch64`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
