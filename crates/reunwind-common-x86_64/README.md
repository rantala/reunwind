<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-common-x86_64

Shared x86-64 C ABI support for `libunwind-cabi` and
`libunwind-cabi-x86_64`. The target ABI uses 64-bit words and the SysV AMD64 stack-passed C `long double`.
Both libraries link this Rust crate to keep overlapping `_Ux86_64_*`
symbols in a separate archive member when a C application links statically.

```rust
use reunwind_common_x86_64::_Ux86_64_is_fpreg;

// The general-purpose register RAX is not a floating-point register.
assert_eq!(_Ux86_64_is_fpreg(0), 0);
```

The raw C entry points follow `libunwind-x86_64.h`. Address spaces,
callbacks, and output pointers passed to them must remain valid for the
call. For Rust frame stepping use `reunwind-arch-x86_64`. For installation
of C headers and shared libraries see the `libunwind-cabi` package.
