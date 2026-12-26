<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-core

Shared memory readers, error codes, and libunwind ABI types for unwinding
libraries. This `no_std` crate has no runtime dependencies or allocator requirement.

Use `SliceMemory` to read captured bytes at their **target virtual address**.
The default reader uses little-endian order. Select the target byte order
explicitly when inspecting another machine's stack.

```rust
use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};

let stack = SliceMemory::with_byte_order(0x7000, &[0, 0, 0, 42], ByteOrder::Big);
assert_eq!(stack.read_u32(0x7000), Ok(42));
assert_eq!(stack.read_u32(0x7001), Err(UnwindError::Invalid));
```

Implement `MemoryAccess` to read from a process, core file, or set of
discontiguous mappings. Return fixed-width integers decoded in target byte
order and raw bytes from `read_bytes`. Empty reads succeed at any address.
Use `UnwindError::to_c_return` at a libunwind FFI boundary to obtain its
negated C error code. The `types` module defines the dynamic unwind descriptors
and the `UnwSaveLocType` enum. The `reunwind-cabi-common` crate defines the
`UnwSaveLoc` layout and its payload union.
