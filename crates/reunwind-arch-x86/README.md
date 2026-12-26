<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-x86

Unwind i386 register captures using DWARF rows, Linux signal frames, or the
EBP frame chain. The `no_std` cursor can process a captured 32-bit stack on
a 64-bit host. It reads little-endian four-byte stack slots, truncates
register values to 32 bits, and wraps CFA arithmetic at the target width.

When a function retains a frame pointer, the two words at EBP give the
caller's frame pointer and return address (i386 psABI §2.2.2).

On i386 musl, `__restore_rt` begins immediately after the syscall in
`__restore`. When the sampled PC matches both positions, the cursor
prefers the complete real-time restorer at that PC. This selects the
saved registers in the `ucontext` for a handler installed with `SA_SIGINFO`.

```rust
use reunwind_arch_x86::{Cursor, EBP, EIP, ESP, NUM_REGS, SliceMemory};

let mut regs = [0; NUM_REGS];
regs[EIP as usize] = 0x4020;
regs[ESP as usize] = 0x7ff0;
regs[EBP as usize] = 0x8000;
let stack = SliceMemory::new(0x8000, &[0, 0, 0, 0, 0x10, 0x50, 0, 0]);
let mut cursor = Cursor::new(&regs).unwrap();
assert!(cursor.step_frame_pointer(&stack, &regs).unwrap());
assert_eq!((cursor.pc(), cursor.sp()), (0x5010, 0x8008));
```

`Cursor::new` takes the eight general-purpose registers and EIP by DWARF
column. Use `unw_to_dwarf` when converting a public libunwind register
number. For code with DWARF metadata, use `lookup_ip` to select the row
and pass that row, its metadata memory, and the target memory to `step_dwarf`.
