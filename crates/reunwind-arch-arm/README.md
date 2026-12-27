<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-arm

Unwind captured 32-bit Arm and Thumb frames using DWARF rows, Arm EHABI
tables, or Linux or FreeBSD signal frames. The `no_std` cursor takes register values
and little-endian target bytes from the caller and can run on another host.

An EHABI index entry can hold its unwind instructions inline. Here the
function at 0x1000 has a compact “finish” entry at 0x2000, so its live link
register supplies the caller PC (EHABI32 §§6, 10.3).

```rust
use reunwind_arch_arm::{Cursor, LR, PC, SP, SliceMemory, ehabi::IndexTable};

let mut regs = [0; PC as usize + 1];
regs[PC as usize] = 0x1011;
regs[SP as usize] = 0x7000;
regs[LR as usize] = 0x3005;
let mut cursor = Cursor::new(&regs).unwrap();
let exidx = [0x00, 0xf0, 0xff, 0x7f, 0xb0, 0xb0, 0xb0, 0x80];
let tables = SliceMemory::new(0x2000, &exidx);
let index = IndexTable { addr: tables.base(), len: exidx.len() as u64 };
let stack = SliceMemory::new(0x7000, &[]);
assert!(cursor.step_ehabi(&index, &tables, &stack, &regs).unwrap());
assert_eq!(cursor.pc(), 0x3005);
assert_eq!(cursor.lookup_ip(), 0x3003);
```

`Cursor::pc` preserves the Thumb interworking bit in return addresses
(AAPCS32 §6.3). When recovering an interrupted PC from a signal frame the
cursor restores this bit from CPSR.T. `lookup_ip` clears the bit and, for
ordinary returns, backs up one byte into the call instruction. Use that
address to select a DWARF row for `step_dwarf` or locate an EHABI entry.
