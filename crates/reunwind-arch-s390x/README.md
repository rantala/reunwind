<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-s390x

Recover Linux s390x frames using the ELF ABI for the IBM zSeries. The
`no_std` cursor accepts snapshots on other hosts. Supply register values
in DWARF numbering and supply raw memory in big-endian target
byte order. Native context helpers in `local` require Linux on s390x.

This example follows a DWARF rule for a caller whose return address was
spilled to the stack. The stack bytes stay in target order even when the
unwinder runs on a little-endian host.

```rust
use reunwind_arch_s390x::{
    ByteOrder, CfaRule, CfiRegState, Cursor, RA, RegRule, SP, SliceMemory,
};

// The register snapshot is indexed by DWARF column: the PSW address is
// column 65 (ELF ABI Table 1.18), while SP (r15) is column 15 in both
// numberings.
let mut regs = [0; 66];
regs[65] = 0x1008;
regs[SP as usize] = 0x7000;
let mut cursor = Cursor::new(&regs).unwrap();
let saved_ra = 0x3456_u64.to_be_bytes();
let stack = SliceMemory::with_byte_order(0x7000, &saved_ra, ByteOrder::Big);
let mut row = CfiRegState::new(RA, 8, false);
row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 8 };
row.set_reg_rule(RA, RegRule::Offset(-8)).unwrap();
assert!(cursor.step_dwarf_remote(&row, &stack, &stack, &regs).unwrap());
assert_eq!(cursor.pc(), 0x3456);
```

Use `step_lookup_ip` when selecting a CFI row. For an interrupted frame it
uses the exact PSW address. For an ordinary capture or return it uses the
preceding byte. When the return column is 65, a missing PSW address rule
ends the walk. An explicit `same_value` rule keeps the current PC.
`step_without_info_remote` ends the walk because the s390x
ABI makes the stack back-chain optional.
