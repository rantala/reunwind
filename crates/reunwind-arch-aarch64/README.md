<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-arch-aarch64

Walk captured AArch64 frames with a `no_std` cursor. Supply registers by
DWARF number and target memory through `MemoryAccess`. The cursor can run on
another host. Native context handling in `local` targets little-endian
AArch64 on Linux and FreeBSD.

At a sampled leaf, the return address can still be in x30. This row
describes a frame with no stack allocation (AADWARF64 §4 and AAPCS64 §6).

```rust
use reunwind_arch_aarch64::{CfaRule, CfiRegState, Cursor, LR, PC, SP, SliceMemory};

let mut regs = [0; PC as usize + 1];
regs[PC as usize] = 0x4100;
regs[SP as usize] = 0x8000;
regs[LR as usize] = 0x5010;
let mut cursor = Cursor::new(&regs).unwrap();

let mut row = CfiRegState::new(LR, 8, false);
row.cfa = CfaRule::RegisterOffset { reg: SP, offset: 0 };
let empty = SliceMemory::new(0, &[]);
assert!(cursor.step_dwarf(&row, &empty, &empty, &regs, None).unwrap());
assert_eq!(cursor.pc(), 0x5010);
assert_eq!(cursor.lookup_ip(), 0x500f);
```

Use `lookup_ip` to find each row. When a row marks its return address as
signed, pass the target's instruction PAC mask to `step_dwarf`. Signing can
be described by AArch64 instructions or a DWARF rule for column 34.
An explicitly undefined signing state with a nonzero return address
gives `BadFrame` and leaves the cursor unchanged.
`step_dwarf_with` calls the supplied stripping function only when needed.
For remote
walks without CFI, pass the target mask to `step_frame_pointer_masked`.
`DW_OP_AARCH64_operation` (`DW_SUB_OP_AARCH64_sign`, AADWARF64 §4.5)
forwards to `RegisterReader::aarch64_sign`. `local::LocalCursor` signs with
the calling thread's PAC keys. The IA, IB, DA and DB keys need `HWCAP_PACA`
in `AT_HWCAP` and the generic key needs `HWCAP_PACG`. Without the matching
capability, and by default in remote readers, it returns `BadVersion`.
`Cursor::new_remote` selects libunwind's register-location defaults.

`step_signal` crosses the kernel's signal frame and recovers the interrupted
PC, SP and general-purpose registers. A build for FreeBSD expects the frame
of FreeBSD, and any other build that of Linux. `fpreg_location` reports the location
and width of a vector save. A D spill supplies eight bytes. A Linux
FPSIMD slot or the overlapping part of a Z spill supplies 16 bytes.
See AADWARF64 §4.1, notes 5 and 7.
