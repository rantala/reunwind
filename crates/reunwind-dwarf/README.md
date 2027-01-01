<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-dwarf

Decode DWARF 4/5 call frame information and evaluate register recovery rules
over a caller-supplied address space. The parser is `no_std` and uses bounded
storage for register rules, expression evaluation, and saved CFI states.

Pass the target's virtual addresses, pointer size (4 or 8 bytes), and byte
order when decoding unwind data. For example, a PC-relative pointer in an
`.eh_frame` record is relative to the address of the encoded field.
This example decodes a signed displacement of −16 (LSB Core 5.0 §10.5).

```rust
use reunwind_dwarf::{PointerBases, SliceMemory, read_encoded_pointer};
use reunwind_dwarf::pe::{DW_EH_PE_PCREL, DW_EH_PE_SDATA4};

let bytes = (-16_i32).to_le_bytes();
let memory = SliceMemory::new(0x2000, &bytes);
let mut field = memory.base();
let pointer = read_encoded_pointer(
    &memory, &mut field, Some(0x2004),
    DW_EH_PE_PCREL | DW_EH_PE_SDATA4, &PointerBases::new_64(None),
).unwrap();
assert_eq!(pointer, Some(0x1ff0));
assert_eq!(field, 0x2004);
```

For a stack walk, use `search_unwind_table_sized` to locate the frame
description entry (FDE) in a header's index. `parse_fde` reads the FDE
and its common information entry together. Without an index,
`scan_section_for_fde` finds and parses a matching record by scanning the
section. Pass the parsed FDE to `evaluate_cfi` to obtain the row for the
requested instruction. `FrameRules` applies that row to the current register locations.
It accepts distinct readers for the unwind metadata and target stack, useful
when the metadata comes from a separate debug file.

For a relocated `.debug_frame`, the section scanner records the load bias
in the FDE. Keep `expression_bias` with the row when copying expressions.
`FrameRules` adds it to `DW_OP_addr` before any arithmetic or dereference.
Already relocated `.eh_frame` data and standalone `eval_expression` use
a zero bias.

Each row accepts 72 explicit register rules, enough for an AMD64 frame
that saves every general, vector, opmask and APX register. Register rule
expressions are limited to 16 MiB. The interpreter reserves four remembered rows on entry and
four more at the fourth nested `DW_CFA_remember_state`. The x86-64
remote test measures one wide step. The local release test checks that
seven uncached steps fit in 28 KiB including the kernel signal frame.
More deeply nested programs and larger handlers can require more space.

Both CFI evaluators check location changes against the FDE before
delivering a row. An advance to the exclusive end closes the last row.
A non-increasing `DW_CFA_set_loc` or an advance past the end returns
`BadFrame`.
Unsigned offsets in `DW_CFA_def_cfa` and `DW_CFA_def_cfa_offset` above
`i64::MAX` return `BadFrame` when reached. Earlier rows remain usable.
A register location or `DW_OP_stack_value` must end the expression.
Composite locations are unsupported.
`DW_OP_AARCH64_operation` (`DW_SUB_OP_AARCH64_sign`, AADWARF64 §4.5)
delegates pointer signing to `RegisterReader::aarch64_sign`. The default
method returns `BadVersion`, so a reader that can sign must override it.
Expressions with a 4-byte address size always reject the operation.

An offset-only CFA update normally leaves an expression in force. For
an AArch64 SVE epilogue, the evaluator recognizes an expression of the
form `SP + VG * scale + fixed`. It checks both `DW_CFA_def_cfa_offset`
and `DW_CFA_def_cfa_offset_sf` after scaling the signed operand by the
CIE data alignment factor. If the offset equals the fixed part and
the code at the row boundary shows corresponding `ADDVL SP, SP, #n` and
`ADD SP, SP, #fixed` instructions, the new rule is `SP + fixed`.
A reader without access to the code keeps the expression.

Reserved initial lengths from `0xfffffff0` through `0xfffffffe` return
`BadFrame`. The escape `0xffffffff` introduces a 64-bit length.
Extended-length `.eh_frame` records have four-byte CIE identifiers and
pointers. DWARF64 `.debug_frame` uses eight bytes for both fields.
Header counts and FDE lengths retain their encoded width on ELF32.
A caller-supplied index must contain every declared pair. With record
bounds, `EhFrameHdr::find_fde` verifies an enclosing match by scanning
for a nearer covering FDE omitted from the index. When a decoded FDE
disagrees with its index key, a miss or a hit past the function start
also triggers a scan. A caller supplying
only the index has no bounds for a section scan. In that case
`EhFrameHdr::find_fde` and `search_remote_fde` use the observed key
displacement to retry the binary search. For a PC below the first key,
they compare that key with its record to check for a forward shift.
If the retry fails, they check each indexed record in tables of at most
1,024 entries. Both retries require a known index extent and a record
covering the original PC. If a stale predecessor or its neighbor already
covers the PC, the retry can select a closer nested function. An unreadable record
leaves the verified match intact. Ordinary gaps in a full index still
cost a binary search and a few nearby entries.
If the missed start fills the preceding window, a second binary search
checks the first equal key for a covering FDE before a run of empty ones.

Some LoongArch64 records omit the `R` augmentation but store a relative
initial location. Indexed lookup recognizes the version 3 CIE, its
alignment factors and the initial CFA rule for r3, and requires the signed
displacement from the field to land exactly on the index key. Standalone
`parse_fde` retains the absolute interpretation. The original field stays
available as `initial_location` for row evaluation.

The reader supports CIE versions 1, 3 and 4. DWARF 5 uses CIE version 4
(§7.24). Other versions return `BadVersion`.
The CIE's address size governs relocation of both `.debug_frame`
endpoints and `DW_CFA_set_loc` addresses. Older CIEs without an
explicit size use the target pointer size. Four-byte addresses wrap
modulo 2³². Host section pointers retain their full width.
