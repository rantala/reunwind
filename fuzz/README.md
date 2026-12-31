<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-fuzz

`cargo-fuzz` targets for the parsers that consume untrusted bytes from
recorded binaries. Each target requires no panics and bounded work per
step: inputs are length-capped in the target, and the libraries cap
LEB128 length (10 bytes), expression steps (8192), CFI rules (56),
and remember-state depth (8). A section walk consumes at least four
bytes per record.

| Target | Entry points |
| --- | --- |
| `leb128` | `read_uleb128`, `read_sleb128` (DWARF 5 section 7.6) |
| `eh_pe` | `read_encoded_pointer` (`DW_EH_PE_*`, LSB Core 5.0 section 10.5.1) |
| `eh_frame_hdr` | `parse_eh_frame_hdr`, `EhFrameHdr::find_fde`, `search_eh_frame_table`, `search_unwind_table`, `search_unwind_table_sized` (LSB Core 5.0 section 10.6.2) |
| `cie_fde` | `parse_cie`, `parse_fde`, `scan_section_for_fde`, `visit_section_fdes` |
| `cfi_eval` | `evaluate_cfi`, `evaluate_cfi_ranges` for the FDEs of a section, plus raw CFI bytecode under a synthetic CIE |
| `expr_eval` | `eval_expression` (DWARF 5 section 2.5 and AADWARF64 section 4.5) |
| `elf_parse` | `Elf64File`, `Elf32File`, `CoreFile` and `FileMappings` parsing, symbol and load lookups, note iteration and core memory reads. The last 16 bytes of the input select the address and the load bias |

## Running

Run from this directory. The first build fetches crates, so it needs
network access or a warm Cargo cache (`CARGO_NET_OFFLINE=true` works
only in the second case). Never fuzz the committed corpus in place:
libFuzzer writes new units into the corpus directory it is given, so
copy the target's seeds to a temporary directory first.

```sh
cargo +nightly fuzz check
cargo +nightly fuzz build
work=$(mktemp -d)
cp -r corpus/cie_fde "$work/corpus"
cargo +nightly fuzz run cie_fde "$work/corpus" -- -max_total_time=60
```

Crash artifacts land in the current directory or in `artifacts/`;
both are ignored by git. Promote a useful crash into `corpus/` by
hand after minimizing it.

`cargo-fuzz` needs a nightly toolchain for `-Zsanitizer=address`.
In sandboxes where `llvm-symbolizer` or leak checking cannot run, use
`ASAN_OPTIONS=detect_leaks=0:symbolize=0`; a hanging external symbolizer
otherwise stalls the run between inputs.

## Seed corpora

Seeds live in `corpus/<target>/` and are regenerated with
`python3 fuzz/gen_seeds.py` from the repository root.

The `eh_frame_hdr` target reads each full header in both byte orders.
It also interprets the input as a raw table with a four-byte prefix.
Byte 0 selects the format. Byte 1 selects the address width (bit 0),
byte order (bit 1) and number of pairs (bits 2–7), capped at the number
of complete pairs. Bytes 2–3 hold a little-endian query offset from the
table base. Run `cargo test --locked --bin eh_frame_hdr` in this directory
to check raw table lookups in both byte orders. The tests also check the
FDE ranges with the header bounded at the first record and at the end of
the input. A complete index misses the wider duplicate at IP `0x1110`.
With room for undeclared pairs, the bounded scan finds that duplicate.

Two kinds of producer seeds exist:

- Copied byte streams: OCaml 5 `.cfi_escape` in
  `caml_c_call_stack_args` (`cfi_eval/ocaml5-cfi-escape`,
  `expr_eval/ocaml-breg-expression`) and libgcrypt
  `def_cfa_register` after a CFA expression
  (`cfi_eval/libgcrypt-def-cfa-register`) copy the sequences pinned
  in the unit tests of `crates/reunwind-dwarf/src/cfi.rs`.
- Synthetic reproductions: the GCC 15 RISC-V vector epilogue, the
  GCC RISC-V `def_cfa_register` CIE, and the LLD nested and
  duplicate-start FDEs (`cfi_eval/gcc15-riscv-vector-epilogue`,
  `cfi_eval/gcc-riscv-def-cfa-register`,
  `cie_fde/lld-nested-and-duplicate-start`,
  `cfi_eval/lld-duplicate-start-wire`) are hand-built inputs in the
  shape of those producers' output. They are not captured producer
  bytes, so do not treat them as ground truth for what GCC or LLD
  emits.
