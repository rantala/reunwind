<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# elf-unwind-audit

Command-line tool for inspecting ELF unwind metadata on Unix. Use `file`
to print records for named binaries or `scan` to walk a directory tree.
It decodes DWARF CFI in-process. It also checks Arm EHABI tables, executes
their instructions and compares the result with any `.debug_frame` rows of the
same functions. Each compact out-of-line entry must fit in one allocated,
file-backed Arm exception table, including when a linker retains separate
sections such as `.ARM.extab__lcxx_override`. If tables overlap, a complete
entry in either table qualifies. GNU `readelf`
and LLVM `llvm-dwarfdump` provide optional CFI row comparisons. Pass
`--no-readelf --no-llvm` to use only the audit CLI's parsers.

## Install and run

From the workspace root, run

```sh
cargo install --locked --path tools/elf-unwind-audit
elf-unwind-audit file --no-readelf --no-llvm /bin/sh
elf-unwind-audit scan --out audit-results /usr/bin
```

A scan writes `records.tsv` and `summary.txt` under the output directory.
By default `scan` skips byte-identical copies with the same GNU build ID.
It keeps stripped and unstripped variants even when their IDs match.
Pass `--no-dedup` to include copies. Hard links are always counted once.
Use `--root DIR` to resolve debuginfo from a separate filesystem tree.
The supervisor isolates files in worker processes and records failures and
timeouts. The exit status is 1 if a file was not analyzed, a worker died or
the results could not be written. Findings do not change it. This package provides an executable. Rust code can use
`reunwind-elf` and `reunwind-dwarf` directly for parsing.

Unwind tables are checked in linked executables and shared objects.
Relocatable objects (`ET_REL`) are only inventoried, because their tables
need relocations. So are core files, and big-endian files other than s390x,
which reunwind does not support. Counters that start with `skip:` give
their number.

For indexed, nonempty FDEs the audit checks the first and last byte at
the target address width. A covering record must start at or after the
start of the probed FDE. This rejects an outer function at a nested
function's entry while allowing a nested function at the last byte
of an outer one. `hdr:search-recovered` counts endpoints where
the remote lookup succeeds but a plain binary search and unassisted FDE
decode do not supply a covering record. This includes stale key retries
and LoongArch64 records whose start needs index-assisted relocation,
even when the predecessor points to the right record. The original
structural diagnostics for mismatched keys remain visible.
`rust-search_unwind_table-miss` counts failed remote lookups in executable
ranges. `rust-search_unwind_table-wrong-fde` flags a returned record that
starts too early. Other endpoints are counted under `hdr:search-outside-exec`.

On LoongArch64, `hdr:implicit-pcrel` counts records whose relative start
the index confirms even though the CIE lacks an `R` augmentation. Both
endpoints are probed at the corrected addresses. The raw mismatch still
appears in `eh-frame-hdr-entry-loc-mismatch`.

These are metadata probes. The audit skips executable section contents,
so it cannot confirm instruction-dependent SVE epilogue recovery.

`cfa-offset-out-of-range` identifies the first unsigned CFA offset in
each program that exceeds the evaluator's signed range. It reports the
instruction address, opcode and operand separately from malformed or
truncated LEB128 encodings.

For each external tool, `fdes-recognized` counts distinct records in
its output. `fdes-compared` counts records for which both decoders
supplied in-range rows within the comparison budget. It includes
disagreements. Expression comparisons check rule kinds only, and
`fdes-with-uncompared-expressions` counts those records.

## Run from the checkout

To inspect a file without installing the CLI or use the repository's
directory scan wrapper, run these commands from the workspace root.

```sh
cargo run --locked -p elf-unwind-audit -- file /path/to/elf
./scripts/elf-unwind-audit.sh --out /tmp/elf-unwind-audit /path/to/elf-directory
```

The wrapper can also extract a container image with `--image`. To audit
another system without Docker, unpack an
[Ubuntu base archive](https://cdimage.ubuntu.com/ubuntu-base/releases/) or
use `unsquashfs` on a snap, and pass the directory as `--root` too.

When migrating from `scripts/cfi-audit.sh`, use `scripts/elf-unwind-audit.sh`
and replace the `unwind-audit` executable name with `elf-unwind-audit`.
The wrapper defaults to `elf-unwind-audit-out`. Pass `--out cfi-audit-out`
to keep the previous directory. The summary heading now starts with
`# elf-unwind-audit summary`. The `records.tsv` format is unchanged.

## Compressed debug information

The CLI decodes legacy GNU `.zdebug_frame` and ELF `SHF_COMPRESSED`
`.debug_frame` in-process using `miniz_oxide` for zlib and `ruzstd` for
Zstandard. It checks the declared uncompressed size and the checksums in the
compressed stream. It also checks the reserved bit in every Zstandard data
frame, including those after a skippable frame.
