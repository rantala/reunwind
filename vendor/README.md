<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Vendored submodules and specifications

None of the submodules in `vendor/` are required to compile, lint, or test the
Rust workspace (`cargo build --workspace`, `cargo test --workspace`,
`cargo clippy --workspace --all-targets`, `cargo doc --workspace`).
`Cargo.toml` excludes `vendor/` from the workspace.

The submodules hold:

- public C headers, ABI baselines and upstream tests for differential checking
  (`libunwind`),
- differential `perf` replay workloads (`perf-backtrace-test-progs`), and
- primary DWARF, ELF and processor ABI/ISA specifications and the Linux man
  pages for offline clean-room reference.

[LSB/](LSB/), [RFC/](RFC/) and [xz/](xz/) hold plain copies of specifications. The
LSB and the RFCs have no official Git repository with their text, and the `.xz`
format is a single file in the XZ Utils repository.

Most files in a full checkout are in `vendor/`. To leave them out of a search, use
`rg -g '!vendor' <pattern> .` or `git grep <pattern> -- ':!vendor'`.

## Initializing submodules selectively

Initialize only the submodules you need:

```sh
# Stage or package public C headers, and run C ABI or differential scripts
git submodule update --init vendor/libunwind

# Optional workloads for perf replay comparisons and benchmarks
git submodule update --init vendor/perf-backtrace-test-progs

# Optional offline copy of a single specification repository
git submodule update --init vendor/dwarf-doc
```

`.gitmodules` marks the specifications as shallow, so Git fetches only the
pinned commit. Pass `--no-recommend-shallow` for their full history.

`git submodule update --init --recursive` fetches every submodule below. CI
uses shallow checkouts of `vendor/libunwind` for C headers, ABI baselines
and reference builds. Only the strace, perf and Go job also fetches
`vendor/perf-backtrace-test-progs`. Pure Rust jobs skip submodules.

Without `--recursive`, `riscv-isa-manual` lacks its nested `docs-resources`
submodule. Only building the manual needs it, not reading the sources.

`vendor/libunwind` is required by `./scripts/stage-headers.sh`,
`cargo package`, `./scripts/verify-packages.sh`, `./scripts/diff-test.sh`,
`./scripts/build-reference.sh`, the C ABI `./scripts/verify-*.sh` scripts and, when
it builds the reference library or perf, `./scripts/prepare-perf-bench.sh`. Under the
[clean-room rules](../AGENTS.md#clean-room-implementation-and-licensing),
implementation code in `vendor/libunwind/src/` is never copied or translated.

`vendor/perf-backtrace-test-progs` supplies the workloads for
`./scripts/perf-ubuntu-matrix.sh`, `./scripts/verify-perf-stack.sh` and
`./scripts/prepare-perf-bench.sh` when `PROGS` or `--workloads` is not set.

## Submodules

### Testing, ABI baselines and public C headers

| Submodule | Upstream | Role |
| --- | --- | --- |
| `libunwind` | [libunwind/libunwind](https://github.com/libunwind/libunwind) | Public C headers (`include/api/`), ABI XML baselines (`src/abi/`), upstream C tests (`tests/`), man pages (`doc/`), and out-of-tree Meson reference builds. |
| `perf-backtrace-test-progs` | [rantala/perf-backtrace-test-progs](https://github.com/rantala/perf-backtrace-test-progs) | Differential `perf` unwind workloads and `compare.py` callchain verifier. |

### Specifications (reference only)

These repositories are never required for builds, packaging or tests.

| Submodule | Upstream | Role |
| --- | --- | --- |
| `dwarf-doc` | [dwarfstd/dwarf-doc](https://git.dwarfstd.org/dwarf-doc/) | DWARF Debugging Information Format Version 5 standard (LaTeX source in `dwarf5/latexdoc/`). |
| `dwarf-spec` | [dwarfstd/dwarf-spec](https://git.dwarfstd.org/dwarf-spec/) | DWARF Debugging Information Format working draft for DWARF 6 (`latexdoc/`), with a summary of the changes since DWARF 5. |
| `gabi` | [xinuos/gabi](https://github.com/xinuos/gabi) | Generic System V ABI 4.2 (ELF object file format). For `ELFCOMPRESS_ZSTD` see the [4.3 draft §3.7, Table 3.6](https://gabi.xinuos.com/elf/03-sheader.html#compressed-sections). |
| `Linux-ABI` | [x86-psABIs/Linux-ABI](https://gitlab.com/x86-psABIs/Linux-ABI) | Linux Extensions to the gABI: `.eh_frame`, `.eh_frame_hdr`, `PT_GNU_EH_FRAME`, build IDs and `.note.gnu.property`. Supplements the LSB, which defines the `DW_EH_PE_*` values. |
| `man-pages` | [docs/man-pages](https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git) | Linux man pages (`man/`), such as `ptrace(2)`, `sigreturn(2)`, `dl_iterate_phdr(3)`, `proc_pid_maps(5)` and `vdso(7)`. |
| `abi-aa` | [ARM-software/abi-aa](https://github.com/ARM-software/abi-aa) | Application Binary Interface for the Arm Architecture (`aapcs64`, `aadwarf64`, `aaelf64`, `pauthabielf64`, `aapcs32`, `aadwarf32`, `aaelf32`, `ehabi32`). |
| `x86-64-ABI` | [x86-psABIs/x86-64-ABI](https://gitlab.com/x86-psABIs/x86-64-ABI) | System V ABI, AMD64 Architecture Processor Supplement. |
| `i386-ABI` | [x86-psABIs/i386-ABI](https://gitlab.com/x86-psABIs/i386-ABI) | System V ABI, Intel386 Architecture Processor Supplement. |
| `riscv-elf-psabi-doc` | [riscv-non-isa/riscv-elf-psabi-doc](https://github.com/riscv-non-isa/riscv-elf-psabi-doc) | RISC-V ABIs Specification (ELF psABI, LP64D calling convention, DWARF register numbers). |
| `riscv-isa-manual` | [riscv/riscv-isa-manual](https://github.com/riscv/riscv-isa-manual) | RISC-V Instruction Set Manual (Unprivileged and Privileged ISA, referenced by the RV64I/RVC prologue scanner). |
| `la-abi-specs` | [loongson/la-abi-specs](https://github.com/loongson/la-abi-specs) | LoongArch Application Binary Interface specifications (`lapcs`, `laelf`, `ladwarf`). |
| `LoongArch-Documentation` | [loongson/LoongArch-Documentation](https://github.com/loongson/LoongArch-Documentation) | LoongArch Architecture Reference Manual (Volume 1 ISA referenced by the LoongArch64 prologue scanner, plus toolchain conventions). |
| `s390x-abi` | [IBM/s390x-abi](https://github.com/IBM/s390x-abi) | ELF Application Binary Interface s390x Supplement. |

Cite RISC-V psABI sections by name. For example, *DWARF Register Numbers*
moved from §11 in version 1.0 to §13 in the pinned draft. See
`riscv-elf-psabi-doc/riscv-dwarf.adoc` for the column mapping and
`riscv-elf-psabi-doc/riscv-cc.adoc` for register roles and calling conventions.

RISC-V Unprivileged ISA section numbers in the code refer to edition
20260120. The pinned development tree reorganizes the chapters. Under
`riscv-isa-manual/src/unpriv/`, see `intro.adoc` for instruction length,
`rv32.adoc` and `rv64.adoc` for base instructions, `zca.adoc`, `zcb.adoc`
and `zcd.adoc` for compressed instructions, `vector-common.adoc` for vector
registers and `vlenb`, and `cfi.adoc` for `Zicfiss` and the `ssp` CSR.
The instruction listings cited as chapter 36 are in `rv-32-64g.adoc`.

### Specification texts

These files are unmodified downloads and need no submodule. Do not edit or
reformat them. The RFCs come from the [RFC Editor](https://www.rfc-editor.org/).

| File | Used for |
| --- | --- |
| [LSB-Core-generic.html](LSB/LSB-Core-generic.html) | [LSB Core 5.0, Generic Part](https://refspecs.linuxbase.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic.html): `.eh_frame`, `.eh_frame_hdr` and pointer encodings (§10.5 and §10.6). |
| [rfc1950.txt](RFC/rfc1950.txt) | zlib streams in compressed debug sections: header and Adler-32 checksum. |
| [rfc1951.txt](RFC/rfc1951.txt) | DEFLATE blocks and the output size bound. |
| [rfc1952.txt](RFC/rfc1952.txt) | The CRC-32 of §8 that verifies `.gnu_debuglink` files. |
| [rfc8878.txt](RFC/rfc8878.txt) | Zstandard frames and blocks in compressed debug sections. |
| [xz-file-format.txt](xz/xz-file-format.txt) | [.xz file format](https://github.com/tukaani-project/xz/blob/v5.8.5/doc/xz-file-format.txt) from XZ Utils 5.8.5: the compressed ELF image in `.gnu_debugdata`. |

### Specifications not included

The code also cites these documents. Most have no public Git repository.

| Document | Used for |
| --- | --- |
| [DWARF 4](https://dwarfstd.org/dwarf4std.html) | Call frame information of older producers. |
| [Arm Architecture Reference Manual, A-profile (DDI 0487)](https://support.arm.com/documentation/ddi0487/latest) and [Armv7-A/R (DDI 0406)](https://support.arm.com/documentation/ddi0406/latest) | A64, A32 and T32 instruction encodings. |
| [Intel SDM](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html) | x86 instruction encodings and stack effects. |
| [z/Architecture Principles of Operation (SA22-7832)](https://www.ibm.com/docs/en/module_1678991624569/pdf/SA22-7832-14.pdf) | s390x instruction encodings. |
| [GDB Manual §18.3](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Separate-Debug-Files.html) and [MiniDebugInfo](https://sourceware.org/gdb/current/onlinedocs/gdb.html/MiniDebugInfo.html) | Separate debuginfo lookup and `.gnu_debugdata`. |
| [Linux kernel](https://github.com/torvalds/linux) | Signal frames, vDSO and UAPI layouts. Too large for a submodule. The perf comparisons use a checkout in `../linux`. |

## Licensing

The specification texts keep their own notices. RFC 1950, 1951 and 1952 permit
copying with the notices preserved. RFC 8878 is subject to the
[IETF Trust Legal Provisions](https://trustee.ietf.org/license-info), which permit
unmodified copies. The LSB is under the GNU Free Documentation License 1.1, whose
text the file includes. The `.xz` format document is in the public domain. The
project's `MIT OR Apache-2.0` license does not cover any of them.

Each submodule is governed by its own upstream license. `Linux-ABI` does not
state one for its text, so only refer to it. None of the
specification repositories or `perf` workloads are compiled into or packaged
with the `reunwind` crates; only the MIT-licensed public C headers staged from
`vendor/libunwind/include/api/` ship with the C ABI crates (see
[include/PROVENANCE.md](../include/PROVENANCE.md)).
