<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Ubuntu x86-64 perf replay, December 2026

## Default workloads on nine releases

Reunwind and pinned libunwind (`9bec6eeab947`) produced identical
callchains for every sample below. The table also counts the callchains
that match libdw at every frame.

| Executable | Recordings | Samples | Exact libdw matches |
| --- | ---: | ---: | ---: |
| With `.eh_frame_hdr` | 575 | 15,391 | 13,696 |
| Go, no `.eh_frame` | 16 | 758 | 241 |

Executables with `.eh_frame` but no `.eh_frame_hdr` are not included.

## Scenarios, 32-bit, musl and other toolchain variants

Measured on December 27, 2026 at `f6f82af` against the pinned libunwind
(`7980a47f`), with perf 7.3 and the `cpu-clock:u` event on Ubuntu 22.04,
24.04 and 26.04. "Scenario passes" counts the recordings where every sample
has the callchain that the workload's author expects.

| Programs | Recordings | Samples | Samples that differ | Scenario passes, libunwind | Scenario passes, reunwind |
| --- | ---: | ---: | ---: | ---: | ---: |
| C, C++, Rust and `corner` | 247 | 3,530 | 6 | 8 of 12 | 8 of 12 |
| Go | 9 | 86 | 0 | | |
| `dynamic-corner`, SFrame, signals, libgcc | 91 | 5,105 | 0 | 53 of 72 | 53 of 72 |
| Hand-written CFI | 240 | 11,876 | 2,946 | 132 of 240 | 189 of 240 |
| 32-bit | 51 | 3,229 | 6 | 18 of 24 | 18 of 24 |
| musl | 12 | 397 | 0 | 3 of 9 | 3 of 9 |

In every sample that differs, reunwind has the longer callchain, and it
passes every scenario that libunwind passes. The differences are:

- Hand-written CFI: the cases listed in [deviations](deviations.md), such as
  `DW_CFA_val_offset`, register rules, nested FDEs and damaged
  `.eh_frame_hdr` indexes.
- `c-gcc-O2-debugframe-zstd`: libunwind does not read zstd sections.
- `corner` on 32-bit x86: one call at the very end of a function.

The scenarios that both libraries fail have no unwind information to use,
or lose it before the library is asked:

- perf reads the `.eh_frame_hdr` table itself and does not accept its
  PC-relative, data-relative and 64-bit encodings.
- musl's `raise` and `clone` have no call frame information in Ubuntu's
  build, so a walk through them ends there.
- perf drops the whole callchain when a step fails, also when stopping is
  right (`stack_over`, `div_zero`, `mod_zero`).
- 32-bit `.debug_frame` tables do not work from a 64-bit perf. The table
  address that `unw_dyn_info_t` holds has 32 bits there.

A 32-bit recording needs a perf that chooses the libunwind backend from the
ELF machine of the recorded program. The `.debug_frame` programs need one
that passes that section's tables to the library.

`apx-edge` and `shstk-edge` need a processor with APX or CET. The matrix also
leaves out the scenarios that use breakpoint events.

## Go and compressed `.debug_frame`

The Go linker compresses `.debug_frame` with zlib. Replayed with perf 7.3 on December 27, 2026, all chains are the same with
reunwind and libunwind. Compared with libdw:

| Program | Samples | Same as libdw |
| --- | ---: | ---: |
| `go` | 899 | 897 |
| `go-noopt` | 2,113 | 2,112 |
| `gocgo` | 397 | 257 |
| `c-gcc-O2-debugframe-gz` | 748 | 748 |

The three remaining `go` and `go-noopt` samples have one more unknown frame
below `runtime.clone` or `runtime.systemstack`. The other `gocgo` samples
differ at `runtime.asmcgocall`, which switches stacks.

## Comparison method

The workloads were built with the cached Ubuntu toolchains. Each
comparison used the same saved stacks, registers and release binaries on
both sides. The nine releases were 16.04, 18.04, 20.04, 22.04, 24.04, 25.10,
26.04, 26.10 and devel (27.04).

The [Ubuntu matrix runner](../scripts/perf-ubuntu-matrix.sh) builds the
workloads from the `vendor/perf-backtrace-test-progs` submodule. Set `PROGS`
to the absolute path of another checkout to use that instead. Entries of the
form `program:scenario` record one case of a workload and check its expected
callchain. Set `EVENT=cpu-clock:u` on machines without hardware counters. Run it with
`KEEP=1` to retain the captures and their root filesystems. Replay each
capture with `perf script --ns -F tid,time,ip,sym,symoff,dso`. Compare
the ordered frames for each TID and timestamp, preserving the order of
samples that share both. The table counts user-space frames.
