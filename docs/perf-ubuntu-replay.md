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

Measured on December 27, 2026 at `f6f82af` against libunwind
(commit `7980a47f`), with perf 7.3 and the `cpu-clock:u` event on Ubuntu 22.04,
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

Use a perf binary linked against `libunwind.so.11` and
`libunwind-x86_64.so.11`. Before recording or comparing, the runner
checks that the loader resolves both libraries to the files in `REF_LIB`
and `RUST_LIB` respectively. The two directories must supply distinct files.

### Weekly comparisons

The [weekly job](../.github/workflows/weekly-upstream.yml) requires one
result per requested workload and at least one frame from reunwind in each
report. Perf can print TIDs and timestamps even after discarding every
callchain. The Go and compressed C workloads must also recover a caller
of `main.spin` or `spin` respectively.
A reference failure prints its status and stderr. The job saves the frame
reports, diffs, stderr and toolchain versions for 14 days even on success.
Failed jobs also retain the captures and their root filesystems.

Linux commit `88b4275ff542` introduced an x86-64 perf adapter that loses
the local table format on the way from `dwarf_find_debug_frame` to
`dwarf_search_unwind_table`. If the build probe misses the staged headers,
perf can also pass a failed lookup's empty IP range to libunwind. The
curated job points the probe at the staged library and corrects the known
adapter in its disposable Linux checkout. It checks for a positive lookup,
preserves the table format and accounts for the executable mapping's file
offset in the GCC PIE workloads. Both libraries use that same perf binary.
The separate Linux HEAD jobs build unmodified sources.

With no `.eh_frame_hdr`, perf supplies no index for the C workload. On
2027-01-02, the x86-64 replay with Linux `4282ca8931bb` preserved the
sampled IP with reunwind and printed only timestamps with the reference.
The local ABI fixture separately tests a walk through unindexed `.eh_frame`.

### Stack dump controls

`cfi-edge:stack_dump` uses `STACK` (65,528 bytes by default) and must
recover the caller. `cfi-edge:stack_dump_short` records 4,088 bytes and
must stop at the leaf. The saved return address starts at byte 4,088.
The runner checks the short size with `perf evlist -v` on replay, so
record that case again if the capture predates this check.

The matrix requires both controls by default. Set `PROGRAMS` to select
a subset. A failed build, missing rootfs for recording, or missing or
failed selected control makes the run exit nonzero. Skipped releases
contribute no samples to the summary. Other differences remain available
for inspection. Each checker includes libdw even with `LIBDW=0`, which
skips only the separate libdw report. On 2027-01-02, replaying the Ubuntu
26.04 and devel captures with elfutils 0.194 on x86-64, libdw stopped
before `main` for `def_cfa_after_expr` and received SIGSEGV for
`deref_size`. Both failures also reproduced with unmodified Linux perf.
The weekly job checks the reunwind chains independently of libdw.

Pruning happens after comparison. An empty report, differing samples or
a failed scenario check retains the recording. A failed recording keeps
the rootfs even if perf produced no data. Use `STEPS=compare` to retry
retained recordings. The runner lists previously pruned successes separately
and preserves their reports. A new recording invalidates the prior result.

On an x86-64 glibc host, set `PERF`, `REF_LIB` and `RUST_LIB` as for the
matrix and run [verify-perf-stack.sh](../scripts/verify-perf-stack.sh).
CI runs this check without Docker. It records both controls, checks rejection
of a 4,080-byte dump and a leaf-only full control, and tests replay after
pruning and recovery from missing inputs.
