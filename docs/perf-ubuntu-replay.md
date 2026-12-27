<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Ubuntu x86-64 perf replay, December 2026

Reunwind and pinned libunwind (`9bec6eeab947`) produced identical
callchains for every sample below. The table also counts the callchains
that match libdw at every frame.

| Executable | Recordings | Samples | Exact libdw matches |
| --- | ---: | ---: | ---: |
| With `.eh_frame_hdr` | 575 | 15,391 | 13,696 |
| Go, no `.eh_frame` | 16 | 758 | 241 |

Executables with `.eh_frame` but no `.eh_frame_hdr` are not included.

## Comparison method

The workloads were built with the nine cached Ubuntu toolchains. Each
comparison used the same saved stacks, registers and release binaries on
both sides. The releases were 16.04, 18.04, 20.04, 22.04, 24.04, 25.10,
26.04, 26.10 and devel (27.04).

The [Ubuntu matrix runner](../scripts/perf-ubuntu-matrix.sh) builds the
workloads from the `vendor/perf-backtrace-test-progs` submodule. Set `PROGS`
to the absolute path of another checkout to use that instead. Run it with
`KEEP=1` to retain the captures and their root filesystems. Replay each
capture with `perf script --ns -F tid,time,ip,sym,symoff,dso`. Compare
the ordered frames for each TID and timestamp, preserving the order of
samples that share both. The table counts user-space frames.
