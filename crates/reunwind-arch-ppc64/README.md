<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-arch-ppc64

A no_std PowerPC64 cursor for remote Linux samples. Supply NIP, r1 and
other registers by libunwind-ppc64.h number through a `RegisterReader`.
Use `Cursor::lookup_ip` to select the DWARF row and `Cursor::step_dwarf`
to apply it. If perf omitted a leaf's r31 spill below the sampled SP, the
cursor can use the current frame's back chain to reconstruct the frame
base for a standard r31-relative row. This also works through r1-based
wrappers whose DWARF rows preserve r31. Other register saves still follow
DWARF.

When unwind information is absent, use `Cursor::step_without_info`.
For an interrupted PC it checks ABI save and restore sequences, ELFv2
global entries and calls across TOCs before following the stack back chain.
The target memory reader determines the byte order.
