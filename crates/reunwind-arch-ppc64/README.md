<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-arch-ppc64

A no_std PowerPC64 cursor for remote Linux samples. Supply NIP, r1 and
other registers by libunwind-ppc64.h number through a `RegisterReader`.
Use `Cursor::lookup_ip` to select the DWARF row and `Cursor::step_dwarf`
to apply it. When unwind information is absent, use `Cursor::step_without_info`.
For an interrupted PC it checks ABI save and restore sequences, ELFv2
global entries and calls across TOCs before following the stack back chain.
The target memory reader determines the byte order.
