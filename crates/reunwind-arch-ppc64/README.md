<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-arch-ppc64

A no_std PowerPC64 cursor for remote Linux samples. Supply NIP, r1 and
other registers by libunwind-ppc64.h number through a `RegisterReader`.
Use `Cursor::lookup_ip` to select the DWARF row and `Cursor::step_dwarf`
to apply it. Use `Cursor::step_back_chain` only when unwind information
is absent. The target memory reader determines the byte order.

Linux signal recovery recognizes each instruction of the rt_sigreturn
trampoline and restores the interrupted instruction and link register.
