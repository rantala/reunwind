<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-ptrace

The native register layouts translate public libunwind register numbers
to Linux register-set slots for x86-64, AArch64, RV64, Armv7, i386, s390x
and LoongArch64, and to FreeBSD's on amd64, arm64, riscv64 and armv7. The ptrace companion uses these layouts with the bytes
returned by `PTRACE_GETREGSET`, limited to the kernel's output `iov_len`.
The coredump companion uses them with the selected thread's ELF notes.

RV64 DWARF expressions can read `vlenb` from the fifth word of the
`NT_RISCV_VECTOR` header. The ptrace companion requests just this header.
Core notes must also contain all 32 vector registers at the stated width.

On x86-64 both companions read the opmask and APX registers from the
`NT_X86_XSTATE` image for CFI that refers to them. The offsets come from
CPUID for a stopped process and from the core-wide `NT_X86_XSAVE_LAYOUT`
note for a core. A component must be enabled and lie completely in the image.

On i386 the integer accessor reads FCW, FSW, the full FTW, FCS and FDS
(low 16 bits), and FIP and FEA (32 bits) from Linux `NT_PRFPREG`.
FOP and MXCSR require `NT_PRXFPREG` because compat kernels omit FOP from
legacy FCS. Writes prefer FXSAVE to preserve FOP, compress the tag word
and leave MXCSR validation to the kernel. FCS and FDS are read-only
apart from unchanged restores since compat kernels synthesize them.
