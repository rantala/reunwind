<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Public Header Provenance

`libunwind.h` is an MIT-licensed dispatcher adapted from upstream's
`include/api/libunwind.h.in` at commit `80cf98857fbff55f3335be7b304b450b3ce805c3`.

`scripts/stage-headers.sh` configures `libunwind-common.h` from the pinned
libunwind submodule and stages the public headers from its `include/api/`
directory, preserving the upstream MIT notices. The pin at
`8690026dcd83961e7f76f533a99ee086c31607d2` adds `UNW_PUBLIC` visibility
annotations. The dispatcher template is unchanged.

For x86-64 perf, the script permits direct inclusion of `libunwind-ppc64.h`
and guards the PowerPC context capture macros. The shared procedure info
type stays visible before the dynamic and common headers use it.

The staging script restricts
`libunwind-riscv.h` to RV64 and selects LP64D types when a foreign compiler
includes the header.

`aarch64-fpsimd.patch` adapts the staged Linux AArch64 capture macro to
save the Linux UAPI `fpsimd_context` in the compact context's reserved
area. It uses the layout in `asm/sigcontext.h` and AAPCS64 §6.1.2.
The pinned macro does not capture D8–D15. The local macro saves all 32
vector registers and the
status and control registers before reusing its integer scratch register.
