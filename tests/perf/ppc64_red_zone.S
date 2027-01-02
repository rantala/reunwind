/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> */

/* Synthetic perf image for ppc64-red-zone-cfa. Model the loader
   leaf, wrapper and caller using ELFv2 §§2.2.2, 2.4.1 (LR column 65)
   and DWARF 5 §6.4.2.
   The verifier samples the leaf after it has overwritten r31. */
.abiversion 2
.text
.globl _start
.type _start, @function
_start:
.cfi_startproc
	.cfi_undefined 65
	bl loader_call
	trap
.cfi_endproc
.size _start, .-_start

.type loader_call, @function
loader_call:
.cfi_startproc
	mflr 0
	std 0,16(1)
	.cfi_offset 65,16
	std 31,-8(1)
	.cfi_offset 31,-8
	stdu 1,-32(1)
	.cfi_def_cfa_offset 32
	mr 31,1
	.cfi_def_cfa_register 31
	/* Additional dynamic space preserves the original back chain. */
	ld 9,0(1)
	stdu 9,-32(1)
	bl loader_leaf
	bl loader_wrapper
	trap
.cfi_endproc
.size loader_call, .-loader_call

/* Like the ld64.so.2 wrapper, save LR and leave r31 untouched. */
.type loader_wrapper, @function
loader_wrapper:
.cfi_startproc
	mflr 0
	std 0,16(1)
	.cfi_offset 65,16
	stdu 1,-48(1)
	.cfi_def_cfa_offset 48
	bl loader_leaf
	/* Malformed row. Claim a fresh save where the leaf spilled r31.
	   The matching address alone cannot establish that r31 survived. */
	.cfi_offset 31,-56
	bl loader_leaf
	trap
.cfi_endproc
.size loader_wrapper, .-loader_wrapper

.type loader_leaf, @function
loader_leaf:
.cfi_startproc
	std 31,-8(1)
	.cfi_offset 31,-8
	mr 31,5
	ld 31,-8(1)
	.cfi_restore 31
	blr
.cfi_endproc
.size loader_leaf, .-loader_leaf

.section .note.GNU-stack,"",@progbits
