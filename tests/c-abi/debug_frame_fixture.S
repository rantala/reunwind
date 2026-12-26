/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
 */

/* Functions whose call frame information is only in .debug_frame (GNU as manual
 * §7.13.1, .cfi_sections). Neither keeps a frame pointer, so a caller is only found
 * through that CFI. Each calls the function passed in %rdi (AMD64 psABI §3.2.3). */

	.cfi_sections .debug_frame
	.text

/* void debug_frame_call(void (*fn)(void)) */
	.globl	debug_frame_call
	.type	debug_frame_call, @function
debug_frame_call:
	.cfi_startproc
	sub	$24, %rsp
	.cfi_adjust_cfa_offset 24
	call	*%rdi
	add	$24, %rsp
	.cfi_adjust_cfa_offset -24
	ret
	.cfi_endproc
	.size	debug_frame_call, .-debug_frame_call

/* void debug_frame_signal_call(void (*fn)(void)), marked as a signal trampoline
 * (GNU as manual §7.13.22, .cfi_signal_frame), for which GNU as emits a .debug_frame
 * CIE with the augmentation "S" and no augmentation data. */
	.globl	debug_frame_signal_call
	.type	debug_frame_signal_call, @function
debug_frame_signal_call:
	.cfi_startproc
	.cfi_signal_frame
	sub	$24, %rsp
	.cfi_adjust_cfa_offset 24
	call	*%rdi
	add	$24, %rsp
	.cfi_adjust_cfa_offset -24
	ret
	.cfi_endproc
	.size	debug_frame_signal_call, .-debug_frame_signal_call

	.section .note.GNU-stack,"",@progbits
