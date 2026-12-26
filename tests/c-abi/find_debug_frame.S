/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Target for test_find_debug_frame.c: a leaf whose CFI is only in .debug_frame, with an
 * end label that bounds its range. DW_CFA_nop (0) padding makes the section worth
 * compressing for objcopy. Architecture-neutral (x86-64 and AArch64). */

.text
.cfi_sections .debug_frame
.global debug_frame_target
.type debug_frame_target, %function
debug_frame_target:
.cfi_startproc
.rept 16
    .cfi_escape 0, 0, 0, 0, 0, 0, 0, 0
.endr
    nop
    ret
.cfi_endproc
.global debug_frame_target_end
debug_frame_target_end:
.size debug_frame_target, .-debug_frame_target
.section .note.GNU-stack,"",%progbits
