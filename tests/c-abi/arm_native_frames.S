/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* AAPCS32 §§6.1 and 6.2: preserve r4 and keep SP eight-byte aligned at
   calls. Describe both wrappers using EHABI32 §6 and DWARF 5 §6.4. */
.syntax unified
.text
.cfi_sections .eh_frame
.arm
.align 2
.global arm_parent
.type arm_parent,%function
arm_parent:
.fnstart
.cfi_startproc
    .save {r4, lr}
    push {r4, lr}
    .cfi_def_cfa_offset 8
    .cfi_offset r4, -8
    .cfi_offset lr, -4
    mov r4, #42
    str sp, [r0]
    bl thumb_child
.global arm_return
arm_return:
    pop {r4, pc}
.cfi_endproc
.fnend
.size arm_parent, .-arm_parent

.thumb
.align 2
.type thumb_child,%function
.thumb_func
thumb_child:
.fnstart
.cfi_startproc
    .save {r4, lr}
    push {r4, lr}
    .cfi_def_cfa_offset 8
    .cfi_offset r4, -8
    .cfi_offset lr, -4
    movs r4, #73
    mov r1, sp
    str r1, [r0, #4]
    bl arm_capture
.global thumb_return
thumb_return:
    pop {r4, pc}
.cfi_endproc
.fnend
.size thumb_child, .-thumb_child

/* arm-vfp-register-source: the pinned native libraries lose the caller here.
   AADWARF32 §4.1 and DWARF 5 §6.4.2.3: keep LR in S0, column 64.
   Capture SP, LR, PC and D0 in libunwind-arm.h's unw_tdep_context_t. */
.arm
.fpu vfpv3-d16
.align 2
.global arm_vfp_return
.type arm_vfp_return,%function
arm_vfp_return:
.cfi_startproc
    .cfi_def_cfa sp, 0
    /* D8 in D9, columns 264 and 265. The test fills in the captured D9. */
    .cfi_register 264, 265
    vmov s0, lr
    .cfi_register 14, 64
    mov lr, #0
    str sp, [r0, #52]
    str lr, [r0, #56]
.Lsample:
    adr r1, .Lsample
    str r1, [r0, #60]
    vstr d0, [r0, #64]
    vmov lr, s0
    .cfi_restore lr
    mov r0, lr
    bx lr
.cfi_endproc
.size arm_vfp_return, .-arm_vfp_return
.section .note.GNU-stack,"",%progbits
