/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* AAPCS32 §§6.1, 6.2 and EHABI32 §6. Interrupt a known frame without
   adding a libc wrapper between the signal and the caller to resume.
   Also test that ordinary resume restores LR independently of PC. */
#include "arm_context.h"
.syntax unified
.text
.arm
.align 2
/* AAPCS32 §6.3. Return via the restored LR, which can select Thumb. */
.global arm_return_via_lr
.type arm_return_via_lr,%function
arm_return_via_lr:
    add r0, r0, #1
    bx lr
.size arm_return_via_lr, .-arm_return_via_lr

.global arm_interrupt
.type arm_interrupt,%function
arm_interrupt:
.fnstart
    .save {r7, lr}
    push {r7, lr}
    mov r7, #SYS_kill
    svc #0
    udf #0                  /* resume must transfer directly to the caller */
.fnend
.size arm_interrupt, .-arm_interrupt
.section .note.GNU-stack,"",%progbits

/* DWARF 5 §6.4 and LSB §10.6: a second signal row describes the
   interrupted caller using only the two saved words above. */
.text
.arm
.align 2
.global arm_signal_row
.type arm_signal_row,%function
arm_signal_row:
.cfi_startproc
    .cfi_signal_frame
    .cfi_def_cfa sp, 8
    .cfi_offset r7, -8
    .cfi_offset lr, -4
    .cfi_offset pc, -4
    nop
    bx lr
.cfi_endproc
.size arm_signal_row, .-arm_signal_row

/* EHABI32 §§6, 10.3: identical stackless leaves. Only the index
   distinguishes a refusal (use LR fallback) from implicit finish. */
.macro leaf name, refuse
.global \name
.type \name,%function
\name:
.fnstart
.if \refuse
    .cantunwind
.endif
    udf #0
.fnend
.size \name, .-\name
.endm
leaf arm_cantunwind, 1
leaf arm_finish, 0
