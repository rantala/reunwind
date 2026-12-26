/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf
   sends itself SIGTRAP twice. r4 holds 0x1111, 0x2222 and 0x3333 from outer
   to leaf, and the middle frame is Thumb. With PTRACE_NATIVE_COMPANION, the
   middle and outer frames also trap after their calls, for resume checks.

   AAPCS32 §6.1 and §6.3: preserve r4 and r7 and keep SP aligned.
   EHABI32 §6: each function has an exception index entry. */
#include <asm/unistd.h>
.syntax unified
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, %function
\name:
    .fnstart
    .save {r4, r5, r7, lr}
    push {r4, r5, r7, lr}
    movw r4, #\marker
.endm
.macro end_frame name
    pop {r4, r5, r7, pc}
    .fnend
    .size \name, .-\name
.endm

.macro trap_self stop
    mov r7, #__NR_getpid
    svc #0
    mov r1, #5      /* SIGTRAP, Linux UAPI asm/signal.h */
    mov r7, #__NR_kill
    svc #0
    .globl \stop
\stop:
.endm

.arm
begin_frame ptrace_outer, 0x1111
    bl ptrace_middle
    .globl ptrace_outer_return
ptrace_outer_return:
#ifdef PTRACE_NATIVE_COMPANION
    trap_self ptrace_outer_resumed_stop
#endif
    end_frame ptrace_outer

.thumb
.thumb_func
begin_frame ptrace_middle, 0x2222
    bl ptrace_leaf
    /* AAPCS32 §6.3: BL records the caller's Thumb state in LR bit 0. */
    .globl ptrace_middle_return
    .set ptrace_middle_return, . + 1
#ifdef PTRACE_NATIVE_COMPANION
    trap_self ptrace_resumed_stop
#endif
    end_frame ptrace_middle

.arm
begin_frame ptrace_leaf, 0x3333
    trap_self ptrace_first_stop
    trap_self ptrace_second_stop
    end_frame ptrace_leaf

.section .note.GNU-stack,"",%progbits
