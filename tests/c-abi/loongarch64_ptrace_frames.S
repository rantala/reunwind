/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf
   sends itself SIGTRAP twice. s0 holds 0x1111, 0x2222 and 0x3333 from outer
   to leaf.

   LoongArch ELF psABI, Register Convention and Stack Alignment:
   r1 is RA, r23 is callee-saved s0, and SP is 16-byte aligned. */
#include <asm/unistd.h>
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    addi.d $sp, $sp, -16
    .cfi_def_cfa_offset 16
    st.d $s0, $sp, 0
    .cfi_offset 23, -16
    st.d $ra, $sp, 8
    .cfi_offset 1, -8
    li.w $s0, \marker
.endm
.macro end_frame name
    ld.d $s0, $sp, 0
    .cfi_restore 23
    ld.d $ra, $sp, 8
    .cfi_restore 1
    addi.d $sp, $sp, 16
    .cfi_def_cfa_offset 0
    jr $ra
    .cfi_endproc
    .size \name, .-\name
.endm
.macro trap_self stop
    li.w $a7, __NR_getpid
    syscall 0
    li.w $a1, 5 /* SIGTRAP, Linux UAPI asm-generic/signal.h */
    li.w $a7, __NR_kill
    syscall 0
    .globl \stop
\stop:
.endm
begin_frame ptrace_outer, 0x1111
    bl ptrace_middle
    .globl ptrace_outer_return
ptrace_outer_return:
    end_frame ptrace_outer
begin_frame ptrace_middle, 0x2222
    bl ptrace_leaf
    .globl ptrace_middle_return
ptrace_middle_return:
    end_frame ptrace_middle
begin_frame ptrace_leaf, 0x3333
    trap_self ptrace_first_stop
    trap_self ptrace_second_stop
    end_frame ptrace_leaf
.section .note.GNU-stack,"",@progbits
