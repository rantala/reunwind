/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf
   stops at two INT3s. ESI holds 0x1111, 0x2222 and 0x3333 from outer to leaf.
   PTRACE_DEBUG_FRAME emits .debug_frame for file-only DWARF walks.

   i386 psABI §2.2: ESI is callee-saved. Align ESP before each call. */
#ifdef PTRACE_DEBUG_FRAME
.cfi_sections .debug_frame
#endif
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    subl $8, %esp
    .cfi_adjust_cfa_offset 8
    pushl %esi
    .cfi_adjust_cfa_offset 4
    .cfi_offset %esi, -16
    movl $\marker, %esi
.endm

.macro end_frame name
    popl %esi
    .cfi_restore %esi
    .cfi_adjust_cfa_offset -4
    addl $8, %esp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size \name, .-\name
.endm

begin_frame ptrace_outer, 0x1111
    call ptrace_middle
    .globl ptrace_outer_return
ptrace_outer_return:
    end_frame ptrace_outer

begin_frame ptrace_middle, 0x2222
    call ptrace_leaf
    .globl ptrace_middle_return
ptrace_middle_return:
    end_frame ptrace_middle

begin_frame ptrace_leaf, 0x3333
    int3
    .globl ptrace_first_stop
ptrace_first_stop:
    int3
    .globl ptrace_second_stop
ptrace_second_stop:
    end_frame ptrace_leaf

.section .note.GNU-stack,"",@progbits
