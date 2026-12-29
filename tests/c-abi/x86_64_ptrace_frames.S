/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf
   stops at two INT3s. R12 holds 0x1111, 0x2222 and 0x3333 from outer to leaf.
   PTRACE_DEBUG_FRAME emits .debug_frame for file-only DWARF walks.

   AMD64 psABI section 3.2.1: each frame must preserve its caller's R12.
   Describe the saved word for the remote DWARF walk. */
#ifdef PTRACE_DEBUG_FRAME
.cfi_sections .debug_frame
#endif
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    pushq %r12
    .cfi_adjust_cfa_offset 8
    .cfi_offset %r12, -16
    movl $\marker, %r12d
.endm

.macro end_frame name
    popq %r12
    .cfi_restore %r12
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

#ifndef PTRACE_DEBUG_FRAME
/* Function whose CIE carries a DW_EH_PE_indirect|pcrel|sdata4 personality pointer,
   used to verify that unindexed .eh_frame fallback routes indirect reads through
   the address space's selected access_mem callback. */
.globl ptrace_indirect_personality
.type ptrace_indirect_personality, @function
ptrace_indirect_personality:
    .cfi_startproc
    .cfi_personality 0x9b, ptrace_personality_slot
    nop
    ret
    .cfi_endproc
    .size ptrace_indirect_personality, .-ptrace_indirect_personality

.data
.align 8
    .byte 0
ptrace_personality_slot:
    .quad 0x12345678
#endif

.section .note.GNU-stack,"",@progbits
