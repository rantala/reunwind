/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* System V i386 psABI, Function Calling Sequence. Preserve ESI and EBP
   and align ESP to 16 bytes before calls. DWARF 5 §6.4 describes the
   frameless variant. The EBP variant deliberately has no FDE. */
.text
.globl x86_parent
.type x86_parent,@function
x86_parent:
.cfi_startproc
    pushl %esi
    .cfi_adjust_cfa_offset 4
    .cfi_offset %esi,-8
    subl $8,%esp
    .cfi_adjust_cfa_offset 8
    movl 16(%esp),%eax
    movl %esp,(%eax)
    movl $42,%esi
    call x86_middle
.globl x86_parent_return
x86_parent_return:
    addl $8,%esp
    .cfi_adjust_cfa_offset -8
    popl %esi
    .cfi_restore %esi
    .cfi_adjust_cfa_offset -4
    ret
.cfi_endproc
.size x86_parent,.-x86_parent

.type x86_middle,@function
x86_middle:
#ifdef USE_EBP_CHAIN
    pushl %ebp
    movl %esp,%ebp
    pushl %esi
#else
    .cfi_startproc
    pushl %esi
    .cfi_adjust_cfa_offset 4
    .cfi_offset %esi,-8
    subl $4,%esp
    .cfi_adjust_cfa_offset 4
#endif
    movl $73,%esi
    pushl %eax
#ifndef USE_EBP_CHAIN
    .cfi_adjust_cfa_offset 4
#endif
    movl %esp,4(%eax)
    call x86_leaf
.globl x86_middle_return
x86_middle_return:
#ifdef USE_EBP_CHAIN
    addl $4,%esp
    popl %esi
    leave
#else
    addl $8,%esp
    .cfi_adjust_cfa_offset -8
    popl %esi
    .cfi_adjust_cfa_offset -4
    .cfi_restore %esi
#endif
    ret
#ifndef USE_EBP_CHAIN
    .cfi_endproc
#endif
.size x86_middle,.-x86_middle
.section .note.GNU-stack,"",@progbits
