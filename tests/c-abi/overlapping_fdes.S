/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Target for test_overlapping_fdes.c. Hand-written .eh_frame records give
   overlap_inner an eight-byte FDE, then its real one, inside the range of
   overlap_outer. LLD indexes only the first record of a duplicate start.
   The frame record lets a walk continue without the dropped FDE. */

.text
.balign 16
.globl overlap_outer
.type overlap_outer, @function
overlap_outer:
    .skip 64, 0xcc
.globl overlap_inner
.type overlap_inner, @function
overlap_inner:
    push %rbp
    .nops 7
    mov %rsp, %rbp
    call *%rdi
.globl overlap_return
overlap_return:
    pop %rbp
    ret
.globl overlap_inner_end
overlap_inner_end:
    .skip 64, 0xcc
.globl overlap_outer_end
overlap_outer_end:

/* Pass the callback on with the stack alignment of an ordinary call. */
.globl overlap_call
.type overlap_call, @function
overlap_call:
    sub $8, %rsp
    call overlap_inner
.globl overlap_call_return
overlap_call_return:
    add $8, %rsp
    ret
overlap_call_end:

/* LSB Core 5.0 §10.6.1 and AMD64 psABI §3.6.2: zR, data alignment -8,
   RIP return column, pcrel sdata4 pointers, CFA = RSP + 8, RIP at CFA - 8. */
.section .eh_frame, "a", @unwind
.Lcie:
    .long .Lcie_end - .Lcie_id
.Lcie_id:
    .long 0
    .byte 1
    .asciz "zR"
    .byte 1, 0x78, 16, 1, 0x1b
    .byte 0x0c, 7, 8, 0x90, 1
    .balign 4
.Lcie_end:

.macro fde start, end, rows:vararg
    .long 2f - 1f
1:  .long 1b - .Lcie
    .long \start - .
    .long \end - \start
    .byte 0
    .ifnb \rows
    .byte \rows
    .endif
    .balign 4
2:
.endm

    fde overlap_inner, overlap_inner + 8
    /* After the push, CFA = RSP + 16 and RBP is at CFA - 16. */
    fde overlap_inner, overlap_inner_end, 0x41, 0x0e, 16, 0x86, 2
    fde overlap_outer, overlap_outer_end
    /* SUB is four bytes, and then CFA = RSP + 16. */
    fde overlap_call, overlap_call_end, 0x44, 0x0e, 16

.section .note.GNU-stack, "", @progbits
