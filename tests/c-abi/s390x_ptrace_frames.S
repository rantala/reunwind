/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf
   sends itself SIGTRAP twice. r6 holds 0x1111, 0x2222 and 0x3333 from outer
   to leaf.

   ELF ABI s390x supplement, Function Calling Sequence: the caller reserves
   160 bytes, with save slots for r6 and r14 at 48 and 112. CFA is the
   incoming SP plus 160. */
#include <asm/unistd.h>
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    stg %r6, 48(%r15)
    .cfi_offset 6, -112
    stg %r14, 112(%r15)
    .cfi_offset 14, -48
    stg %r15, 120(%r15)
    .cfi_offset 15, -40
    aghi %r15, -160
    .cfi_def_cfa_offset 320
    lghi %r6, \marker
.endm
.macro end_frame name
    aghi %r15, 160
    .cfi_def_cfa_offset 160
    .cfi_restore 15
    lg %r14, 112(%r15)
    .cfi_restore 14
    lg %r6, 48(%r15)
    .cfi_restore 6
    br %r14
    .cfi_endproc
    .size \name, .-\name
.endm
.macro trap_self stop
    svc __NR_getpid
    lghi %r3, 5 /* SIGTRAP, Linux UAPI asm/signal.h */
    svc __NR_kill
    .globl \stop
\stop:
.endm
begin_frame ptrace_outer, 0x1111
    brasl %r14, ptrace_middle
    .globl ptrace_outer_return
ptrace_outer_return:
    end_frame ptrace_outer
begin_frame ptrace_middle, 0x2222
    brasl %r14, ptrace_leaf
    .globl ptrace_middle_return
ptrace_middle_return:
    end_frame ptrace_middle
begin_frame ptrace_leaf, 0x3333
    trap_self ptrace_first_stop
    trap_self ptrace_second_stop
    end_frame ptrace_leaf
.section .note.GNU-stack,"",@progbits
