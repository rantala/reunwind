/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf
   sends itself SIGTRAP twice. s2 holds 0x1111, 0x2222 and 0x3333 from outer
   to leaf. */

#ifdef __FreeBSD__
#include <sys/syscall.h>
#define __NR_getpid SYS_getpid
#define __NR_kill SYS_kill
#define SYSCALL_REGISTER t0
#else
#include <asm/unistd.h>
#define SYSCALL_REGISTER a7
#endif

/* RISC-V ELF psABI, Integer Register Convention and Integer Calling
   Convention: preserve s2 (x18) and keep SP 16-byte aligned. */
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, @function
\name:
    .cfi_startproc
    addi sp, sp, -16
    .cfi_def_cfa_offset 16
    sd s2, 0(sp)
    .cfi_offset s2, -16
    sd ra, 8(sp)
    .cfi_offset ra, -8
    li s2, \marker
.endm

.macro end_frame name
    ld ra, 8(sp)
    .cfi_restore ra
    ld s2, 0(sp)
    .cfi_restore s2
    addi sp, sp, 16
    .cfi_def_cfa_offset 0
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

/* Linux and FreeBSD RISC-V syscall ABI: a7 or t0 selects the syscall, a0 and
   a1 hold its arguments. The tracee stops with PC at the instruction after ECALL. */
.macro trap_self stop
    li SYSCALL_REGISTER, __NR_getpid
    ecall
    li a1, 5        /* SIGTRAP on both systems */
    li SYSCALL_REGISTER, __NR_kill
    ecall
    .globl \stop
\stop:
.endm

begin_frame ptrace_leaf, 0x3333
    trap_self ptrace_first_stop
    trap_self ptrace_second_stop
    end_frame ptrace_leaf

.section .note.GNU-stack,"",@progbits
