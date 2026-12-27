/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Three nested frames for test_ptrace.c and coredump_registers.c. The leaf sends
   itself SIGTRAP twice. X19 holds 0x1111, 0x2222 and 0x3333 from outer to leaf.
   PTRACE_SIGNED_RA signs LR; PTRACE_NATIVE_COMPANION adds a stop in the middle. */

#ifdef __FreeBSD__
#include <sys/syscall.h>
#define __NR_getpid SYS_getpid
#define __NR_kill SYS_kill
#else
#include <asm/unistd.h>
#endif

/* AAPCS64 §6.1 and §6.4: preserve X19 and keep SP 16-byte aligned.
   AADWARF64, “Call frame instructions”: negate the RA signing state where LR is signed. */
.text
.macro begin_frame name, marker
    .globl \name
    .type \name, %function
\name:
    .cfi_startproc
#ifdef PTRACE_SIGNED_RA
    paciasp
    .cfi_negate_ra_state
#endif
    stp x19, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset x19, -16
    .cfi_offset x30, -8
    mov x19, #\marker
.endm

.macro end_frame name
    ldp x19, x30, [sp], #16
    .cfi_restore x19
    .cfi_restore x30
    .cfi_def_cfa_offset 0
#ifdef PTRACE_SIGNED_RA
    autiasp
    .cfi_negate_ra_state
#endif
    ret
    .cfi_endproc
    .size \name, .-\name
.endm

begin_frame ptrace_outer, 0x1111
    bl ptrace_middle
    .globl ptrace_outer_return
ptrace_outer_return:
    end_frame ptrace_outer

/* Linux and FreeBSD AArch64 syscall ABI: send SIGTRAP to this single-threaded child.
   The saved PC is the instruction following SVC, so suppressing the signal
   on PTRACE_CONT or PTRACE_DETACH advances without rewriting the PC. */
.macro trap_self stop
    mov x8, #__NR_getpid
    svc #0
    mov x1, #5      /* SIGTRAP on both systems */
    mov x8, #__NR_kill
    svc #0
    .globl \stop
\stop:
.endm

begin_frame ptrace_middle, 0x2222
    bl ptrace_leaf
    .globl ptrace_middle_return
ptrace_middle_return:
#ifdef PTRACE_NATIVE_COMPANION
    trap_self ptrace_resumed_stop
#endif
    end_frame ptrace_middle

begin_frame ptrace_leaf, 0x3333
    trap_self ptrace_first_stop
    trap_self ptrace_second_stop
    end_frame ptrace_leaf

.section .note.GNU-stack,"",%progbits
