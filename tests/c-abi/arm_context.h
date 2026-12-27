/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Registers in the ucontext_t of Linux and FreeBSD on 32-bit Arm, and system call numbers for
   assembly. */
#ifndef ARM_CONTEXT_H
#define ARM_CONTEXT_H

#include <sys/syscall.h>

#ifndef __ASSEMBLER__
#include <ucontext.h>

/* r0-r15 and the CPSR are consecutive in both. */
#ifdef __FreeBSD__
#define CONTEXT_REGS uc_mcontext.__gregs
#define CONTEXT_REG(uc, reg) ((uc)->uc_mcontext.__gregs[reg])
#else
#define CONTEXT_REGS uc_mcontext.arm_r0
#define CONTEXT_REG(uc, reg) ((&(uc)->uc_mcontext.arm_r0)[reg])
#endif
#define CONTEXT_CPSR(uc) CONTEXT_REG(uc, 16)
#endif

#endif
