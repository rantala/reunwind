/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Registers in the ucontext_t of Linux and FreeBSD on RV64, and the system call that sends
   a signal to a thread. */
#ifndef RISCV_CONTEXT_H
#define RISCV_CONTEXT_H

#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <pthread_np.h>
/* <machine/ucontext.h>, struct gpregs. Its members are signed. */
#define GPREG(uc, name) (*(unsigned long *)&(uc)->uc_mcontext.mc_gpregs.name)
#define CONTEXT_PC(uc) GPREG(uc, gp_sepc)
#define CONTEXT_SP(uc) GPREG(uc, gp_sp)
#define CONTEXT_RA(uc) GPREG(uc, gp_ra)
#define CONTEXT_S0(uc) GPREG(uc, gp_s[0])
#define CONTEXT_S2(uc) GPREG(uc, gp_s[2])
/* System calls take their number in t0. */
#define SYSCALL_REGISTER "t0"
#define SYS_THREAD_KILL SYS_thr_kill
static inline long thread_id(void) { return pthread_getthreadid_np(); }
#else
#define CONTEXT_PC(uc) ((uc)->uc_mcontext.__gregs[REG_PC])
#define CONTEXT_SP(uc) ((uc)->uc_mcontext.__gregs[REG_SP])
#define CONTEXT_RA(uc) ((uc)->uc_mcontext.__gregs[REG_RA])
#define CONTEXT_S0(uc) ((uc)->uc_mcontext.__gregs[REG_S0])
#define CONTEXT_S2(uc) ((uc)->uc_mcontext.__gregs[REG_S2])
#define SYSCALL_REGISTER "a7"
#define SYS_THREAD_KILL __NR_tkill
static inline long thread_id(void) { return syscall(SYS_gettid); }
#endif

#endif
