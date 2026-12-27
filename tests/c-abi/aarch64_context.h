/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Registers and signal frame of Linux and FreeBSD arm64. */
#ifndef AARCH64_CONTEXT_H
#define AARCH64_CONTEXT_H

#include <stdint.h>
#include <sys/auxv.h>
#include <ucontext.h>

#ifdef __FreeBSD__
/* <machine/ucontext.h>, struct gpregs: gp_lr follows the array of x0 to x29. */
#define CONTEXT_X(uc) ((uint64_t *)&(uc)->uc_mcontext.mc_gpregs)
#define CONTEXT_SP(uc) ((uc)->uc_mcontext.mc_gpregs.gp_sp)
#define CONTEXT_PC(uc) ((uc)->uc_mcontext.mc_gpregs.gp_elr)
#else
#define CONTEXT_X(uc) ((uc)->uc_mcontext.regs)
#define CONTEXT_SP(uc) ((uc)->uc_mcontext.sp)
#define CONTEXT_PC(uc) ((uc)->uc_mcontext.pc)
#endif

/* AT_HWCAP. Both systems use the same bit for SVE. */
static inline unsigned long hardware_capabilities(void)
{
#ifdef __FreeBSD__
    unsigned long bits = 0;
    elf_aux_info(AT_HWCAP, &bits, sizeof(bits));
    return bits;
#else
    return getauxval(AT_HWCAP);
#endif
}

#endif
