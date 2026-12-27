/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* General registers of an x86-64 ucontext_t by REG_* index. */
#ifndef X86_64_CONTEXT_H
#define X86_64_CONTEXT_H

#include <ucontext.h>

#ifdef __FreeBSD__
/* <x86/ucontext.h>: word offsets in mcontext_t. */
typedef __register_t greg_t;
enum {
    REG_RDI = 1, REG_RSI, REG_RDX, REG_RCX, REG_R8, REG_R9, REG_RAX, REG_RBX, REG_RBP,
    REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15,
    REG_RIP = 20,
    REG_RSP = 23,
};
_Static_assert(__offsetof(mcontext_t, mc_r15) == REG_R15 * sizeof(greg_t), "mc_r15");
_Static_assert(__offsetof(mcontext_t, mc_rip) == REG_RIP * sizeof(greg_t), "mc_rip");
_Static_assert(__offsetof(mcontext_t, mc_rsp) == REG_RSP * sizeof(greg_t), "mc_rsp");
#define CONTEXT_REGS(uc) ((greg_t *)&(uc)->uc_mcontext)
#else
#define CONTEXT_REGS(uc) ((uc)->uc_mcontext.gregs)
#endif

#endif
