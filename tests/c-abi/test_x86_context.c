/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native i386 assembly context routines of libunwind.so.11 under QEMU.
   unw_getcontext points fpregs at the embedded FSAVE area, and
   _Ux86_setcontext restores EAX and the x87 control word. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>

/* Native i386 libunwind.abi exports this counterpart of unw_getcontext. */
extern int _Ux86_setcontext(unw_context_t *);
static volatile int resuming;

int main(void)
{
    unw_context_t ctx = {0};
    unsigned short initial, changed, restored;
    /* Intel SDM Vol. 1 §8.1.5: control-word bits 10–11 select rounding. */
    __asm__ volatile ("fnstcw %0" : "=m"(initial));
    int value = unw_getcontext(&ctx);
    if (!resuming) {
        assert(value == 0 && ctx.uc_mcontext.fpregs == &ctx.__fpregs_mem);
        changed = initial ^ (1u << 10);
        __asm__ volatile ("fldcw %0" :: "m"(changed));
        ctx.uc_mcontext.gregs[REG_EAX] = 73;
        resuming = 1;
        _Ux86_setcontext(&ctx);
        assert(0);
    }
    __asm__ volatile ("fnstcw %0" : "=m"(restored));
    assert(value == 73 && restored == initial);
    return 0;
}
