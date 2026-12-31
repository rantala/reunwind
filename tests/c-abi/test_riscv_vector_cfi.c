/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Local RV64 fixture for libunwind.so.11 under QEMU. A signal-frame context applies a
   Clang CFA expression and saves the return address in ft0 (`riscv-fp-register-source`).
   The argument is vlenb in bytes: the verifier passes 0 with V disabled, where the step
   fails with -UNW_EBADREG, and 16 and 32 at VLEN 128 and 256. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <stdlib.h>
#include <string.h>

#include "riscv_context.h"

/* Clang RV64GCV CFA expression for sp + 32 + 1 * vlenb (DWARF 5
   §§2.5 and 6.4, RISC-V psABI, DWARF Register Numbers). riscv-fp-register-source uses
   ft0 as the return address. Only the unwind metadata is executed. */
extern char vector_row[];
__asm__(".pushsection .text\n"
        ".balign 4\n"
        ".globl vector_row\n"
        ".type vector_row,@function\n"
        "vector_row:\n"
        ".cfi_startproc\n"
        ".cfi_escape 0x0f,0x0d,0x72,0,0x11,32,0x22,0x11,1,0x92,0xa2,0x38,0,0x1e,0x22\n"
        ".cfi_register ra,32\n"
        "nop\nret\n"
        ".cfi_endproc\n"
        ".size vector_row,.-vector_row\n"
        ".popsection\n");

int main(int argc, char **argv)
{
    assert(argc == 2);
    const unsigned long bytes = strtoul(argv[1], NULL, 10);
    unw_context_t ctx = {0};
    unw_cursor_t c;
    unw_word_t word, link = 0x3008;
    CONTEXT_PC(&ctx) = (unw_word_t)vector_row;
    CONTEXT_SP(&ctx) = 0x8000;
    /* f0 comes first in __riscv_d_ext_state of Linux and in struct fpregs of FreeBSD. */
#ifdef __FreeBSD__
    memcpy(&ctx.uc_mcontext.mc_fpregs, &link, sizeof(link));
#else
    memcpy(&ctx.uc_mcontext.__fpregs, &link, sizeof(link));
#endif
    assert(unw_init_local2(&c, &ctx, UNW_INIT_SIGNAL_FRAME) == 0);
    unw_fpreg_t fp;
    assert(unw_get_fpreg(&c, UNW_RISCV_F0, &fp) < 0);
    assert(unw_step(&c) == (bytes ? 1 : -UNW_EBADREG));
    assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0);
    assert(word == (bytes ? link : (unw_word_t)vector_row));
    assert(unw_get_reg(&c, UNW_REG_SP, &word) == 0);
    assert(word == (bytes ? 0x8020 + bytes : 0x8000));
    return 0;
}
