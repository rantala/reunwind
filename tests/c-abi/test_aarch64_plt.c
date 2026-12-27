/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 unw_is_plt_entry fixture for libunwind.so.11 under QEMU: the
 * PLT entry for puts and a copy whose ADD uses LSL #12 are PLT at each
 * instruction. The branch, main and a copy with a zeroed last word are not. */

#define UNW_LOCAL_ONLY
#include <assert.h>
#include <libunwind.h>

#include "aarch64_context.h"
#include <stdint.h>
#include <string.h>

extern const uint32_t branch_to_puts;
__asm__(".pushsection .text\n"
        ".balign 4\n"
        "branch_to_puts: b puts\n"
        ".popsection\n");

static int classify(unw_word_t pc)
{
    unw_context_t ctx = {0};
    unw_cursor_t c;
    assert(unw_getcontext(&ctx) == 0);
    CONTEXT_PC(&ctx) = pc;
    assert(unw_init_local(&c, &ctx) == 0);
    return unw_is_plt_entry(&c);
}

int main(void)
{
    /* Arm A64 ISA, B: PC-relative signed imm26 in units of four bytes. */
    uint32_t insn = branch_to_puts;
    assert((insn >> 26) == 0x5);
    int64_t offset = insn & 0x03ffffff;
    if (offset & 0x02000000)
        offset -= 0x04000000;
    unw_word_t plt = (unw_word_t)&branch_to_puts + offset * 4;
    for (unsigned i = 0; i < 4; ++i)
        assert(classify(plt + i * 4) == 1);
    assert(classify((unw_word_t)&branch_to_puts) == 0);
    assert(classify((unw_word_t)&main) == 0);

    /* A64 ADD (immediate) permits a shift of 0 or 12. Surround the copy
     * with readable words so classification can also inspect adjacent PCs. */
    uint32_t code[12] = {0};
    uint32_t *entry = code + 4;
    memcpy(entry, (const void *)plt, 4 * sizeof(*entry));
    entry[2] ^= UINT32_C(1) << 22;
    assert(classify((unw_word_t)entry) == 1);
    entry[3] = 0;
    for (unsigned i = 0; i < 4; ++i)
        assert(classify((unw_word_t)&entry[i]) == 0);
    return 0;
}
