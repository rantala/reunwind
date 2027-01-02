/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> */

/* Local x86-64 libunwind: sample the first live mold PLT slot before and
   after glibc rewriting, plus ordinary and IFUNC .plt.got entries
   (x86-64-mold-plt). With --pinned the reference misses these stubs
   and stops without a frame pointer. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "x86_64_context.h"

/* mold 3.2 defines this symbol at the start of its 32-byte PLT0. */
extern const unsigned char _PROCEDURE_LINKAGE_TABLE_[];

static int implementation(void) { return 7; }
__attribute__((used)) static int (*resolve(void))(void) { return implementation; }
int selected(void) __attribute__((ifunc("resolve")));

static void check_step(const unsigned char *pc, int pinned)
{
    unw_context_t context;
    unw_cursor_t cursor;
    unw_word_t slot = (unw_word_t)check_step, value;
    assert(unw_getcontext(&context) == 0);
    CONTEXT_REGS(&context)[REG_RIP] = (unw_word_t)pc;
    CONTEXT_REGS(&context)[REG_RSP] = (unw_word_t)&slot;
    CONTEXT_REGS(&context)[REG_RBP] = 0;
    assert(unw_init_local2(&cursor, &context, UNW_INIT_SIGNAL_FRAME) == 0);
    assert(unw_is_plt_entry(&cursor) == !pinned);
    assert(unw_step(&cursor) == !pinned);
    if (!pinned) {
        assert(unw_get_reg(&cursor, UNW_REG_IP, &value) == 0 && value == slot);
        assert(unw_get_reg(&cursor, UNW_REG_SP, &value) == 0 && value == (unw_word_t)(&slot + 1));
    }
}

int main(int argc, char **argv)
{
    const int pinned = argc == 3 && !strcmp(argv[2], "--pinned");
    assert(argc == 2 || pinned);
    const unsigned char *entry = _PROCEDURE_LINKAGE_TABLE_ + 32;
    /* AMD64 psABI §5.2, Intel SDM Vol. 2, MOV and JMP. A marked binary
       alone does not guarantee that the loader could use JMP rel32. */
    if (!strcmp(argv[1], "rewritten")) {
        if (entry[0] != 0xe9) {
            fprintf(stderr, "expected glibc to rewrite the first mold PLT entry, got %#x\n", entry[0]);
            return 1;
        }
    } else {
        assert(!strcmp(argv[1], "indirect"));
        assert(entry[0] == 0x41 && entry[1] == 0xbb && entry[6] == 0xff && entry[7] == 0x25);
        check_step(entry + 6, pinned);
    }
    check_step(entry, pinned);

    /* AMD64 psABI §4.4.1: request both PLT32 and GOTPCREL relocations
       for puts so mold places the jump in .plt.got. Ask for the IFUNC
       stub explicitly since Clang can fold selected to implementation.
       Intel SDM Vol. 2: ENDBR64 and JMP r/m64. */
    const unsigned char *ordinary, *ifunc;
    const void *got;
    __asm__("lea selected@PLT(%%rip), %0" : "=r"(ifunc));
    __asm__("lea puts@PLT(%%rip), %0\n\t"
            "lea puts@GOTPCREL(%%rip), %1" : "=r"(ordinary), "=r"(got));
    assert(ordinary[0] == 0xff && ordinary[1] == 0x25);
    int32_t disp;
    memcpy(&disp, ordinary + 2, sizeof(disp));
    assert((uintptr_t)ordinary + 6 + disp == (uintptr_t)got);
    assert(selected() == 7 && !memcmp(ifunc, "\xf3\x0f\x1e\xfa\xff\x25", 6));
    check_step(ordinary, pinned);
    check_step(ifunc, pinned);
    check_step(ifunc + 4, pinned);
    printf("PASS: live mold PLT and .plt.got (%s, %s)\n", argv[1], pinned ? "pinned" : "reunwind");
    return 0;
}
