/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> */

/* Local x86-64 libunwind: sample every live mold .plt entry before and
   after glibc rewriting, plus ordinary and IFUNC .plt.got entries
   (x86-64-mold-plt). With --pinned the reference misses these stubs
   and stops without a frame pointer. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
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

static void check_plt(int rewritten, int pinned)
{
    /* An address reference (AMD64 psABI §4.4.1, R_X86_64_PC32) forces a
       canonical PLT entry for getpid in this non-PIE. */
    const unsigned char *canonical;
    __asm__("lea getpid(%%rip), %0" : "=r"(canonical));

    /* System V gABI, Dynamic Section: DT_PLTRELSZ counts bytes. mold
       emits a 32-byte PLT0 then one 16-byte slot per JUMP_SLOT relocation
       (AMD64 psABI §5.2). */
    size_t count = 0;
    for (const Elf64_Dyn *d = _DYNAMIC; d->d_tag != DT_NULL; ++d)
        if (d->d_tag == DT_PLTRELSZ)
            count = d->d_un.d_val / sizeof(Elf64_Rela);
    int found = 0, ordinary = 0;
    for (size_t i = 0; i < count; ++i) {
        const unsigned char *entry = _PROCEDURE_LINKAGE_TABLE_ + 32 + 16 * i;
        found |= entry == canonical;
        /* Intel SDM Vol. 2: ENDBR64, MOV and JMP. With IBT enabled
           glibc keeps ENDBR64 and rewrites the branch at offset four. */
        const int endbr = !memcmp(entry, "\xf3\x0f\x1e\xfa", 4);
        const unsigned char *branch = entry + (endbr ? 4 : 0);
        if (endbr)
            check_step(entry, pinned);
        if (rewritten) {
            if (branch[0] != 0xe9)
                fprintf(stderr, "expected glibc to rewrite PLT slot %zu, got %#x\n", i, branch[0]);
            assert(branch[0] == 0xe9);
        } else {
            if (entry == canonical)
                assert(endbr);
            ordinary |= !endbr;
            assert(branch[0] == 0x41 && branch[1] == 0xbb);
            assert(branch[6] == 0xff && branch[7] == 0x25);
            check_step(branch + 6, pinned);
        }
        check_step(branch, pinned);
    }
    assert(found && (rewritten || ordinary));
}

int main(int argc, char **argv)
{
    const int pinned = argc == 3 && !strcmp(argv[2], "--pinned");
    assert(argc == 2 || pinned);
    assert(!strcmp(argv[1], "indirect") || !strcmp(argv[1], "rewritten"));
    check_plt(!strcmp(argv[1], "rewritten"), pinned);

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
