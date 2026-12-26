/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 DWARF expression limit fixture for the local libunwind.so.11. It checks the
   caller SP for a 70-slot CFA expression and probes both limits at 128 and 129 slots
   (`dwarf-expression-stack`) and at 8,192 and 8,193 instructions
   (`dwarf-expression-steps`). Rust returns -UNW_EBADFRAME when either limit is
   exceeded. scripts/diff-test.sh also runs it with --pinned against the pinned
   reference, which rejects all three deep stacks with -UNW_EINVAL and completes both
   long expressions. */

#include <assert.h>
#include <libunwind.h>
#include <string.h>

/* AMD64 psABI §§3.2.2, 3.6.2 and DWARF 5 §§6.4.2, 7.7.1, 7.24.
   Each DW_CFA_def_cfa_expression starts with DW_OP_breg7 +16. Pairs
   of DW_OP_lit0 and DW_OP_drop or a run of DW_OP_nop leave CFA = RSP + 16.
   All expression lengths fit in two ULEB128 bytes. */
extern int deep_frame(void);
extern int full_stack(void);
extern int over_stack(void);
extern int at_limit(void);
extern int over_limit(void);
__asm__(".text\n"
        ".macro expr_frame name, pushes, nops\n"
        ".type \\name,@function\n"
        "\\name:\n"
        ".cfi_startproc\n"
        "sub $8,%rsp\n"
        ".set .Llen, 2 + 2 * \\pushes + \\nops\n"
        ".cfi_escape 0x0f,0x80 | (.Llen & 0x7f),.Llen >> 7,0x77,16\n"
        ".rept \\pushes\n.cfi_escape 0x30\n.endr\n"
        ".rept \\pushes\n.cfi_escape 0x13\n.endr\n"
        ".rept \\nops\n.cfi_escape 0x96\n.endr\n"
        "call inspect_frame\n"
        "add $8,%rsp\n"
        ".cfi_def_cfa %rsp,8\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size \\name,.-\\name\n"
        ".endm\n"
        "expr_frame deep_frame,69,0\n"
        "expr_frame full_stack,127,0\n"
        "expr_frame over_stack,128,0\n"
        "expr_frame at_limit,0,8191\n"
        "expr_frame over_limit,0,8192\n");

int inspect_frame(void)
{
    unw_context_t ctx;
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    unw_word_t sp, caller;
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
    int rc = unw_step(&cursor);
    if (rc == 1) {
        assert(unw_get_reg(&cursor, UNW_REG_SP, &caller) == 0);
        assert(caller == sp + 16);
    }
    return rc;
}

int main(int argc, char **argv)
{
    /* dwarf-expression-stack: pinned libunwind exhausts its 64 slots. */
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    assert(deep_frame() == (pinned ? -UNW_EINVAL : 1));
    assert(full_stack() == (pinned ? -UNW_EINVAL : 1));
    assert(over_stack() == (pinned ? -UNW_EINVAL : -UNW_EBADFRAME));
    /* dwarf-expression-steps. Count the initial breg7 as one instruction.
       Pinned libunwind completes both expressions without a step limit. */
    assert(at_limit() == 1);
    assert(over_limit() == (pinned ? 1 : -UNW_EBADFRAME));
    return 0;
}
