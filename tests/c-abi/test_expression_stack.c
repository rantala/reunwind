/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 DWARF expression limit fixture for the local libunwind.so.11. It checks the
   caller SP for a 70-slot CFA expression and probes both limits at 128 and 129 slots
   (`dwarf-expression-stack`) and at 8,192 and 8,193 instructions
   (`dwarf-expression-steps`). Rust returns -UNW_EBADFRAME when either limit is
   exceeded. Three frames evaluate DW_OP_bregx for a register that the target does not
   have, which gives -UNW_EBADREG (`expression-unknown-register`). One number has bit
   31 set. Another has bit 32 set and would be RSP if truncated to 32 bits. An
   encoded_frame gives its caller's PC with GNU as `.cfi_val_encoded_addr`, for
   unw_step() and for a copied register state, which libunwind does not support.
   The unsigned-cfa-offset case checks row iteration with an unsigned
   offset outside the signed range. Only the pinned library accepts it.
   scripts/diff-test.sh also runs it with --pinned against the pinned reference, which
   rejects all three deep stacks with -UNW_EINVAL, completes both long expressions and
   reads RAX for the unknown registers. */

#include <assert.h>
#include <libunwind.h>
#include <stdlib.h>
#include <string.h>

/* AMD64 psABI §§3.2.2, 3.6.2 and DWARF 5 §§6.4.2, 7.7.1, 7.24.
   Each expr_frame DW_CFA_def_cfa_expression starts with DW_OP_breg7 +16. Pairs
   of DW_OP_lit0 and DW_OP_drop or a run of DW_OP_nop leave CFA = RSP + 16.
   All expr_frame expression lengths fit in two ULEB128 bytes. */
extern int deep_frame(void);
extern int full_stack(void);
extern int over_stack(void);
extern int at_limit(void);
extern int over_limit(void);
extern int column_99(void);
extern int column_bit_31(void);
extern int column_bit_32(void);
extern int encoded_frame(void);
extern int huge_offset(void);
extern const char encoded_caller[];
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
        "expr_frame over_limit,0,8192\n"
        /* (DW_OP_bregx column 0 - DW_OP_breg0 0) + DW_OP_breg7 +16. The first operand
           is a ULEB128 (DWARF 5 §7.6): 99, 0x80000000 and 0x100000007. Subtracting
           RAX (breg0) leaves CFA = RSP + 16 only if bregx resolved to RAX rather than
           another register such as RSP under 32-bit truncation. */
        ".macro bregx_frame name, len, column:vararg\n"
        ".type \\name,@function\n"
        "\\name:\n"
        ".cfi_startproc\n"
        "sub $8,%rsp\n"
        ".cfi_escape 0x0f,\\len + 8,0x92,\\column,0,0x70,0,0x1c,0x77,16,0x22\n"
        "call inspect_frame\n"
        "add $8,%rsp\n"
        ".cfi_def_cfa %rsp,8\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size \\name,.-\\name\n"
        ".endm\n"
        "bregx_frame column_99,1,99\n"
        "bregx_frame column_bit_31,5,0x80,0x80,0x80,0x80,0x08\n"
        "bregx_frame column_bit_32,5,0x87,0x80,0x80,0x80,0x10\n"
        /* DWARF 5 §§6.4.2.2, 7.6. DW_CFA_def_cfa_offset ULEB128(2^64 - 8).
           Iterate from an earlier valid row without applying the wrapped rule. */
        ".type huge_offset,@function\n"
        "huge_offset:\n.cfi_startproc\n"
        "sub $8,%rsp\n.cfi_def_cfa_offset 16\n"
        "call inspect_offset\n"
        "nop\n.cfi_escape 0x0e,0xf8,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x01\n"
        "add $8,%rsp\n.cfi_def_cfa_offset 8\nret\n"
        ".cfi_endproc\n.size huge_offset,.-huge_offset\n"
        /* DW_CFA_val_expression RIP, DW_OP_GNU_encoded_addr, pcrel | sdata4. */
        ".type encoded_frame,@function\n"
        "encoded_frame:\n"
        ".cfi_startproc\n"
        "sub $8,%rsp\n"
        ".cfi_def_cfa_offset 16\n"
        ".cfi_val_encoded_addr %rip,0x1b,encoded_caller\n"
        "call inspect_encoded\n"
        "add $8,%rsp\n"
        ".cfi_def_cfa_offset 8\n"
        ".cfi_restore %rip\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size encoded_frame,.-encoded_frame\n"
        "encoded_caller: ud2\n");

int inspect_frame(void)
{
    unw_context_t ctx;
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    unw_word_t sp, caller;
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
    /* Give RAX a value that no other register holds, so bregx_frame only cancels
       DW_OP_breg0 when the unknown register resolves to RAX. Zero would not do:
       several other registers can hold it. */
    assert(unw_set_reg(&cursor, UNW_X86_64_RAX, 0x5a5a5a5a5a5a5a5a) == 0);
    int rc = unw_step(&cursor);
    if (rc == 1) {
        assert(unw_get_reg(&cursor, UNW_REG_SP, &caller) == 0);
        assert(caller == sp + 16);
    }
    return rc;
}

struct state {
    unw_word_t pc;
    void *saved;
};

static int save_state(void *token, void *row, size_t size, unw_word_t start, unw_word_t end)
{
    struct state *state = token;
    if (start <= state->pc && state->pc < end) {
        state->saved = malloc(size);
        assert(state->saved);
        memcpy(state->saved, row, size);
    }
    return 0;
}

int inspect_offset(void)
{
    unw_context_t ctx;
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    struct state state = {0};
    assert(unw_get_reg(&cursor, UNW_REG_IP, &state.pc) == 0);
    --state.pc;
    int rc = unw_reg_states_iterate(&cursor, save_state, &state);
    assert(state.saved);
    free(state.saved);
    return rc;
}

int inspect_encoded(void)
{
    unw_context_t ctx;
    unw_cursor_t cursor, copy;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    copy = cursor;
    unw_word_t ip;
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(ip == (unw_word_t)encoded_caller);

    struct state state = {0};
    assert(unw_get_reg(&copy, UNW_REG_IP, &state.pc) == 0);
    --state.pc;
    assert(unw_reg_states_iterate(&copy, save_state, &state) == 0 && state.saved);
    assert(unw_apply_reg_state(&copy, state.saved) == 1);
    free(state.saved);
    assert(unw_get_reg(&copy, UNW_REG_IP, &ip) == 0);
    assert(ip == (unw_word_t)encoded_caller);
    return 0;
}

int main(int argc, char **argv)
{
    /* dwarf-expression-stack: pinned libunwind exhausts its 64 slots. */
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    /* unsigned-cfa-offset: earlier rows are delivered by both libraries. */
    assert(huge_offset() == (pinned ? 0 : -UNW_EBADFRAME));
    assert(deep_frame() == (pinned ? -UNW_EINVAL : 1));
    assert(full_stack() == (pinned ? -UNW_EINVAL : 1));
    assert(over_stack() == (pinned ? -UNW_EINVAL : -UNW_EBADFRAME));
    /* dwarf-expression-steps. Count the initial breg7 as one instruction.
       Pinned libunwind completes both expressions without a step limit. */
    assert(at_limit() == 1);
    assert(over_limit() == (pinned ? 1 : -UNW_EBADFRAME));
    /* expression-unknown-register: pinned libunwind reads RAX, which cancels breg0. */
    int unknown = pinned ? 1 : -UNW_EBADREG;
    assert(column_99() == unknown);
    assert(column_bit_31() == unknown);
    assert(column_bit_32() == unknown);
    if (!pinned)
        assert(encoded_frame() == 0);
    return 0;
}
