// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Walk through frames whose CFI describes a signed return address with each
// of the AADWARF64 §4.4 opcodes (aarch64-pac-ret-pc). The frames keep their
// caller's frame pointer, so the frame-record fallback cannot find the caller.
#include <libunwind.h>
#include <assert.h>
#include <stdint.h>
#include <string.h>

// PACIASP and AUTIASP are hints 25 and 29. Signing with SP alone leaves the
// same PAC bits to strip, and runs on cores without FEAT_PAuth_LR.
#define FRAME(name, sign, unsign)                                              \
    int name(int);                                                             \
    extern const char name##_end[];                                            \
    asm(".text\n.balign 4\n.globl " #name "\n.type " #name ", %function\n"     \
        #name ":\n.cfi_startproc\nhint #25\n.cfi_escape " sign "\n"            \
        "stp x19, x30, [sp, #-16]!\n.cfi_def_cfa_offset 16\n"                  \
        ".cfi_offset x19, -16\n.cfi_offset x30, -8\ncbnz w0, 1f\n"             \
        ".cfi_remember_state\nldp x19, x30, [sp], #16\n"                       \
        ".cfi_def_cfa_offset 0\n.cfi_restore x19\n.cfi_restore x30\n"          \
        "hint #29\n.cfi_escape " unsign "\nret\n"                              \
        "1: .cfi_restore_state\nbl walk\n"                                     \
        "ldp x19, x30, [sp], #16\n.cfi_def_cfa_offset 0\n.cfi_restore x19\n"   \
        ".cfi_restore x30\nhint #29\n.cfi_escape " unsign "\nret\n"            \
        ".cfi_endproc\n.size " #name ", .-" #name "\n"                         \
        ".globl " #name "_end\n" #name "_end:\n");

FRAME(pac_sp, "0x2d", "0x2d")
FRAME(pac_sp_pc, "0x2c", "0x2c")
// ULEB128 state, then the SLEB128 factored offset of the signing instruction.
FRAME(pac_set_sp, "0x2b,1,0", "0x2b,0,0")
FRAME(pac_set_sp_pc, "0x2b,2,0x7f", "0x2b,0,0")
FRAME(pac_set_reserved, "0x2b,3,0", "0x2b,0,0")

static uintptr_t frame, frame_end, caller, caller_sp;
// The signature changed the return address that the frame saved below caller_sp.
static int changed;

__attribute__((noinline, used)) int walk(void)
{
    unw_context_t context;
    unw_cursor_t cursor;
    unw_word_t ip, sp;
    changed = ((uintptr_t *)caller_sp)[-1] != caller;
    assert(unw_getcontext(&context) == 0);
    assert(unw_init_local(&cursor, &context) == 0);
    do {
        assert(unw_step(&cursor) > 0);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    } while (ip < frame || ip >= frame_end);
    if (unw_step(&cursor) <= 0)
        return 0;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
    return ip == caller && sp == caller_sp;
}

// Report the call's own return address and SP, for comparison with the walk.
__attribute__((noinline)) static int call(int (*function)(int), const char *end)
{
    frame = (uintptr_t)function;
    frame_end = (uintptr_t)end;
    register int found asm("w0") = 1;
    asm volatile("adr x9, 1f\nstr x9, %1\nmov x9, sp\nstr x9, %2\nblr %3\n1:"
                 : "+r"(found), "=m"(caller), "=m"(caller_sp)
                 : "r"(function)
                 : "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
                   "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x30",
                   "cc", "memory");
    return found;
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    assert(call(pac_sp, pac_sp_end));
    // libunwind does not strip this signature. It still finds the caller when
    // there is nothing to strip: without FEAT_PAuth, or when the signature is
    // zero, which has a chance of 1 in 128 with 48-bit addresses.
    int found = call(pac_sp_pc, pac_sp_pc_end);
    assert(found == (!pinned || !changed));
    assert(call(pac_set_sp, pac_set_sp_end) == !pinned);
    assert(call(pac_set_sp_pc, pac_set_sp_pc_end) == !pinned);
    // States 3 to 15 are reserved, so the row must not be guessed.
    assert(!call(pac_set_reserved, pac_set_reserved_end));
    return 0;
}
