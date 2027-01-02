// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Walk through frames whose CFI describes a signed return address with each
// of the AADWARF64 §4.4 opcodes (aarch64-pac-ret-pc) and frames whose CFI
// uses DW_OP_AARCH64_operation / DW_SUB_OP_AARCH64_sign (aarch64-dw-op-operation,
// AADWARF64 §4.5). The frames keep their caller's frame pointer, so the
// frame-record fallback cannot find the caller. Require an indexed header
// so a linear scan cannot hide a linker dropping the PAC lookup table.
#define _GNU_SOURCE
#include <libunwind.h>
#include <link.h>
#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "aarch64_context.h"

/* Linux arm64 uapi/asm/hwcap.h and FreeBSD arm64 <machine/elf.h>. */
#ifndef HWCAP_PACA
#define HWCAP_PACA (1UL << 30)
#endif
#ifndef HWCAP_PACG
#define HWCAP_PACG (1UL << 31)
#endif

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

// DW_CFA_val_expression x19: DW_OP_breg20 0 (salt), DW_OP_breg21 0 (addr),
// DW_OP_AARCH64_operation (0xea), sub-op, key operand (AADWARF64 §4.5).
#define SIGN_OP_FRAME_LEN(name, len, sub_op, key)                              \
    int name(uint64_t addr, uint64_t salt);                                    \
    extern const char name##_end[];                                            \
    asm(".text\n.balign 4\n.globl " #name "\n.type " #name ", %function\n"     \
        #name ":\n.cfi_startproc\n"                                           \
        "stp x19, x20, [sp, #-32]!\n.cfi_def_cfa_offset 32\n"                  \
        ".cfi_offset x19, -32\n.cfi_offset x20, -24\n"                         \
        "stp x21, x30, [sp, #16]\n.cfi_offset x21, -16\n"                      \
        ".cfi_offset x30, -8\n"                                                \
        "mov x20, x1\nmov x21, x0\n"                                           \
        ".cfi_escape 0x16, 19, " #len ", 0x84, 0, 0x85, 0, 0xea, " sub_op      \
        ", " #key "\nbl walk_sign\n"                                           \
        "ldp x21, x30, [sp, #16]\n.cfi_restore x21\n.cfi_restore x30\n"        \
        "ldp x19, x20, [sp], #32\n.cfi_def_cfa_offset 0\n"                     \
        ".cfi_restore x19\n.cfi_restore x20\nret\n"                            \
        ".cfi_endproc\n.size " #name ", .-" #name "\n"                         \
        ".globl " #name "_end\n" #name "_end:\n");

#define SIGN_OP_FRAME(name, sub_op, key)                                       \
    SIGN_OP_FRAME_LEN(name, 7, #sub_op, key)

SIGN_OP_FRAME(sign_op_ia, 0, 0)
SIGN_OP_FRAME(sign_op_ib, 0, 1)
SIGN_OP_FRAME(sign_op_da, 0, 2)
SIGN_OP_FRAME(sign_op_db, 0, 3)
SIGN_OP_FRAME(sign_op_ga, 0, 4)
SIGN_OP_FRAME_LEN(sign_op_ia_upper, 8, "0x80, 0x01", 0)
SIGN_OP_FRAME(sign_op_bad_key, 0, 5)
SIGN_OP_FRAME(sign_op_bad_sub, 1, 0)
SIGN_OP_FRAME_LEN(sign_op_bad_sub_upper, 8, "0x81, 0x01", 0)

static uintptr_t frame, frame_end, caller, caller_sp;
// The signature changed the return address that the frame saved below caller_sp.
static int changed;
static unw_word_t signed_x19;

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

__attribute__((noinline, used)) int walk_sign(void)
{
    unw_context_t context;
    unw_cursor_t cursor;
    unw_word_t ip;
    assert(unw_getcontext(&context) == 0);
    assert(unw_init_local(&cursor, &context) == 0);
    do {
        assert(unw_step(&cursor) > 0);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    } while (ip < frame || ip >= frame_end);
    int rc = unw_step(&cursor);
    if (rc == 1)
        assert(unw_get_reg(&cursor, UNW_AARCH64_X19, &signed_x19) == 0);
    return rc;
}

static uint64_t hw_sign(unsigned key, uint64_t addr, uint64_t salt)
{
    switch (key) {
    case 0:
        asm(".arch_extension pauth\npacia %0, %1" : "+r"(addr) : "r"(salt));
        return addr;
    case 1:
        asm(".arch_extension pauth\npacib %0, %1" : "+r"(addr) : "r"(salt));
        return addr;
    case 2:
        asm(".arch_extension pauth\npacda %0, %1" : "+r"(addr) : "r"(salt));
        return addr;
    case 3:
        asm(".arch_extension pauth\npacdb %0, %1" : "+r"(addr) : "r"(salt));
        return addr;
    case 4:
        asm(".arch_extension pauth\npacga %0, %0, %1" : "+r"(addr) : "r"(salt));
        return addr;
    default:
        return 0;
    }
}

static void check_sign_op(int (*fn)(uint64_t, uint64_t), const char *end,
                          unsigned key, int supported, int pinned)
{
    const uint64_t addr = UINT64_C(0x0000123456789abc);
    const uint64_t salt = UINT64_C(0x0000fedcba987650);
    frame = (uintptr_t)fn;
    frame_end = (uintptr_t)end;
    signed_x19 = 0;
    int rc = fn(addr, salt);
    if (supported) {
        assert(rc == 1);
        assert(signed_x19 == hw_sign(key, addr, salt));
    } else {
        assert(rc == (pinned ? -UNW_EINVAL : -UNW_EBADVERSION));
    }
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

static int check_index(struct dl_phdr_info *image, size_t size, void *arg)
{
    (void)size;
    (void)arg;
    // The main executable comes first. LSB Core 5.0 §10.6.2 defines
    // the count and table encodings at bytes 2 and 3, DW_EH_PE_omit = 0xff.
    for (ElfW(Half) i = 0; i < image->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &image->dlpi_phdr[i];
        if (ph->p_type == PT_GNU_EH_FRAME) {
            const unsigned char *hdr = (const unsigned char *)(image->dlpi_addr + ph->p_vaddr);
            assert(ph->p_filesz >= 4 && hdr[2] != 0xff && hdr[3] != 0xff);
            return 1;
        }
    }
    return -1;
}

int main(int argc, char **argv)
{
    assert(dl_iterate_phdr(check_index, NULL) == 1);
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

    // DW_OP_AARCH64_operation / DW_SUB_OP_AARCH64_sign (aarch64-dw-op-operation).
    unsigned long caps = hardware_capabilities();
    int paca = !pinned && (caps & HWCAP_PACA) != 0;
    int pacg = !pinned && (caps & HWCAP_PACG) != 0;
    check_sign_op(sign_op_ia, sign_op_ia_end, 0, paca, pinned);
    check_sign_op(sign_op_ib, sign_op_ib_end, 1, paca, pinned);
    check_sign_op(sign_op_da, sign_op_da_end, 2, paca, pinned);
    check_sign_op(sign_op_db, sign_op_db_end, 3, paca, pinned);
    check_sign_op(sign_op_ga, sign_op_ga_end, 4, pacg, pinned);
    check_sign_op(sign_op_ia_upper, sign_op_ia_upper_end, 0, paca, pinned);
    check_sign_op(sign_op_bad_key, sign_op_bad_key_end, 5, 0, pinned);
    check_sign_op(sign_op_bad_sub, sign_op_bad_sub_end, 0, 0, pinned);
    check_sign_op(sign_op_bad_sub_upper, sign_op_bad_sub_upper_end, 0, 0, pinned);
    return 0;
}
