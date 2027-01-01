// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Test initial VG and CFA for live and interrupted contexts (aarch64-signal-vg)
// and interruption during a scalable stack teardown with either offset
// encoding (aarch64-sve-epilogue).
#define UNW_LOCAL_ONLY
#include <libunwind.h>

#include "aarch64_context.h"

/* Linux arm64 elf_hwcaps.rst and FreeBSD <machine/elf.h>. */
#ifndef HWCAP_SVE
#define HWCAP_SVE (1 << 22)
#endif
#ifndef __FreeBSD__
#include <asm/sigcontext.h>
#include <sys/prctl.h>
#endif
#include <assert.h>
#include <string.h>

// DWARF 5 §6.4.2.2, §2.5.1 and AADWARF64 §4.1. CFA = SP + VG * 8.
extern char vg_frame[];
asm(".text\n.balign 4\nvg_frame:\n.cfi_startproc\n"
    ".cfi_escape 0x0f,8,0x8f,0,0x92,46,0,0x38,0x1e,0x22\n"
    ".cfi_same_value 30\nnop\nret\n.cfi_endproc\n");

// DWARF 5 §§2.5.1, 6.4.2.2 and AADWARF64 §4.1. The producer leaves
// SP + VG * 8 + 32 in force across two offset-only updates. The code
// proves that the variable part has been restored at the first update.
#define VG_EPILOGUE(name, update)                                               \
    extern char name[];                                                        \
    asm(".text\n.balign 4\n.globl " #name "\n.hidden " #name "\n" #name ":\n"  \
        ".cfi_startproc\n"                                                     \
        ".cfi_escape 0x0f,10,0x8f,0,0x92,46,0,0x38,0x1e,0x23,32,0x22\n"        \
        ".cfi_same_value 30\n.arch_extension sve\naddvl sp, sp, #1\n"           \
        update "\nadd sp, sp, #32\n.cfi_def_cfa_offset 0\nret\n.cfi_endproc\n")

VG_EPILOGUE(vg_epilogue, ".cfi_def_cfa_offset 32");
// DWARF 5 §7.24, Table 7.29: DW_CFA_def_cfa_offset_sf -4 times -8 = 32.
VG_EPILOGUE(vg_epilogue_sf, ".cfi_escape 0x13,0x7c");

static void check_at(unsigned vl, int mode, uintptr_t pc, unsigned delta)
{
    unw_cursor_t cursor;
    unw_word_t vg, sp, stack[64];
    unw_context_t live = {0};
    ucontext_t signal = {0};
    if (!mode) {
        assert(unw_getcontext(&live) == 0);
        CONTEXT_PC(&live) = pc;
        CONTEXT_X(&live)[30] = (uintptr_t)check_at;
        CONTEXT_SP(&live) = (uintptr_t)stack;
        assert(unw_init_local(&cursor, &live) == 0);
    } else {
        CONTEXT_PC(&signal) = pc;
        CONTEXT_X(&signal)[30] = (uintptr_t)check_at;
        CONTEXT_SP(&signal) = (uintptr_t)stack;
#ifdef __FreeBSD__
        // <machine/ucontext.h>: mc_ptr names a list that ARM64_CTX_END ends.
        // Precede the SVE record by an unknown one in the second mode.
        static struct {
            struct arm64_reg_context unknown;
            uint64_t payload;
            struct sve_context sve;
            struct arm64_reg_context end;
        } records;
        const struct arm64_reg_context end = {ARM64_CTX_END, sizeof end};
        memset(&records, 0, sizeof records);
        records.unknown = (struct arm64_reg_context){0x1234, 16};
        records.sve.sve_ctx = vl ? (struct arm64_reg_context){ARM64_CTX_SVE, sizeof records.sve} : end;
        records.sve.sve_vector_len = vl;
        records.end = end;
        signal.uc_mcontext.mc_ptr = mode == 2 ? (uintptr_t)&records : (uintptr_t)&records.sve;
#else
        // Linux arm64 uapi/asm/sigcontext.h. Zero padding terminates each list.
        unsigned char *p = signal.uc_mcontext.__reserved;
        if (mode == 2) {
            struct extra_context extra = {
                .head = {EXTRA_MAGIC, sizeof extra},
                .datap = (uintptr_t)(p + sizeof extra + 16), .size = 32
            };
            memcpy(p, &extra, sizeof extra);
            p = (unsigned char *)extra.datap;
        }
        if (vl) {
            struct sve_context sve = {.head = {SVE_MAGIC, sizeof sve}, .vl = vl};
            memcpy(p, &sve, sizeof sve);
        }
#endif
        assert(unw_init_local2(&cursor, (unw_context_t *)&signal, UNW_INIT_SIGNAL_FRAME) == 0);
    }
    if (!vl) {
        assert(unw_get_reg(&cursor, UNW_AARCH64_VG, &vg) == -UNW_EBADREG);
        return;
    }
    assert(unw_get_reg(&cursor, UNW_AARCH64_VG, &vg) == 0 && vg == vl / 8);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0 && sp == (uintptr_t)stack + delta);
}

static void check(unsigned vl, int mode)
{
    check_at(vl, mode, (uintptr_t)vg_frame + 4, vl);
    if (mode && vl) {
        const uintptr_t starts[] = {(uintptr_t)vg_epilogue, (uintptr_t)vg_epilogue_sf};
        for (unsigned i = 0; i < sizeof starts / sizeof starts[0]; i++) {
            check_at(vl, mode, starts[i], vl + 32);
            check_at(vl, mode, starts[i] + 4, 32);
            check_at(vl, mode, starts[i] + 8, 0);
        }
    }
}

int main(void)
{
    if (!(hardware_capabilities() & HWCAP_SVE)) {
        check(0, 0);
        return 0;
    }
#ifdef __FreeBSD__
    unsigned long live;
    // The vector length of a process is fixed.
    asm(".arch_extension sve\nrdvl %0, #1" : "=r"(live));
    check(live, 0);
    for (unsigned vl = 16; vl <= 256; vl *= 4) {
        check(vl, 1);
        check(vl, 2);
    }
    check(0, 2);
#else
    for (unsigned vl = 16; vl <= 256; vl *= 4) {
        assert(prctl(PR_SVE_SET_VL, vl, 0, 0, 0) == (int)vl);
        check(vl, 0);
        assert(prctl(PR_SVE_SET_VL, vl == 16 ? 64 : 16, 0, 0, 0) > 0);
        check(vl, 1);
        check(vl, 2);
    }
#endif
    check(0, 1);
    return 0;
}
