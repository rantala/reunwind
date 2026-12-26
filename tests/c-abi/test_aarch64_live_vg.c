// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

// Test initial VG and CFA for live and interrupted contexts (aarch64-signal-vg).
#define UNW_LOCAL_ONLY
#include <libunwind.h>
#include <asm/hwcap.h>
#include <asm/sigcontext.h>
#include <assert.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <string.h>

// DWARF 5 §6.4.2.2, §2.5.1 and AADWARF64 §4.1. CFA = SP + VG * 8.
extern char vg_frame[];
asm(".text\n.balign 4\nvg_frame:\n.cfi_startproc\n"
    ".cfi_escape 0x0f,8,0x8f,0,0x92,46,0,0x38,0x1e,0x22\n"
    ".cfi_same_value 30\nnop\nret\n.cfi_endproc\n");

static void check(unsigned vl, int mode)
{
    unw_cursor_t cursor;
    unw_word_t vg, sp, stack[64];
    unw_context_t live = {0};
    ucontext_t signal = {0};
    const uintptr_t pc = (uintptr_t)vg_frame + 4;
    if (!mode) {
        assert(unw_getcontext(&live) == 0);
        live.uc_mcontext.pc = pc;
        live.uc_mcontext.regs[30] = (uintptr_t)check;
        live.uc_mcontext.sp = (uintptr_t)stack;
        assert(unw_init_local(&cursor, &live) == 0);
    } else {
        signal.uc_mcontext.pc = pc;
        signal.uc_mcontext.regs[30] = (uintptr_t)check;
        signal.uc_mcontext.sp = (uintptr_t)stack;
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
        assert(unw_init_local2(&cursor, (unw_context_t *)&signal, UNW_INIT_SIGNAL_FRAME) == 0);
    }
    if (!vl) {
        assert(unw_get_reg(&cursor, UNW_AARCH64_VG, &vg) == -UNW_EBADREG);
        return;
    }
    assert(unw_get_reg(&cursor, UNW_AARCH64_VG, &vg) == 0 && vg == vl / 8);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0 && sp == (uintptr_t)stack + vl);
}

int main(void)
{
    if (!(getauxval(AT_HWCAP) & HWCAP_SVE)) {
        check(0, 0);
        return 0;
    }
    for (unsigned vl = 16; vl <= 256; vl *= 4) {
        assert(prctl(PR_SVE_SET_VL, vl, 0, 0, 0) == (int)vl);
        check(vl, 0);
        assert(prctl(PR_SVE_SET_VL, vl == 16 ? 64 : 16, 0, 0, 0) > 0);
        check(vl, 1);
        check(vl, 2);
    }
    check(0, 1);
    return 0;
}
