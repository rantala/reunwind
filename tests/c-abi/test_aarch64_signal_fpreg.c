/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native AArch64 vector-resume fixture for libunwind.so.11 (UNW_LOCAL_ONLY)
 * under QEMU, on an FPSIMD-only Cortex-A53 and on the default SVE-capable CPU.
 * - A BRK handler steps from the signal frame to a caller with 8-byte D8 and
 *   D15 saves and resumes it. The low halves come from the saves; the upper
 *   halves (and, with SVE, the rest of Z15) keep the interrupted values.
 * - With SVE at vector lengths 16 and 256 (the latter needs extra_context),
 *   V8 and V15 are spilled as Z8 and Z15. Both signal resume and an ordinary
 *   unw_init_local/unw_resume read both halves of V8, edit its upper half and
 *   restore V15 unchanged (`aarch64-z-alias`).
 * --pinned checks only the low halves of the FPSIMD case. */

#define _GNU_SOURCE
#define UNW_LOCAL_ONLY
#include <assert.h>
#ifndef __FreeBSD__
#include <sys/prctl.h>
#endif
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <libunwind.h>

#include "aarch64_context.h"

/* Linux arm64 elf_hwcaps.rst and FreeBSD <machine/elf.h>. */
#ifndef HWCAP_SVE
#define HWCAP_SVE (1 << 22)
#endif

extern void run_interrupted(uint64_t result[5], int sve);
extern char caller_continuation[];

/* AAPCS64 §6.1.2 and AADWARF64 §4.1: D8 and D15 are adjacent
 * 8-byte saves. The upper parts have no DWARF save rule. */
__asm__(
".text\n"
".type run_interrupted,%function\n"
"run_interrupted:\n"
".cfi_startproc\n"
"stp x19,x30,[sp,#-32]!\n"
".cfi_def_cfa_offset 32\n"
".cfi_offset x19,-32\n"
".cfi_offset x30,-24\n"
"stp d8,d15,[sp,#16]\n"
".cfi_offset 72,-16\n"
".cfi_offset 79,-8\n"
"mov x19,x0\n"
"movi v8.16b,#8\n"
"movi v15.16b,#15\n"
"bl 1f\n"
".globl caller_continuation\n"
".hidden caller_continuation\n"
"caller_continuation:\n"
"str q8,[x19]\n"
"str q15,[x19,#16]\n"
"cbz w1,3f\n"
".arch_extension sve\n"
"ptrue p0.b\n"
"lastb w2,p0,z15.b\n"
"str x2,[x19,#32]\n"
"3:\n"
"ldp d8,d15,[sp,#16]\n"
"ldp x19,x30,[sp],#32\n"
"ret\n"
".cfi_endproc\n"
".size run_interrupted,.-run_interrupted\n"
"1:\n"
".cfi_startproc\n"
"cmp w1,#2\n"
"b.ge 4f\n"
"stp d8,d15,[sp,#-16]!\n"
".cfi_def_cfa_offset 16\n"
".cfi_offset 72,-16\n"
".cfi_offset 79,-8\n"
"movi v8.16b,#24\n"
"movi v15.16b,#31\n"
"cbz w1,2f\n"
".arch_extension sve\n"
"dup z8.b,#24\n"
"dup z15.b,#31\n"
"2: brk #0\n"
".cfi_endproc\n"
/* AADWARF64 §4.1 Note 7: Z8 and Z15 occupy columns 104 and 111.
   Reserve the maximum Linux VL tested here for each spill. */
"4:\n"
".cfi_startproc\n"
"sub sp,sp,#528\n"
".cfi_def_cfa_offset 528\n"
"str x30,[sp,#512]\n"
".cfi_offset x30,-16\n"
"str z8,[sp]\n"
".cfi_offset 104,-528\n"
"add x9,sp,#256\n"
"str z15,[x9]\n"
".cfi_offset 111,-272\n"
"dup z8.b,#24\n"
"dup z15.b,#31\n"
"cmp w1,#3\n"
"b.eq 5f\n"
"brk #0\n"
"5: bl resume_from_z_spills\n"
"brk #1\n"
".cfi_endproc\n"
);

/* aarch64-z-alias: read both halves and change V8 without touching V15. */
static void edit_saved_vector(unw_cursor_t *cursor)
{
    unw_fpreg_t value;
    uint64_t bits[2];
    assert(unw_get_fpreg(cursor, UNW_AARCH64_V8, &value) == 0);
    memcpy(bits, &value, sizeof(bits));
    assert(bits[0] == UINT64_C(0x0808080808080808) && bits[1] == bits[0]);
    bits[1] = UINT64_C(0xabababababababab);
    memcpy(&value, bits, sizeof(value));
    assert(unw_set_fpreg(cursor, UNW_AARCH64_V8, value) == 0);
}

__attribute__((noinline)) void resume_from_z_spills(void)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(unw_step(&cursor) == 1 && unw_step(&cursor) == 1);
    edit_saved_vector(&cursor);
    unw_resume(&cursor);
    _exit(4);
}

static void handler(int sig, siginfo_t *info, void *raw)
{
    (void)sig;
    (void)info;
    unw_cursor_t cursor;
    unw_word_t pc;
    if (unw_init_local2(&cursor, raw, UNW_INIT_SIGNAL_FRAME) != 0 ||
        unw_step(&cursor) != 1 || unw_get_reg(&cursor, UNW_REG_IP, &pc) != 0 ||
        pc != (uintptr_t)caller_continuation)
        _exit(2);
    if (CONTEXT_X((ucontext_t *)raw)[1] == 2)
        edit_saved_vector(&cursor);
    unw_resume(&cursor);
    _exit(3);
}

static void check_resume(int sve, int pinned)
{
    uint64_t result[5] = {0};
    run_interrupted(result, sve);
    assert(result[0] == UINT64_C(0x0808080808080808));
    assert(result[2] == UINT64_C(0x0f0f0f0f0f0f0f0f));
    /* AAPCS64 §6.1.2 leaves the upper bits unspecified to the caller.
     * Our signal resume retains them from the interrupted context. */
    if (pinned)
        return;
    if (sve >= 2) {
        assert(result[1] == UINT64_C(0xabababababababab));
        assert(result[3] == result[2]);
        return;
    }
    assert(result[1] == UINT64_C(0x1818181818181818));
    assert(result[3] == UINT64_C(0x1f1f1f1f1f1f1f1f));
    if (sve)
        assert(result[4] == 31);
}

int main(int argc, char **argv)
{
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaction(SIGTRAP, &action, NULL) == 0);
    int pinned = argc == 2 && strcmp(argv[1], "--pinned") == 0;
    check_resume(0, pinned);
    if (pinned)
        return 0;
    if (hardware_capabilities() & HWCAP_SVE) {
#ifdef __FreeBSD__
        /* The vector length of a process is fixed. sigreturn(2) marks the thread so that the
           kernel (vfp_save_state_common) drops the upper bits of the Z registers at the next
           signal, unless another system call comes first. */
        assert(getpid() > 0);
        check_resume(1, pinned);
        assert(getpid() > 0);
        check_resume(2, pinned);
        check_resume(3, pinned);
#else
        /* Linux arm64 SVE ABI §6: the kernel rounds VL to a supported
         * length. At 256 bytes the record requires extra_context. */
        assert(prctl(PR_SVE_SET_VL, 16) >= 0);
        check_resume(1, pinned);
        check_resume(2, pinned);
        check_resume(3, pinned);
        assert(prctl(PR_SVE_SET_VL, 256) >= 0);
        check_resume(1, pinned);
        check_resume(2, pinned);
        check_resume(3, pinned);
#endif
    }
}
