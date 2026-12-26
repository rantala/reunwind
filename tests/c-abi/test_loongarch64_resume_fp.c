/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Regression for loongarch64-resume-fp. The LoongArch PCS preserves fs0 across a call. Skip a frame that has
   spilled and overwritten fs0, then read the live register in its caller. */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>

extern uint64_t fp_caller(uint64_t);
extern char fp_continuation[];
static int signal_mode;
static unsigned char alt_stack[128 * 1024] __attribute__((aligned(16)));

__asm__(".text\n"
        ".type fp_caller,@function\n"
        "fp_caller:\n"
        ".cfi_startproc\n"
        "addi.d $sp,$sp,-16\n"
        ".cfi_def_cfa_offset 16\n"
        "st.d $ra,$sp,0\n"
        ".cfi_offset 1,-16\n"
        "fst.d $fs0,$sp,8\n"
        ".cfi_offset 56,-8\n"
        "movgr2fr.d $fs0,$a0\n"
        "bl fp_spill\n"
        ".globl fp_continuation\n"
        "fp_continuation:\n"
        "movfr2gr.d $a0,$fs0\n"
        "fld.d $fs0,$sp,8\n"
        ".cfi_restore 56\n"
        "ld.d $ra,$sp,0\n"
        ".cfi_restore 1\n"
        "addi.d $sp,$sp,16\n"
        ".cfi_def_cfa_offset 0\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size fp_caller,.-fp_caller\n"
        ".type fp_spill,@function\n"
        "fp_spill:\n"
        ".cfi_startproc\n"
        "addi.d $sp,$sp,-16\n"
        ".cfi_def_cfa_offset 16\n"
        "st.d $ra,$sp,0\n"
        ".cfi_offset 1,-16\n"
        "fst.d $fs0,$sp,8\n"
        ".cfi_offset 56,-8\n"
        "movgr2fr.d $fs0,$zero\n"
        "bl fp_interrupt\n"
        "break 0\n"
        ".cfi_endproc\n"
        ".size fp_spill,.-fp_spill\n");

static void resume_frame(int sig)
{
    unw_context_t ctx;
    unw_cursor_t c;
    assert(unw_getcontext(&ctx) == 0 && unw_init_local(&c, &ctx) == 0);
    int restorer = 0;
    for (int i = 0; i < 32; ++i) {
        unw_word_t pc = 0;
        assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
        if (pc == (uintptr_t)fp_continuation) {
            assert(restorer == !!sig);
            assert(unw_resume(&c) < 0);
            abort();
        }
        restorer |= unw_is_signal_frame(&c) > 0;
        assert(unw_step(&c) > 0);
    }
    abort();
}

void fp_interrupt(void)
{
    if (signal_mode)
        raise(SIGUSR1);
    else
        resume_frame(0);
    abort();
}

int main(int argc, char **argv)
{
    (void)argv;
    signal_mode = argc > 1;
    struct sigaction action = {.sa_handler = resume_frame, .sa_flags = SA_ONSTACK};
    stack_t stack = {.ss_sp = alt_stack, .ss_size = sizeof(alt_stack)};
    assert(sigemptyset(&action.sa_mask) == 0);
    assert(sigaltstack(&stack, NULL) == 0 && sigaction(SIGUSR1, &action, NULL) == 0);
    uint64_t expected = UINT64_C(0x0123456789abcdef);
    assert(fp_caller(expected) == expected);
    if (signal_mode) {
        sigset_t mask;
        /* The LoongArch64 ABI resumes the older caller directly. Its
           current mask still blocks the handler's signal (Ltest-sig-first-insn). */
        assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0 && sigismember(&mask, SIGUSR1) == 1);
        assert(sigaltstack(NULL, &stack) == 0 && !(stack.ss_flags & SS_ONSTACK));
    }
    return 0;
}
