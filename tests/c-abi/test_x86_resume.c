/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native i386 unw_resume fixture, run under QEMU against the local
   libunwind.so.11 (UNW_LOCAL_ONLY) and the generic libunwind-x86.so.11.
   The first argument selects the `ordinary`, `direct` or `walk` mode, and
   a second `--pinned` argument adapts the checks to the reference library.

   - ordinary: resuming across an EBP-only assembly frame restores EBX, ESI
     and EDI in the caller (`x86-ebp-resume`; `--pinned` only reports the
     preserved mask). An unreadable ECX spill must return the read error
     before control transfers (skipped with `--pinned`), and zero EIP fails
     local resume with `-UNW_EINVALIDIP`. A plain resume
     installs an EAX override. A signal after any instruction of the
     resume must not corrupt it. After a call through a null pointer, the
     backtrace functions report the zero PC and the callers, with and
     without a frame pointer (`null-call-recovery`; the pin omits the
     function that made the call).
   - direct and walk: a SIGUSR1 handler on an alternate stack resumes from
     unw_init_local2(UNW_INIT_SIGNAL_FRAME) or by walking through the
     trampoline. Both check that all six segment selectors exclude the high
     padding halfword on reads and preserve it on writes
     (`x86-selector-width`; the pin transfers the full greg). Both leave the
     alternate stack, and only the walk restores the interrupted signal mask.
   - walk also writes ST1 and, with SSE, XMM0_lo and XMM0 through their
     sigcontext slots without touching neighbouring bytes
     (`x86-signal-fpreg-width`; the pin transfers 16 bytes locally and 8
     bytes generically). Unless `--pinned`, it resumes the caller of an
     interrupted EBP-only frame, checking the saved mask, untouched volatile
     slots and an explicit EAX override. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t continued, walk, pinned;
static char alternate[256 * 1024];

/* Intel386 psABI §2.2.1. The middle frame has an EBP chain and no
   FDE. Check all three untouched preserved registers after resume. */
extern int resume_through_chain(void);
__asm__(".text\n"
        ".type resume_through_chain,@function\n"
        "resume_through_chain:\n"
        "push %ebx\n push %esi\n push %edi\n"
        "mov $41,%ebx\n mov $73,%esi\n mov $97,%edi\n"
        "call .Lchain\n"
        "xor %eax,%eax\n"
        "cmp $41,%ebx\n jne 2f\n or $1,%eax\n2:\n"
        "cmp $73,%esi\n jne 2f\n or $2,%eax\n2:\n"
        "cmp $97,%edi\n jne 1f\n or $4,%eax\n"
        "1: pop %edi\n pop %esi\n pop %ebx\n ret\n"
        ".size resume_through_chain,.-resume_through_chain\n"
        ".Lchain:\n push %ebp\n mov %esp,%ebp\n sub $8,%esp\n"
        "call resume_parent\n ud2\n");

/* Interrupt an EBP-only frame. Resuming its caller must leave the
   interrupted ECX and EDX slots alone and honor an explicit EAX override. */
extern int interrupt_chain(void);
__asm__(".text\n"
        ".type interrupt_chain,@function\n"
        "interrupt_chain:\n"
        "call 1f\n"
        "cmp $42,%ecx\n jne 2f\n"
        "cmp $97,%edx\n jne 2f\n"
        "ret\n"
        "2: xor %eax,%eax\n ret\n"
        "1: push %ebp\n mov %esp,%ebp\n"
        "mov $42,%ecx\n mov $97,%edx\n"
        "int3\n ud2\n"
        ".size interrupt_chain,.-interrupt_chain\n");

/* DWARF 5 §6.4.2.3. Give ECX a known but unreadable location with
   DW_CFA_expression ECX, DW_OP_lit0. This is different from undefined. */
extern void unreadable_spill(void);
__asm__(".text\n"
        ".type unreadable_spill,@function\n"
        "unreadable_spill:\n.cfi_startproc\n"
        ".cfi_escape 0x10,0x01,0x01,0x30\n"
        "nop\n ret\n.cfi_endproc\n"
        ".size unreadable_spill,.-unreadable_spill\n");

static void check_unreadable_spill(void)
{
    unw_context_t uc = {0};
    unw_cursor_t c;
    unw_word_t value, slot = (unw_word_t)unreadable_spill;
    assert(unw_getcontext(&uc) == 0);
    uc.uc_mcontext.gregs[REG_EIP] = slot + 1;
    uc.uc_mcontext.gregs[REG_ESP] = (unw_word_t)&slot;
    assert(unw_init_local(&c, &uc) == 0 && unw_step(&c) == 1);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_X86_ECX, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == 0);
    int rc = unw_get_reg(&c, UNW_X86_ECX, &value);
    assert(rc < 0 && unw_resume(&c) == rc);
}

__attribute__((used, noinline)) static void resume_parent(void)
{
    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0 && unw_init_local(&c, &uc) == 0);
    assert(unw_step(&c) == 1 && unw_step(&c) == 1);
    unw_resume(&c);
    _exit(77);
}

static void ordinary(void)
{
    unw_context_t uc;
    unw_cursor_t c;
    int value = unw_getcontext(&uc);
    if (continued) {
        assert(value == 73);
        return;
    }
    assert(value == 0 && unw_init_local(&c, &uc) == 0);
    assert(unw_set_reg(&c, UNW_X86_EAX, 73) == 0);
    continued = 1;
    unw_resume(&c);
    assert(0);
}

/* null-call-recovery: a function calls through a null pointer. The return
   address is at the top of the stack (Intel386 psABI §2.2.2). The pin follows
   the EBP frame record, which skips that function. */
extern void null_outer(void);
extern const char after_null_caller[], after_null_call[];
__asm__(".text\n"
        ".type null_outer,@function\n"
        "null_outer:\n"
        "push %ebp\n mov %esp,%ebp\n sub $8,%esp\n"
        "call 1f\n"
        "after_null_caller:\n leave\n ret\n"
        "1: push %ebp\n mov %esp,%ebp\n sub $8,%esp\n"
        "xor %eax,%eax\n call *%eax\n"
        "after_null_call:\n leave\n ret\n"
        ".size null_outer,.-null_outer\n");

/* The same without a frame pointer. EBP holds zero, so only the top of the
   stack leads to the callers. */
extern void null_frameless(void);
extern const char after_frameless_caller[], after_frameless_call[];
__asm__(".text\n"
        ".type null_frameless,@function\n"
        "null_frameless:\n.cfi_startproc\n"
        "push %ebp\n.cfi_adjust_cfa_offset 4\n.cfi_rel_offset %ebp,0\n"
        "xor %ebp,%ebp\n"
        "call 1f\n"
        "after_frameless_caller:\n"
        "pop %ebp\n.cfi_adjust_cfa_offset -4\n.cfi_restore %ebp\n"
        "ret\n.cfi_endproc\n"
        ".size null_frameless,.-null_frameless\n"
        ".type null_frameless_inner,@function\n"
        "null_frameless_inner:\n.cfi_startproc\n"
        "1: sub $12,%esp\n.cfi_adjust_cfa_offset 12\n"
        "xor %eax,%eax\n call *%eax\n"
        "after_frameless_call:\n"
        "add $12,%esp\n.cfi_adjust_cfa_offset -12\n"
        "ret\n.cfi_endproc\n"
        ".size null_frameless_inner,.-null_frameless_inner\n");

static const char *null_callers[2];
static volatile sig_atomic_t saw_null_call;
__attribute__((force_align_arg_pointer)) static void handle_null_call(int sig, siginfo_t *info,
                                                                      void *arg)
{
    ucontext_t *uc = arg;
    void *trace[16];
    int zero = 0;
    (void)info;
    assert(sig == SIGSEGV && uc->uc_mcontext.gregs[REG_EIP] == 0);
    int n = unw_backtrace2(trace, 16, arg, UNW_INIT_SIGNAL_FRAME);
    if (pinned) {
        assert(n > 1 && trace[0] == NULL && trace[1] == null_callers[1]);
    } else {
        assert(n > 2 && trace[0] == NULL);
        assert(trace[1] == null_callers[0] && trace[2] == null_callers[1]);
        n = unw_backtrace(trace, 16);
        while (zero < n && trace[zero] != NULL) zero++;
        assert(zero + 2 < n);
        assert(trace[zero + 1] == null_callers[0] && trace[zero + 2] == null_callers[1]);
    }
    uc->uc_mcontext.gregs[REG_EIP] = (greg_t)null_callers[0];
    uc->uc_mcontext.gregs[REG_ESP] += sizeof(void *);
    saw_null_call++;
}

static void check_null_call(void)
{
    struct sigaction action = {.sa_sigaction = handle_null_call, .sa_flags = SA_SIGINFO}, old;
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGSEGV, &action, &old) == 0);
    null_callers[0] = after_null_call;
    null_callers[1] = after_null_caller;
    null_outer();
    if (!pinned) {
        null_callers[0] = after_frameless_call;
        null_callers[1] = after_frameless_caller;
        null_frameless();
    }
    assert(saw_null_call == (pinned ? 1 : 2) && sigaction(SIGSEGV, &old, NULL) == 0);
}

/* Intel386 psABI §2.2.2: a signal handler may use everything below ESP.
   Set EFLAGS.TF (Intel SDM Vol. 1 §3.4.3.3) to run one after every instruction
   of the resume, and overwrite the abandoned stack each time. */
static volatile sig_atomic_t steps;
__attribute__((force_align_arg_pointer)) static void overwrite_stack(int sig)
{
    volatile char fill[6144];
    (void)sig;
    for (size_t i = 0; i < sizeof(fill); ++i) fill[i] = 0x5a;
    steps++;
}

__attribute__((noinline)) static void resume_stepping(void)
{
    unw_context_t uc;
    unw_cursor_t c;
    assert(unw_getcontext(&uc) == 0 && unw_init_local(&c, &uc) == 0 && unw_step(&c) == 1);
    __asm__ volatile("pushfl\n orl $0x100,(%%esp)\n popfl" ::: "cc", "memory");
    /* A conditional exit keeps the compiler from dropping the caller's continuation. */
    if (unw_resume(&c) <= 0)
        _exit(77);
}

__attribute__((noinline)) static void check_signals_during_resume(void)
{
    struct sigaction action = {.sa_handler = overwrite_stack}, old;
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGTRAP, &action, &old) == 0);
    resume_stepping();
    __asm__ volatile("pushfl\n andl $~0x100,(%%esp)\n popfl" ::: "cc", "memory");
    assert(steps > 0 && sigaction(SIGTRAP, &old, NULL) == 0);
}

/* The public FP union is passed by value on i386. Compare both the selected
   register and its neighbor before restoring the live kernel frame. */
static void check_fp(unw_cursor_t *c, int reg, size_t width)
{
    unw_save_loc_t loc;
    unw_fpreg_t value, readback;
    unsigned char *bits = (unsigned char *)&value;
    unsigned char before[sizeof(value)];
    assert(unw_get_save_loc(c, reg, &loc) == 0 && loc.type == UNW_SLT_MEMORY);
    unsigned char *slot = (unsigned char *)(uintptr_t)loc.u.addr;
    memcpy(before, slot, sizeof(before));
    for (size_t i = 0; i < sizeof(value); ++i) bits[i] = before[i] ^ 0x5a;
    assert(unw_set_fpreg(c, reg, value) == 0);
    /* x86-signal-fpreg-width: the pinned local library transfers 16 bytes.
       Its generic path transfers eight bytes, less than an x87 or XMM register. */
    size_t transferred = width;
    if (pinned) {
#ifdef UNW_LOCAL_ONLY
        transferred = sizeof(value);
#else
        transferred = 8;
#endif
    }
    assert(memcmp(slot, bits, transferred) == 0);
    assert(memcmp(slot + transferred, before + transferred, sizeof(value) - transferred) == 0);
    memset(&readback, 0, sizeof(readback));
    assert(unw_get_fpreg(c, reg, &readback) == 0);
    assert(memcmp(&readback, bits, transferred) == 0);
    memcpy(slot, before, sizeof(before));
}

/* x86-selector-width: Linux sigcontext_32 separates the selector
   and padding halfwords inside each GNU i386 mcontext_t greg. */
static void check_selectors(unw_cursor_t *c, ucontext_t *uc)
{
    const int greg[] = {REG_GS, REG_FS, REG_ES, REG_DS, REG_SS, REG_CS};
    for (int i = 0; i < 6; ++i) {
        int reg = UNW_X86_GS + i;
        greg_t *slot = &uc->uc_mcontext.gregs[greg[i]];
        greg_t saved = *slot;
        *slot = 0x5a5a1234;
        unw_word_t word;
        assert(unw_get_reg(c, reg, &word) == 0);
        assert(word == (pinned ? 0x5a5a1234u : 0x1234u));
        assert(unw_set_reg(c, reg, 0x11224321) == 0);
        assert(*slot == (pinned ? 0x11224321 : 0x5a5a4321));
        *slot = saved;
    }
}

/* Older i386 signal trampolines, including qemu-user's alternate-stack
   entry, need the handler to realign ESP for calls per i386 psABI §2.2.2. */
__attribute__((force_align_arg_pointer)) static void handler(int sig, siginfo_t *info, void *arg)
{
    unw_context_t snapshot;
    unw_cursor_t c;
    ucontext_t *uc = arg;
    unw_word_t pc, sp;
    (void)info;
    if (walk) {
        assert(unw_getcontext(&snapshot) == 0 && unw_init_local(&c, &snapshot) == 0);
        assert(unw_step(&c) == 1 && unw_is_signal_frame(&c));
        assert(unw_step(&c) == 1);
        check_fp(&c, UNW_X86_ST1, sizeof(((unw_fpreg_t *)0)->val80));
        /* Linux _fpstate_32.magic is zero when the SSE extension is present. */
        if (uc->uc_mcontext.fpregs && (uc->uc_mcontext.fpregs->status >> 16) == 0) {
            check_fp(&c, UNW_X86_XMM0_lo, 8);
            check_fp(&c, UNW_X86_XMM0, 16);
        }
    } else {
        assert(unw_init_local2(&c, arg, UNW_INIT_SIGNAL_FRAME) == 0);
    }
    check_selectors(&c, uc);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == (unsigned)uc->uc_mcontext.gregs[REG_EIP]);
    assert(unw_get_reg(&c, UNW_REG_SP, &sp) == 0 && sp == (unsigned)uc->uc_mcontext.gregs[REG_ESP]);
    if (sig == SIGTRAP) {
        unw_word_t value;
        assert(unw_step(&c) == 1);
        assert(unw_get_reg(&c, UNW_X86_ECX, &value) == -UNW_EBADREG);
        assert(unw_set_reg(&c, UNW_X86_EAX, 73) == 0);
    }
    continued++;
    unw_resume(&c);
    _exit(77);
}

int main(int argc, char **argv)
{
    pinned = argc > 2 && strcmp(argv[2], "--pinned") == 0;
    if (argc == 1 || strcmp(argv[1], "ordinary") == 0) {
        /* x86-ebp-resume. Bits 0..2 identify intact EBX, ESI and EDI.
           The reference can lose registers spilled by resume_parent. */
        int restored = resume_through_chain();
        if (pinned && restored != 7)
            printf("Pinned EBP resume preserved register mask %#x of 0x7\n", restored);
        else
            assert(restored == 7);
        if (!pinned) {
            check_unreadable_spill();
            unw_context_t uc = {0};
            unw_cursor_t c;
            assert(unw_getcontext(&uc) == 0 && unw_init_local(&c, &uc) == 0);
            assert(unw_set_reg(&c, UNW_REG_IP, 0) == 0);
            assert(unw_resume(&c) == -UNW_EINVALIDIP);
        }
        check_signals_during_resume();
        check_null_call();
        ordinary();
        return 0;
    }
    walk = strcmp(argv[1], "walk") == 0;
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    stack_t stack = {.ss_sp = alternate, .ss_size = sizeof(alternate)};
    sigset_t mask;
    assert(sigaltstack(&stack, NULL) == 0);
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGUSR2);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);
    assert(kill(getpid(), SIGUSR1) == 0 && continued == 1);
    if (walk && !pinned) {
        assert(sigaction(SIGTRAP, &action, NULL) == 0);
        assert(interrupt_chain() == 73 && continued == 2);
    }
    assert(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    assert(!sigismember(&mask, SIGTRAP));
    /* unw_resume(3) restores the mask after crossing a signal handler.
       Direct initialization starts at the interrupted frame itself. */
    assert(sigismember(&mask, SIGUSR1) == !walk);
    assert(sigismember(&mask, SIGUSR2) == !walk);
    assert(sigaltstack(NULL, &stack) == 0 && !(stack.ss_flags & SS_ONSTACK));
    return 0;
}
