/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Check lookup and re-parsing of a relative FDE through local, ptrace
   and core readers. Check overlapping loans, a missing text base and
   the unindexed fallback (`eh-frame-hdr-section-scan`). The index stays
   relative to .eh_frame_hdr. */
#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <libunwind-coredump.h>
#include <libunwind-ptrace.h>
#include <signal.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

/* AMD64 psABI §3.6.2. Give the probe a distinct CIE (signal frame)
   and a CFA that the ordinary stack-return fallback cannot reproduce. */
__asm__(".text\n"
        ".globl probe\n"
        "probe:\n"
        ".cfi_startproc\n"
        ".cfi_signal_frame\n"
        ".cfi_def_cfa_offset 24\n"
        "nop; nop; ret\n"
        ".cfi_endproc\n");
extern void probe(void);
static unw_word_t stack[] = {0, 0, (unw_word_t)probe};

static int sample(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg)
{
    (void)as;
    (void)arg;
    assert(!write);
    *value = reg == UNW_REG_IP ? (unw_word_t)probe + 1 :
             reg == UNW_REG_SP ? (unw_word_t)stack : 0;
    return 0;
}

static int missing;

static void check(unw_accessors_t *provider, void *arg)
{
    unw_accessors_t acc;
    unw_addr_space_t as = unw_local_addr_space;
    unw_cursor_t cursor;
    unw_context_t context;
    unw_word_t start = (unw_word_t)probe;
    if (provider) {
        assert(arg);
        acc = *provider;
        acc.access_reg = sample;
        as = unw_create_addr_space(&acc, 0);
        assert(as);
    }
    unw_proc_info_t pi = {0};
    int rc = unw_get_proc_info_by_ip(as, start + 1, &pi, arg);
    if (missing) {
        assert(rc == -UNW_EINVAL || rc == -UNW_ENOINFO);
        if (provider)
            unw_destroy_addr_space(as);
        return;
    }
    assert(rc == 0);
    assert(pi.start_ip == start && pi.end_ip == start + 3);
    if (provider) {
        /* Keep two independent results live and release them out of order.
           Repetition catches leaked loans even when the row cache is enabled. */
        for (int i = 0; i < 12; ++i) {
            unw_proc_info_t second = {0};
            assert(acc.find_proc_info(as, start, &pi, 1, arg) == 0);
            assert(acc.find_proc_info(as, start + 1, &second, 1, arg) == 0);
            assert(pi.start_ip == start && second.start_ip == start);
            acc.put_unwind_info(as, &pi, arg);
            acc.put_unwind_info(as, &second, arg);
        }
        assert(unw_init_remote(&cursor, as, arg) == 0);
    } else {
        assert(unw_getcontext(&context) == 0);
        context.uc_mcontext.gregs[REG_RIP] = start + 1;
        context.uc_mcontext.gregs[REG_RSP] = (unw_word_t)stack;
        assert(unw_init_local(&cursor, &context) == 0);
    }
    assert(unw_step(&cursor) == 1);
    unw_word_t ip, sp;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == start);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0 && sp == (unw_word_t)(stack + 3));
    if (provider)
        unw_destroy_addr_space(as);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--missing")) {
        missing = 1;
        --argc;
        ++argv;
    }
    check(NULL, NULL);
    if (argc == 2) {
        void *core = _UCD_create(argv[1]);
        check(&_UCD_accessors, core);
        _UCD_destroy(core);
        return 0;
    }
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        raise(SIGSTOP);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
    void *child = _UPT_create(pid);
    check(&_UPT_accessors, child);
    _UPT_destroy(child);
    assert(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
