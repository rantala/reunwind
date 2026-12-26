/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native i386 local-cursor fixture, run under QEMU against the local
   libunwind.so.11 (UNW_LOCAL_ONLY) and the generic libunwind-x86.so.11.
   `--pinned` adapts it to the reference library.

   - Static asserts pin the GNU/Linux i386 ucontext_t offsets. A fresh cursor
     reports the captured EIP and ESP, rejects unknown init flags and
     unavailable x87 registers, and steps to the frames reported by
     unw_backtrace2 for the same context. An EDX override stays private to
     the cursor.
   - The access_reg callback of unw_local_addr_space is invoked directly with
     fresh and signal-initialized local cursors. Cursor storage stays
     untouched, all six selectors are checked (`x86-selector-width`; the pin
     transfers the full 32-bit greg), as are full 32-bit GPRs and the
     rejection of invalid register numbers.
   - Rust-only (skipped with `--pinned`): access_reg with null pointers,
     zeroed cursor storage and read-only or inaccessible context memory.
   - `x86-simd-cfi` (skipped with `--pinned`): saved XMM0, a half-width write
     and MXCSR. A native capture without a saved XMM source cannot satisfy a
     register rule, so resume reports a register error. On SSE2 hosts resume
     rejects a reserved MXCSR bit, then reaches an assembly continuation that
     checks XMM0 and MXCSR before any C code runs. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_alloc.h"

/* GNU/Linux sys/ucontext.h, i386 gregset_t and i387 FSAVE storage. */
_Static_assert(offsetof(ucontext_t, uc_mcontext.gregs) == 20, "gregset");
_Static_assert(offsetof(ucontext_t, uc_mcontext.fpregs) == 96, "fpstate pointer");
_Static_assert(offsetof(ucontext_t, __fpregs_mem) == 236, "FSAVE storage");

__attribute__((noinline)) static void leaf(void)
{
    unw_context_t uc;
    unw_cursor_t c;
    unw_word_t pc, sp;
    void **trace = test_alloc(8 * sizeof(*trace));
    assert(unw_getcontext(&uc) == 0);
    assert(unw_init_local2(&c, &uc, 99) == -UNW_EINVAL);
    assert(unw_init_local(&c, &uc) == 0);
    unw_fpreg_t fp = {0};
#ifdef UNW_LOCAL_ONLY
    const int unavailable = -UNW_EUNSPEC;
#else
    const int unavailable = -UNW_EBADREG;
#endif
    assert(unw_get_fpreg(&c, UNW_X86_ST0, &fp) == unavailable);
    assert(unw_set_fpreg(&c, UNW_X86_ST0, fp) == unavailable);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0);
    assert(unw_get_reg(&c, UNW_REG_SP, &sp) == 0);
    assert(pc == (uint32_t)uc.uc_mcontext.gregs[REG_EIP]);
    assert(sp == (uint32_t)uc.uc_mcontext.gregs[REG_ESP]);
    assert(unw_backtrace2(trace, 8, &uc, 0) >= 3 && (uintptr_t)trace[0] == pc);
    /* The two exception arguments belong to the cursor (unw_resume(3)),
       independently of both its capture and a second cursor initialized from it. */
    unw_cursor_t other;
    unw_word_t original;
    assert(unw_init_local(&other, &uc) == 0);
    assert(unw_get_reg(&other, UNW_X86_EDX, &original) == 0);
    assert(unw_set_reg(&c, UNW_X86_EDX, original ^ 1) == 0);
    assert(unw_get_reg(&other, UNW_X86_EDX, &pc) == 0 && pc == original);
    assert(unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && (uintptr_t)trace[1] == pc);
    assert(unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && (uintptr_t)trace[2] == pc);
    assert(unw_backtrace(trace, 8) >= 3);
    free(trace);
}

__attribute__((noinline)) static void call_leaf(void)
{
    leaf();
    __asm__ volatile ("" ::: "memory");
}

/* x86-selector-width: direct access_reg on unw_local_addr_space accepts an
   initialized local cursor, preserves cursor storage, zero-extends the low
   16 bits of each segment selector on read, and preserves the upper-16-bit
   padding on write. libunwind transfers all 32 bits of the greg. */
static void check_cursor_access_reg(unw_addr_space_t space, unw_cursor_t *cursor,
                                    unw_context_t *uc, int pinned)
{
    unw_accessors_t *acc = unw_get_accessors(space);
    assert(acc != NULL && acc->access_reg != NULL);

    unsigned char before[sizeof(*cursor)];
    memcpy(before, cursor, sizeof(before));

    const int seg_gregs[] = {REG_GS, REG_FS, REG_ES, REG_DS, REG_SS, REG_CS};
    for (int i = 0; i < 6; ++i) {
        int reg = UNW_X86_GS + i;
        greg_t *slot = &uc->uc_mcontext.gregs[seg_gregs[i]];
        greg_t saved = *slot;
        *slot = 0x5a5a1234;

        unw_word_t word = 0xdeadbeefu;
        assert(acc->access_reg(space, reg, &word, 0, cursor) == 0);
        assert(word == (pinned ? 0x5a5a1234u : 0x00001234u));

        unw_word_t update = 0x11224321u;
        assert(acc->access_reg(space, reg, &update, 1, cursor) == 0);
        assert((uint32_t)*slot == (pinned ? 0x11224321u : 0x5a5a4321u));

        word = 0xdeadbeefu;
        assert(acc->access_reg(space, reg, &word, 0, cursor) == 0);
        assert(word == (pinned ? 0x11224321u : 0x00004321u));
        assert(memcmp(cursor, before, sizeof(before)) == 0);
        *slot = saved;
    }

    const struct {
        int unw_reg;
        int greg;
    } gprs[] = {
        {UNW_X86_EAX, REG_EAX},
        {UNW_X86_EIP, REG_EIP},
        {UNW_X86_EFLAGS, REG_EFL},
        {UNW_X86_TRAPNO, REG_TRAPNO},
    };
    for (size_t i = 0; i < sizeof(gprs) / sizeof(*gprs); ++i) {
        greg_t *slot = &uc->uc_mcontext.gregs[gprs[i].greg];
        greg_t saved = *slot;
        uint32_t initial = 0x89abcdefu ^ (uint32_t)(i * 0x01010101u);
        uint32_t updated = 0x13579bdfu ^ (uint32_t)(i * 0x02020202u);
        *slot = (greg_t)initial;

        unw_word_t word = 0;
        assert(acc->access_reg(space, gprs[i].unw_reg, &word, 0, cursor) == 0);
        assert(word == initial);

        word = updated;
        assert(acc->access_reg(space, gprs[i].unw_reg, &word, 1, cursor) == 0);
        assert((uint32_t)*slot == updated);
        assert(memcmp(cursor, before, sizeof(before)) == 0);
        *slot = saved;
    }

    unw_word_t word = 0xdeadbeefu;
    const int bad_regs[] = {-1, UNW_X86_ST0, UNW_X86_TSS, UNW_X86_CFA, 999};
    for (size_t i = 0; i < sizeof(bad_regs) / sizeof(*bad_regs); ++i) {
        assert(acc->access_reg(space, bad_regs[i], &word, 0, cursor) == -UNW_EBADREG);
        assert(acc->access_reg(space, bad_regs[i], &word, 1, cursor) == -UNW_EBADREG);
    }
    assert(memcmp(cursor, before, sizeof(before)) == 0);
}

static void check_access_reg(int pinned)
{
    unw_addr_space_t space = unw_local_addr_space;
    unw_accessors_t *acc = unw_get_accessors(space);
    assert(acc != NULL && acc->access_reg != NULL);

    unw_context_t uc = {0};
    assert(unw_getcontext(&uc) == 0);

    unw_cursor_t cursor, sig_cursor;
    assert(unw_init_local(&cursor, &uc) == 0);
    assert(unw_init_local2(&sig_cursor, &uc, UNW_INIT_SIGNAL_FRAME) == 0);
    check_cursor_access_reg(space, &cursor, &uc, pinned);
    check_cursor_access_reg(space, &sig_cursor, &uc, pinned);

    if (pinned)
        return;

    /* Invalid-pointer, zeroed-cursor, and page-protection probes are Rust-only:
       pinned access_reg dereferences ((struct cursor *)arg)->uc without validation. */
    unw_word_t word = 0xdeadbeefu;
    unw_cursor_t zeroed = {0};
    assert(acc->access_reg(space, -1, NULL, 0, NULL) == -UNW_EBADREG);
    assert(acc->access_reg(space, -1, NULL, 1, NULL) == -UNW_EBADREG);
    assert(acc->access_reg(space, UNW_X86_GS, NULL, 0, &cursor) == -UNW_EINVAL);
    assert(acc->access_reg(space, UNW_X86_GS, NULL, 1, &cursor) == -UNW_EINVAL);
    assert(acc->access_reg(space, UNW_X86_GS, &word, 0, NULL) == -UNW_EINVAL);
    assert(acc->access_reg(space, UNW_X86_GS, &word, 1, NULL) == -UNW_EINVAL);
    assert(acc->access_reg(space, UNW_X86_GS, &word, 0, &zeroed) == -UNW_EINVAL);
    assert(acc->access_reg(space, UNW_X86_GS, &word, 1, &zeroed) == -UNW_EINVAL);

    long page_size = sysconf(_SC_PAGESIZE);
    assert(page_size >= (long)sizeof(ucontext_t));
    void *page = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(page != MAP_FAILED);

    ucontext_t *mapped = page;
    *mapped = uc;
    mapped->uc_mcontext.gregs[REG_GS] = 0x5a5a1234;
    mapped->uc_mcontext.gregs[REG_EAX] = 0x89abcdef;
    assert(mprotect(page, (size_t)page_size, PROT_READ) == 0);

    unw_cursor_t mapped_cursor;
    assert(unw_init_local(&mapped_cursor, mapped) == 0);
    word = 0xdeadbeefu;
    assert(acc->access_reg(space, UNW_X86_GS, &word, 0, &mapped_cursor) == 0 && word == 0x00001234u);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 0, &mapped_cursor) == 0 && word == 0x89abcdefu);
    word = 0x11224321u;
    assert(acc->access_reg(space, UNW_X86_GS, &word, 1, &mapped_cursor) == -UNW_EBADREG);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 1, &mapped_cursor) == -UNW_EBADREG);

    assert(mprotect(page, (size_t)page_size, PROT_NONE) == 0);
    word = 0xdeadbeefu;
    assert(acc->access_reg(space, UNW_X86_GS, &word, 0, &mapped_cursor) == -UNW_EBADREG);
    assert(word == 0xdeadbeefu);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 0, &mapped_cursor) == -UNW_EBADREG);
    assert(word == 0xdeadbeefu);
    assert(acc->access_reg(space, UNW_X86_GS, &word, 1, &mapped_cursor) == -UNW_EBADREG);
    assert(acc->access_reg(space, UNW_X86_EAX, &word, 1, &mapped_cursor) == -UNW_EBADREG);
    assert(munmap(page, (size_t)page_size) == 0);
}

/* x86-simd-cfi: Intel386 psABI §2.4.2 Table 2.14. */
extern char simd_row[], simd_alias[], simd_return[];
__asm__(".text\n"
        "simd_row:\n.cfi_startproc\n.cfi_def_cfa 4,24\n"
        ".cfi_offset 21,-24\n.cfi_offset 39,-8\n"
        "nop\nret\n.cfi_endproc\n"
        "simd_alias:\n.cfi_startproc\n.cfi_def_cfa 4,24\n"
        ".cfi_register 21,22\nnop\nret\n.cfi_endproc\n"
        /* Check XMM0 and MXCSR before any C code. Linux i386 exit(2). */
        "simd_return:\nmovd %xmm0,%ebx\nxor $0x66666666,%ebx\n"
        "stmxcsr -4(%esp)\nmov -4(%esp),%edx\nxor $0x3f80,%edx\n"
        "or %edx,%ebx\nsetne %bl\nmov $1,%eax\nint $0x80\n");

static void check_simd_cfi(void)
{
    unw_context_t uc;
    unw_cursor_t c;
    unw_word_t stack[] = {1,2,3,4,0x1f80,(uintptr_t)simd_return}, word;
    assert(!unw_getcontext(&uc));
    uc.uc_mcontext.gregs[REG_ESP] = (uintptr_t)stack;
    /* A plain i386 context cannot supply the live XMM1 source. */
    uc.uc_mcontext.gregs[REG_EIP] = (uintptr_t)simd_alias + 1;
    assert(!unw_init_local(&c, &uc) && unw_step(&c) == 1);
    assert(unw_resume(&c) == -UNW_EBADREG);
    uc.uc_mcontext.gregs[REG_EIP] = (uintptr_t)simd_row + 1;
    assert(!unw_init_local(&c, &uc) && unw_step(&c) == 1);
    unw_fpreg_t fp;
    assert(!unw_get_fpreg(&c, UNW_X86_XMM0, &fp) && !memcmp(&fp, stack, 16));
    assert(!unw_get_reg(&c, UNW_X86_MXCSR, &word) && word == 0x1f80);
    memset(&fp, 0x66, sizeof(fp));
    assert(!unw_set_fpreg(&c, UNW_X86_XMM0_lo, fp));
    assert(stack[0] == 0x66666666 && stack[1] == 0x66666666 && stack[2] == 3);
    if (__builtin_cpu_supports("sse2")) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            assert(!unw_set_reg(&c, UNW_X86_MXCSR, 0x80000000));
            assert(unw_resume(&c) == -UNW_EBADREG);
            assert(!unw_set_reg(&c, UNW_X86_MXCSR, 0x3f80));
            unw_resume(&c);
            _exit(2);
        }
        int status;
        assert(waitpid(child, &status, 0) == child);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
}

static void check_null_ebp_chain(int pinned)
{
    unw_context_t uc;
    unw_cursor_t c;
    unw_word_t pc = 0;
    unw_word_t stack[8] = {0, 0, 0, 0, 0, 0x11110010u, 0, 0x22220020u};
    stack[4] = (uintptr_t)&stack[6];
    assert(unw_getcontext(&uc) == 0);
    uc.uc_mcontext.gregs[REG_EIP] = 0;
    uc.uc_mcontext.gregs[REG_ESP] = (uintptr_t)&stack[4];
    uc.uc_mcontext.gregs[REG_EBP] = (uintptr_t)&stack[4];
    assert(unw_init_local(&c, &uc) == 0);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0x11110010u);
    assert(unw_step(&c) == 1 && unw_get_reg(&c, UNW_REG_IP, &pc) == 0 && pc == 0x22220020u);
    assert(unw_step(&c) == 0);
    if (!pinned) {
        /* x86-frame-pointer-below-sp: no frame pointer stops cleanly at 0. */
        uc.uc_mcontext.gregs[REG_EBP] = 0;
        assert(unw_init_local(&c, &uc) == 0 && unw_step(&c) == 0 && unw_step(&c) == 0);
        stack[0] = (uintptr_t)&stack[2];
        stack[1] = 0xdeadbeefu;
        uc.uc_mcontext.gregs[REG_EBP] = (uintptr_t)&stack[0];
        assert(unw_init_local(&c, &uc) == 0 && unw_step(&c) == 0 && unw_step(&c) == 0);
    }
}

int main(int argc, char **argv)
{
    int pinned = argc > 1 && strcmp(argv[1], "--pinned") == 0;
    call_leaf();
    check_access_reg(pinned);
    check_null_ebp_chain(pinned);
    if (!pinned) check_simd_cfi();
    return 0;
}
