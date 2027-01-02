/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Stopped-child walk for the libunwind-ptrace.so.0 companion on x86-64,
   i386, AArch64, Armv7, RV64, LoongArch64 and s390x. A PTRACE_TRACEME
   child runs the three frames from <arch>_ptrace_frames.S and traps in the
   leaf. The tracer walks it with _UPT_accessors and UNW_CACHE_NONE.

   - Each frame reports the exact return PC, SP offset and callee-saved
     marker (0x3333, 0x2222, 0x1111). access_mem reads the caller's marker
     from the leaf's stack slot.
   - _UPT_resume continues the child to its second SIGTRAP stop. After
     detach and reap, _UPT_resume fails with -1.
   - PTRACE_NATIVE_COMPANION builds (Rust companion only) write and restore
     the saved integer register and the first FP register and reject
     register -1. x86-64 and LoongArch64 reject FP access. Armv7 repeats
     the walk with UNW_CACHE_GLOBAL before and after unw_flush_cache.
   - PTRACE_NATIVE_COMPANION builds also name a vDSO function in the tracer
     (unw_local_addr_space) and in the child.
   - verify-ptrace-native.sh also runs the walk in copies of the program
     whose .eh_frame_hdr has an unknown version, a short count or no table
     (`eh-frame-hdr-section-scan`).
   - AArch64 companion: unw_resume continues the stopped child in its
     caller. The next stop must report the caller's PC, SP and X19, with
     both ordinary and signed (PTRACE_SIGNED_RA) return addresses.
   - Armv7 companion: unw_resume returns from the Arm leaf to the Thumb
     caller, then from there to the Arm outer frame. Each stop reports the
     right PC, SP and R4 (`arm-ptrace-instruction-set`).
   - i386 companion: the six selector offsets match Linux NT_PRSTATUS.
     XMM0-XMM7 and both halves match NT_PRXFPREG (`x86-companion-xmm`).
     After each half write, the entire XMM bank, the x87 slots and MXCSR
     are checked. FOP is seeded and all 512 FXSAVE bytes are compared after
     each unchanged ST0-ST7 write. The x87 environment and MXCSR follow
     `x86-fp-controls`, including the abridged tag word, read-only FCS and
     FDS, and kernel rejection of reserved MXCSR bits.
   - i386 on SSE2 hosts: a second child stops inside a SIGTRAP handler. Its
     XMM0 holds 0x55 bytes while the interrupted frame holds 0x88. A saved
     register write leaves the handler unchanged and installs 0xaa bytes on
     resume, verified at the next trap. Setting the interrupted carry flag
     leaves the handler's EFLAGS unchanged until resume
     (`x86-signal-eflags`).
   - x86-64 and i386 on Linux: resuming past an interrupted blocking syscall
     or rewriting the PC at a signal delivery stop cancels pending kernel
     syscall restart so execution lands at the exact requested address and
     keeps the restored accumulator register (`ptrace-syscall-restart`).
   - x86-64: resuming past a signal handler restores the interrupted RFLAGS
     through both CFI-described and fallback signal trampolines
     (`x86-64-signal-rflags`).
   - x86-64 on Linux: stopping inside a no-CFI rt_sigreturn restorer just after
     syscall still recognizes the signal trampoline and recovers the
     interrupted frame (`x86-64-restorer-syscall`).
   - x86-64 with COMPAT_EXEC: a handle opened before the child execs an
     i386 binary rejects every general register read and write, and each
     rejection preserves the entire NT_PRSTATUS bank. Skips without IA32.
   - LoongArch64 compares accessor SP and PC with NT_PRSTATUS. On a
     mismatch, PTRACE_LOONGARCH_ASSISTED walks with kernel registers.

   Optional hooks: PTRACE_BACKEND_TEST (x86_64_ptrace_accessors.c),
   PTRACE_BATCH_EXPERIMENT (ptrace_batch.c), PTRACE_PROCMAP_EXPERIMENT
   (ptrace_procmap.c) and PTRACE_REGSET_EXPERIMENT (aarch64_ptrace_cache.c). */

#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <libunwind-ptrace.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_ptrace.h"

/* The public register numbers come from the target libunwind header.
   On AArch64 the cursor IP aliases X30, but the live kernel PC is separate. */
#if defined(__aarch64__)
#define SAVED_REG UNW_AARCH64_X19
#define SAVED_REG_NAME "x19"
#define LIVE_PC UNW_AARCH64_PC
#elif defined(__arm__)
#define SAVED_REG UNW_ARM_R4
#define SAVED_REG_NAME "r4"
#define LIVE_PC UNW_ARM_R15
#define FRAME_BYTES 16 /* AAPCS32: the fixture pushes r4, r5, r7, and lr. */
#elif defined(__riscv) && __riscv_xlen == 64
#define SAVED_REG UNW_RISCV_X18
#define SAVED_REG_NAME "s2"
#define LIVE_PC UNW_RISCV_PC
#elif defined(__loongarch64)
#define SAVED_REG UNW_LOONGARCH64_R23
#define SAVED_REG_NAME "s0"
#define LIVE_PC UNW_LOONGARCH64_PC
#elif defined(__s390x__)
#define SAVED_REG UNW_S390X_R6
#define SAVED_REG_NAME "r6"
#define LIVE_PC UNW_S390X_IP
#define FRAME_BYTES 160
#define SAVED_WORD_OFFSET (160 + 48) /* Caller save area, s390x ELF ABI. */
#elif defined(__i386__)
#define SAVED_REG UNW_X86_ESI
#define SAVED_REG_NAME "esi"
#define LIVE_PC UNW_REG_IP
#define FRAME_BYTES 16 /* i386 psABI §2.2.2: align the stack before CALL. */
#elif defined(__x86_64__)
#define SAVED_REG UNW_X86_64_R12
#define SAVED_REG_NAME "r12"
#define LIVE_PC UNW_REG_IP
#endif

#ifndef SAVED_WORD_OFFSET
#define SAVED_WORD_OFFSET 0
#endif

#ifndef FRAME_BYTES
#define FRAME_BYTES (2 * sizeof(unw_word_t))
#endif

extern void ptrace_outer(void);
extern const char ptrace_first_stop[], ptrace_second_stop[];
extern const char ptrace_middle_return[], ptrace_outer_return[];

static volatile sig_atomic_t waiting_for;

static void wait_expired(int sig)
{
    (void)sig;
    /* Also clean up a child that has yet to reach its first ptrace stop. */
    if (waiting_for > 0)
        kill((pid_t)waiting_for, SIGKILL);
    static const char message[] = "Timed out waiting for the traced child\n";
    ssize_t written = write(STDERR_FILENO, message, sizeof(message) - 1);
    (void)written;
    _exit(124);
}

static int wait_for_child(pid_t child)
{
    pid_t pid;
    int status;
    waiting_for = child;
    alarm(30);
    do {
        pid = waitpid(child, &status, 0);
    } while (pid < 0 && errno == EINTR);
    alarm(0);
    waiting_for = 0;
    assert(pid == child);
    return status;
}

static void wait_for_trap(pid_t child)
{
    int status = wait_for_child(child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
}

static unw_word_t read_reg(unw_cursor_t *cursor, int reg)
{
    unw_word_t value;
    assert(unw_get_reg(cursor, reg, &value) == 0);
    return value;
}

#if defined(__loongarch64)
#include <asm/ptrace.h>
#include <elf.h>
#include <sys/uio.h>

static pid_t regset_child;

/* Linux LoongArch UAPI asm/ptrace.h: NT_PRSTATUS contains user_pt_regs.
   Keep the _UPT handle for the remaining callbacks. */
static int kernel_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value,
                      int write, void *arg)
{
    struct user_pt_regs regs;
    struct iovec io = {&regs, sizeof(regs)};
    if (write || (reg != UNW_LOONGARCH64_PC && (reg < 0 || reg >= GPR_NUM)))
        return -UNW_EBADREG;
    (void)as;
    (void)arg;
    if (ptrace(PTRACE_GETREGSET, regset_child, (void *)NT_PRSTATUS, &io) < 0 ||
        io.iov_len != sizeof(regs))
        return -UNW_EUNSPEC;
    *value = reg == UNW_LOONGARCH64_PC ? regs.csr_era : regs.regs[reg];
    return 0;
}
#endif

#ifdef PTRACE_BATCH_EXPERIMENT
#include "ptrace_batch.h"
#endif

void check_ptrace_walk(unw_addr_space_t as, void *ui, unw_cursor_t *stopped, int report)
{
    assert(unw_init_remote(stopped, as, ui) == 0);
    unw_word_t sp = read_reg(stopped, UNW_REG_SP);
    unw_word_t word;
    assert(unw_get_accessors(as)->access_mem(as, sp + SAVED_WORD_OFFSET, &word, 0, ui) == 0);
    assert(word == 0x2222);

    const struct {
        const char *name, *pc;
        unw_word_t saved;
    } frames[] = {
        {"leaf", ptrace_first_stop, 0x3333},
        {"middle", ptrace_middle_return, 0x2222},
        {"outer", ptrace_outer_return, 0x1111},
    };
    unw_cursor_t walk = *stopped;
    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); ++i) {
        if (i)
            assert(unw_step(&walk) > 0);
        unw_word_t delta = read_reg(&walk, UNW_REG_SP) - sp;
        unw_word_t saved = read_reg(&walk, SAVED_REG);
        assert(read_reg(&walk, UNW_REG_IP) == (uintptr_t)frames[i].pc);
        assert(delta == i * FRAME_BYTES && saved == frames[i].saved);
        if (report)
            printf("%s sp=+%lu %s=%#lx\n", frames[i].name, (unsigned long)delta,
                   SAVED_REG_NAME, (unsigned long)saved);
    }
}

#ifdef PTRACE_NATIVE_COMPANION
#ifdef __i386__
#include <elf.h>
#include <sys/uio.h>
#include <sys/user.h>

/* Intel SDM Vol. 2, MOVDQU, CLC and INT3. Stop inside the signal handler
   with a different XMM0 from the interrupted instruction and CF clear. */
__attribute__((target("sse2")))
static void stop_in_handler(int signo, siginfo_t *info, void *ctx)
{
    (void)signo;
    (void)info;
    (void)ctx;
    unw_fpreg_t live;
    memset(&live, 0x55, sizeof(live));
    __asm__ volatile ("movdqu %0, %%xmm0; clc; int3" :: "m"(live) : "cc", "xmm0", "memory");
    _exit(1); /* Resume should skip the handler. */
}

__attribute__((target("sse2")))
static void check_interrupted_xmm(unw_addr_space_t as)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        struct sigaction action = {.sa_sigaction = stop_in_handler, .sa_flags = SA_SIGINFO};
        sigemptyset(&action.sa_mask);
        assert(sigaction(SIGTRAP, &action, NULL) == 0);
        unw_fpreg_t saved;
        memset(&saved, 0x88, sizeof(saved));
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        __asm__ volatile ("movdqu %0, %%xmm0; clc; int3; nop; int3"
                          :: "m"(saved) : "cc", "xmm0", "memory");
        _exit(0);
    }
    wait_for_trap(child);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    assert(ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)SIGTRAP) == 0);
    wait_for_trap(child);
    void *ui = _UPT_create(child);
    assert(ui);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_step(&c) == 1 && unw_is_signal_frame(&c) > 0);
    assert(unw_step(&c) == 1);
    /* x86-signal-eflags: Intel SDM Vol. 1 §3.4.3, bit zero is CF.
       The resumed NOP preserves it up to the next stop. */
    unw_word_t flags;
    assert(unw_get_reg(&c, UNW_X86_EFLAGS, &flags) == 0 && !(flags & 1));
    assert(unw_set_reg(&c, UNW_X86_EFLAGS, flags | 1) == 0);
    assert(_UPT_access_reg(as, UNW_X86_EFLAGS, &flags, 0, ui) == 0 && !(flags & 1));
    unw_fpreg_t value, expected;
    memset(&expected, 0x88, sizeof(expected));
    assert(unw_get_fpreg(&c, UNW_X86_XMM0, &value) == 0);
    assert(!memcmp(&value, &expected, sizeof(value)));
    memset(&expected, 0xaa, sizeof(expected));
    assert(unw_set_fpreg(&c, UNW_X86_XMM0, expected) == 0);
    assert(_UPT_access_fpreg(as, UNW_X86_XMM0, &value, 0, ui) == 0);
    unw_fpreg_t live;
    memset(&live, 0x55, sizeof(live));
    assert(!memcmp(&value, &live, sizeof(value)));
    assert(unw_resume(&c) == 0);
    wait_for_trap(child);
    assert(_UPT_access_reg(as, UNW_X86_EFLAGS, &flags, 0, ui) == 0 && (flags & 1));
    assert(_UPT_access_fpreg(as, UNW_X86_XMM0, &value, 0, ui) == 0);
    assert(!memcmp(&value, &expected, sizeof(value)));
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    int status = wait_for_child(child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _UPT_destroy(ui);
}

/* x86-companion-xmm: the pin reports success without reading the XMM
   value. Compare against Linux NT_PRXFPREG independently of the accessor. */
static void check_xmm(pid_t child, unw_addr_space_t as, void *ui)
{
    /* Linux i386 user_regs_struct, NT_PRSTATUS and libunwind-x86.h. */
    struct user_regs_struct gpr;
    struct iovec gpr_io = {&gpr, sizeof(gpr)};
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &gpr_io) == 0);
    const unw_word_t segments[] = {gpr.xgs, gpr.xfs, gpr.xes, gpr.xds, gpr.xss, gpr.xcs};
    for (int i = 0; i < 6; ++i) {
        unw_word_t val;
        assert(_UPT_access_reg(as, UNW_X86_GS + i, &val, 0, ui) == 0 && val == segments[i]);
        assert(_UPT_access_reg(as, UNW_X86_GS + i, &val, 1, ui) == 0);
    }

    struct user_fpxregs_struct saved, actual;
    struct iovec io = {&saved, sizeof(saved)};
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
    assert(io.iov_len == sizeof(saved));

    /* Linux struct user_fpxregs_struct. The legacy i386 view can
       discard FOP even when writing an unchanged x87 payload. */
    struct user_fpxregs_struct baseline = saved;
    baseline.fop = 0x345;
    io.iov_base = &baseline;
    assert(ptrace(PTRACE_SETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
    assert(baseline.fop == 0x345);
    for (int i = 0; i < 8; ++i) {
        unw_fpreg_t st;
        assert(_UPT_access_fpreg(as, UNW_X86_ST0 + i, &st, 0, ui) == 0);
        assert(_UPT_access_fpreg(as, UNW_X86_ST0 + i, &st, 1, ui) == 0);
        io.iov_base = &actual;
        assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
        assert(io.iov_len == sizeof(actual) && !memcmp(&actual, &baseline, sizeof(actual)));
    }

    /* x86-fp-controls: full legacy tags, separate extended FOP. */
    struct user_fpregs_struct legacy;
    struct iovec legacy_io = {&legacy, sizeof(legacy)};
    assert(!ptrace(PTRACE_GETREGSET, child, (void *)NT_PRFPREG, &legacy_io));
    const unw_word_t controls[] = {
        legacy.cwd & 0xffff, legacy.swd & 0xffff, legacy.twd & 0xffff,
        0x345, legacy.fcs & 0xffff, legacy.fip, legacy.foo, legacy.fos & 0xffff
    };
    for (int i = 0; i < 8; ++i) {
        unw_word_t field;
        assert(!_UPT_access_reg(as, UNW_X86_FCW + i, &field, 0, ui));
        assert(field == controls[i]);
        assert(!_UPT_access_reg(as, UNW_X86_FCW + i, &field, 1, ui));
    }
    for (int i = 0; i < 2; ++i) {
        const int reg = i ? UNW_X86_FDS : UNW_X86_FCS;
        unw_word_t changed = controls[reg - UNW_X86_FCW] ^ 1;
        assert(_UPT_access_reg(as, reg, &changed, 1, ui) == -UNW_EREADONLYREG);
    }
    /* Intel SDM Vol. 2, FXSAVE. Make only physical registers 0 and
       7 nonempty and verify the resulting abridged tag. */
    unw_word_t tag = 0x3ffc;
    assert(!_UPT_access_reg(as, UNW_X86_FTW, &tag, 1, ui));
    assert(!ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io));
    assert((actual.twd & 0xff) == 0x81 && actual.fop == 0x345);
    tag = controls[UNW_X86_FTW - UNW_X86_FCW];
    assert(!_UPT_access_reg(as, UNW_X86_FTW, &tag, 1, ui));
    unw_word_t csr;
    assert(!_UPT_access_reg(as, UNW_X86_MXCSR, &csr, 0, ui) && csr == (unsigned)baseline.mxcsr);
    csr |= 1U << 31; /* Intel SDM Vol. 1 §10.2.3, reserved. */
    assert(_UPT_access_reg(as, UNW_X86_MXCSR, &csr, 1, ui) == -UNW_EBADREG);
    assert(!ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io));
    assert(!memcmp(&actual, &baseline, sizeof(actual)));
    csr = baseline.mxcsr ^ (1U << 13);
    assert(!_UPT_access_reg(as, UNW_X86_MXCSR, &csr, 1, ui));
    assert(!ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io));
    assert((unsigned)actual.mxcsr == csr);
    csr = baseline.mxcsr;
    assert(!_UPT_access_reg(as, UNW_X86_MXCSR, &csr, 1, ui));

    unw_fpreg_t expected[8], value;
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 16; ++j)
            expected[i].val128.b[j] = 16 * i + j;
        assert(_UPT_access_fpreg(as, UNW_X86_XMM0 + i, &expected[i], 1, ui) == 0);
    }
    io.iov_base = &actual;
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
    assert(io.iov_len == sizeof(actual));
    assert(memcmp(actual.xmm_space, expected, sizeof(expected)) == 0);

    for (int i = 0; i < 8; ++i) {
        assert(_UPT_access_fpreg(as, UNW_X86_XMM0 + i, &value, 0, ui) == 0);
        assert(memcmp(&value, &expected[i], sizeof(value)) == 0);
        for (int half = 0; half < 2; ++half) {
            int reg = UNW_X86_XMM0_lo + 2 * i + half;
            unsigned char *bytes = expected[i].val128.b + 8 * half;
            unw_fpreg_t part = {.val128 = {{0}}};
            memcpy(&part, bytes, 8);
            memset(&value, 0xff, sizeof(value));
            assert(_UPT_access_fpreg(as, reg, &value, 0, ui) == 0);
            assert(memcmp(&value, &part, sizeof(value)) == 0);

            /* Poison the unused input bytes to expose over-wide writes. */
            memset(&value, 0xff, sizeof(value));
            memset(&value, 0x80 + 2 * i + half, 8);
            assert(_UPT_access_fpreg(as, reg, &value, 1, ui) == 0);
            memcpy(bytes, &value, 8);
            assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
            assert(io.iov_len == sizeof(actual));
            assert(memcmp(actual.xmm_space, expected, sizeof(expected)) == 0);
            assert(memcmp(actual.st_space, saved.st_space, sizeof(saved.st_space)) == 0);
            assert(actual.mxcsr == saved.mxcsr);
        }
    }
    io.iov_base = &saved;
    assert(ptrace(PTRACE_SETREGSET, child, (void *)NT_PRXFPREG, &io) == 0);
}
#endif

static void check_native_registers(unw_addr_space_t as, void *ui)
{
    unw_word_t original, written, actual;
    assert(_UPT_access_reg(as, SAVED_REG, &original, 0, ui) == 0);
    written = original ^ 1;
    assert(_UPT_access_reg(as, SAVED_REG, &written, 1, ui) == 0);
    assert(_UPT_access_reg(as, SAVED_REG, &actual, 0, ui) == 0 && actual == written);
    assert(_UPT_access_reg(as, SAVED_REG, &original, 1, ui) == 0);
    assert(_UPT_access_reg(as, -1, &actual, 0, ui) == -UNW_EBADREG);
#if defined(__riscv) && __riscv_xlen == 64
    actual = 0xdeadbeef;
    assert(_UPT_access_reg(as, UNW_RISCV_X0, &actual, 0, ui) == 0 && actual == 0);
    assert(_UPT_access_reg(as, UNW_RISCV_X0, &written, 1, ui) == -UNW_EREADONLYREG);
#endif
#if defined(__aarch64__)
    const int fp = UNW_AARCH64_V0;
#elif defined(__arm__)
    const int fp = UNW_ARM_D0;
#elif defined(__riscv)
    const int fp = UNW_RISCV_F0;
#elif defined(__s390x__)
    const int fp = UNW_S390X_F0;
#elif defined(__i386__)
    const int fp = UNW_X86_ST0;
#endif
#if defined(__aarch64__) || defined(__arm__) || defined(__riscv) || defined(__s390x__) || defined(__i386__)
    unw_fpreg_t saved, changed, result;
    assert(_UPT_access_fpreg(as, fp, &saved, 0, ui) == 0);
    memcpy(&changed, &saved, sizeof(saved));
    ((unsigned char *)&changed)[0] ^= 1;
    assert(_UPT_access_fpreg(as, fp, &changed, 1, ui) == 0);
    assert(_UPT_access_fpreg(as, fp, &result, 0, ui) == 0);
    assert(memcmp(&changed, &result, sizeof(result)) == 0);
    assert(_UPT_access_fpreg(as, fp, &saved, 1, ui) == 0);
#else
    /* The staged x86-64 and LoongArch64 headers expose only integer slots. */
    unw_fpreg_t value = 0;
    assert(_UPT_access_fpreg(as, SAVED_REG, &value, 0, ui) == -UNW_EBADREG);
    assert(_UPT_access_fpreg(as, SAVED_REG, &value, 1, ui) == -UNW_EBADREG);
#endif
}
#endif

#ifdef PTRACE_NATIVE_COMPANION
#include <link.h>

#include "vdso.h"

/* The forked child has the vDSO at the same address. Name its first function
   in both processes. No file backs it, so its image comes from memory. */
static void check_vdso_name(unw_addr_space_t as, void *ui)
{
    const char *base = (const char *)vdso_base();
    if (!base) {
        puts("SKIP: no vDSO");
        return;
    }
    const ElfW(Ehdr) *ehdr = (const void *)base;
    const ElfW(Phdr) *phdr = (const void *)(base + ehdr->e_phoff);
    while (phdr->p_type != PT_LOAD)
        phdr++;
    const char *bias = base + phdr->p_offset - phdr->p_vaddr;
    const ElfW(Shdr) *sections = (const void *)(base + ehdr->e_shoff), *dynsym = sections;
    while (dynsym->sh_type != SHT_DYNSYM)
        dynsym++;
    const ElfW(Sym) *symbols = (const void *)(base + dynsym->sh_offset), *function = symbols;
    while ((function->st_info & 15) != STT_FUNC || !function->st_shndx)
        function++;
    unw_word_t ip = (uintptr_t)(bias + function->st_value) + 2, offset;
    char local[64], remote[64];
    assert(unw_get_proc_name_by_ip(unw_local_addr_space, ip, local, sizeof(local), &offset, NULL) == 0 && offset == 2);
    assert(unw_get_proc_name_by_ip(as, ip, remote, sizeof(remote), &offset, ui) == 0 && offset == 2);
    assert(strcmp(local, remote) == 0);
    /* Several exported names can share the address. */
    const char *names = base + sections[dynsym->sh_link].sh_offset;
    const ElfW(Sym) *end = symbols + dynsym->sh_size / sizeof(*symbols);
    while (symbols < end && (symbols->st_value != function->st_value || strcmp(names + symbols->st_name, local)))
        symbols++;
    assert(symbols < end);
}
#endif

#if defined(PTRACE_NATIVE_COMPANION) && defined(__arm__)
/* The caller uses the other instruction set. It stops at this address only if
   resume also switches CPSR.T. Else the child dies or runs into another trap.
   FreeBSD cannot switch it, so there the target is the caller's caller. */
#ifdef __FreeBSD__
enum { RESUME_DEPTH = 2 };
#else
enum { RESUME_DEPTH = 1 };
#endif
static void check_resume_to_caller(unw_addr_space_t as, void *ui, pid_t child, const char *stop, unw_word_t saved)
{
    unw_accessors_t *access = unw_get_accessors(as);
    unw_cursor_t cursor;
    unw_word_t word;
    assert(unw_init_remote(&cursor, as, ui) == 0);
    unw_word_t sp = read_reg(&cursor, UNW_REG_SP);
    for (int i = 0; i < RESUME_DEPTH; i++)
        assert(unw_step(&cursor) == 1);
    assert(unw_resume(&cursor) == 0);
    wait_for_trap(child);
    assert(access->access_reg(as, LIVE_PC, &word, 0, ui) == 0 && word == (uintptr_t)stop);
    assert(access->access_reg(as, UNW_REG_SP, &word, 0, ui) == 0 && word == sp + RESUME_DEPTH * FRAME_BYTES);
    assert(access->access_reg(as, SAVED_REG, &word, 0, ui) == 0 && word == saved);
}
#endif

#if defined(PTRACE_NATIVE_COMPANION) && !defined(__FreeBSD__) && \
    (defined(__x86_64__) || defined(__i386__))
#include <elf.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <time.h>

#ifdef __x86_64__
#define ACCUM_REG UNW_X86_64_RAX
#define ACCUM_FIELD(r) ((r).rax)
#define ORIG_ACCUM_FIELD(r) ((r).orig_rax)
#define IP_FIELD(r) ((r).rip)
#else
#define ACCUM_REG UNW_X86_EAX
#define ACCUM_FIELD(r) ((r).eax)
#define ORIG_ACCUM_FIELD(r) ((r).orig_eax)
#define IP_FIELD(r) ((r).eip)
#endif

extern const char ptrace_restart_target[];
__asm__(".pushsection .text, \"ax\", @progbits\n"
        ".p2align 4\n"
        "int3\n"
        "int3\n"
        "ptrace_restart_target:\n"
        "int3\n"
        "int3\n"
        ".popsection\n");

__attribute__((noinline, used))
static long blocked_read(int fd)
{
    char b;
    long r;
#ifdef __x86_64__
    __asm__ volatile ("syscall"
                      : "=a"(r)
                      : "0"(SYS_read), "D"((long)fd), "S"(&b), "d"(1L)
                      : "rcx", "r11", "memory");
#else
    __asm__ volatile ("int $0x80"
                      : "=a"(r)
                      : "0"(SYS_read), "b"(fd), "c"(&b), "d"(1)
                      : "memory");
#endif
    return r;
}

__attribute__((noinline))
static void syscall_caller(int fd)
{
#ifdef __x86_64__
    __asm__ volatile ("call *%1\n\t"
                      "int3\n\t"
                      "int3\n\t"
                      :: "D"(fd), "r"(blocked_read)
                      : "memory");
#else
    __asm__ volatile ("push %0\n\t"
                      "call *%1\n\t"
                      "int3\n\t"
                      "int3\n\t"
                      :: "a"(fd), "d"(blocked_read)
                      : "memory");
#endif
    _exit(2);
}

static void noop_signal(int sig)
{
    (void)sig;
}

static void wait_until_sleeping(pid_t child)
{
    char path[64], buf[512];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)child);
    struct timespec delay = {.tv_sec = 0, .tv_nsec = 1000000};
    for (int attempt = 0; attempt < 2000; ++attempt) {
        FILE *f = fopen(path, "r");
        if (f) {
            size_t n = fread(buf, 1, sizeof(buf) - 1, f);
            fclose(f);
            buf[n] = '\0';
            char *end = strrchr(buf, ')');
            if (end && end[1] == ' ' && end[2] == 'S')
                return;
        }
        nanosleep(&delay, NULL);
    }
    assert(0 && "child did not enter sleeping syscall state");
}

/* ptrace-syscall-restart: verify unw_resume cancels pending Linux syscall
   restart both when stepping out of a blocked syscall and when rewriting
   the PC at a signal delivery stop interrupting read(). */
static void check_syscall_resume(unw_addr_space_t as)
{
    /* Case 1: attach to a child blocked in read(), step to caller, resume. */
    int fds[2], ready[2];
    assert(pipe(fds) == 0 && pipe(ready) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(fds[1]);
        close(ready[0]);
        char byte = 1;
        assert(write(ready[1], &byte, 1) == 1);
        close(ready[1]);
        syscall_caller(fds[0]);
        _exit(3);
    }
    close(fds[0]);
    close(ready[1]);
    char byte = 0;
    assert(read(ready[0], &byte, 1) == 1);
    close(ready[0]);
    wait_until_sleeping(child);
    assert(ptrace(PTRACE_ATTACH, child, NULL, NULL) == 0);
    int status = wait_for_child(child);
    assert(WIFSTOPPED(status));
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    struct user_regs_struct regs;
    struct iovec io = {&regs, sizeof(regs)};
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert(io.iov_len == sizeof(regs));
    assert((long)ORIG_ACCUM_FIELD(regs) == SYS_read &&
           ((long)ACCUM_FIELD(regs) == -512 || (long)ACCUM_FIELD(regs) == -514));
    void *ui = _UPT_create(child);
    assert(ui);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_step(&c) == 1);
    unw_word_t caller_ip = read_reg(&c, UNW_REG_IP);
    const unw_word_t sentinel = 0x12345678UL;
    assert(unw_set_reg(&c, ACCUM_REG, sentinel) == 0);
    assert(unw_resume(&c) == 0);
    wait_for_trap(child);
    io.iov_len = sizeof(regs);
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert((unw_word_t)IP_FIELD(regs) == caller_ip + 1);
    assert((unw_word_t)ACCUM_FIELD(regs) == sentinel);
    _UPT_destroy(ui);
    assert(kill(child, SIGKILL) == 0);
    assert(WIFSIGNALED(wait_for_child(child)));
    close(fds[1]);

    /* Case 2: rewrite PC at a SIGUSR1 delivery stop interrupting read().
       Loop past libc syscalls after raise(SIGSTOP) (musl unblocks signals
       with rt_sigprocmask before returning to the caller). */
    assert(pipe(fds) == 0);
    child = fork();
    assert(child >= 0);
    if (!child) {
        close(fds[1]);
        struct sigaction action = {.sa_handler = noop_signal};
        sigemptyset(&action.sa_mask);
        assert(sigaction(SIGUSR1, &action, NULL) == 0);
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        raise(SIGSTOP);
        blocked_read(fds[0]);
        _exit(3);
    }
    close(fds[0]);
    status = wait_for_child(child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    for (;;) {
        assert(ptrace(PTRACE_SYSCALL, child, NULL, NULL) == 0);
        status = wait_for_child(child);
        assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
        io.iov_len = sizeof(regs);
        assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
        if ((long)ORIG_ACCUM_FIELD(regs) == SYS_read)
            break;
    }
    assert(kill(child, SIGUSR1) == 0);
    assert(ptrace(PTRACE_CONT, child, NULL, NULL) == 0);
    status = wait_for_child(child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGUSR1);
    io.iov_len = sizeof(regs);
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert((long)ORIG_ACCUM_FIELD(regs) >= 0 &&
           ((long)ACCUM_FIELD(regs) == -514 || (long)ACCUM_FIELD(regs) == -512));
    ui = _UPT_create(child);
    assert(ui);
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_set_reg(&c, UNW_REG_IP, (uintptr_t)ptrace_restart_target) == 0);
    const unw_word_t sentinel2 = 0x2468ace0UL;
    assert(unw_set_reg(&c, ACCUM_REG, sentinel2) == 0);
    assert(unw_resume(&c) == 0);
    wait_for_trap(child);
    io.iov_len = sizeof(regs);
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert((unw_word_t)IP_FIELD(regs) == (uintptr_t)ptrace_restart_target + 1);
    assert((unw_word_t)ACCUM_FIELD(regs) == sentinel2);
    _UPT_destroy(ui);
    assert(kill(child, SIGKILL) == 0);
    assert(WIFSIGNALED(wait_for_child(child)));
    close(fds[1]);
    puts("PASS: cancelled pending Linux syscall restart on PC change");
}
#endif

#if defined(PTRACE_NATIVE_COMPANION) && defined(__x86_64__)
/* x86-64-signal-rflags: Intel SDM Vol. 1 §3.4.3, bit zero is CF. Stop inside
   the signal handler with CF clear while the interrupted code had CF set. */
static void stop_in_x64_handler(int sig)
{
    (void)sig;
    __asm__ volatile ("clc; int3" ::: "cc");
    _exit(1); /* Resume should skip the handler. */
}

#ifndef __FreeBSD__
extern char x64_raw_restorer[];
extern char x64_after_raw_restorer[];
__asm__(".pushsection .text, \"ax\", @progbits\n"
        ".p2align 4\n"
        "x64_raw_restorer:\n"
        "mov $15, %rax\n"
        "syscall\n"
        ".globl x64_after_raw_restorer\n"
        ".type x64_after_raw_restorer, @function\n"
        "x64_after_raw_restorer:\n"
        "int3\n"
        "ret\n"
        ".size x64_after_raw_restorer, .-x64_after_raw_restorer\n"
        ".popsection\n");

struct x64_kernel_sigaction {
    void (*handler)(int);
    unsigned long flags;
    void *restorer;
    unsigned long mask;
};
#endif

extern void x64_s_frame_trap(void);
extern void x64_std_interrupted(void);
__asm__(".pushsection .text, \"ax\", @progbits\n"
        ".p2align 4\n"
        ".globl x64_s_frame_trap\n"
        ".type x64_s_frame_trap, @function\n"
        "x64_s_frame_trap:\n"
        ".cfi_startproc\n"
        ".cfi_signal_frame\n"
        "int3\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size x64_s_frame_trap, .-x64_s_frame_trap\n"
        ".p2align 4\n"
        ".globl x64_std_interrupted\n"
        ".type x64_std_interrupted, @function\n"
        "x64_std_interrupted:\n"
        ".cfi_startproc\n"
        "std\n"
        "int3\n"
        "cld\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size x64_std_interrupted, .-x64_std_interrupted\n"
        ".popsection\n");

static void check_interrupted_rflags_mode(unw_addr_space_t as, int raw_restorer)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        if (!raw_restorer) {
            struct sigaction action = {.sa_handler = stop_in_x64_handler};
            sigemptyset(&action.sa_mask);
            assert(sigaction(SIGTRAP, &action, NULL) == 0);
        } else {
#ifndef __FreeBSD__
            /* Linux SA_RESTORER = 0x04000000; no CFI on x64_raw_restorer. */
            struct x64_kernel_sigaction ksa = {
                .handler = stop_in_x64_handler,
                .flags = 0x04000000UL,
                .restorer = x64_raw_restorer,
                .mask = 0,
            };
            assert(syscall(SYS_rt_sigaction, SIGTRAP, &ksa, NULL, 8) == 0);
#else
            _exit(0);
#endif
        }
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        unsigned char cf = 0;
        __asm__ volatile ("stc; int3; setc %0; int3" : "=r"(cf) :: "cc");
        _exit(cf == 1 ? 0 : 4);
    }
    wait_for_trap(child);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    assert(ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)SIGTRAP) == 0);
    wait_for_trap(child);
    void *ui = _UPT_create(child);
    assert(ui);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_step(&c) == 1);
#ifdef __FreeBSD__
    /* With -pthread, up to two libthr frames call the signal handler. */
    for (int i = 0; i < 2 && unw_is_signal_frame(&c) == 0; ++i)
        assert(unw_step(&c) == 1);
#endif
    assert(unw_is_signal_frame(&c) > 0);
    assert(unw_step(&c) == 1 && unw_is_signal_frame(&c) > 0);
    assert(unw_resume(&c) == 0);
    wait_for_trap(child);
#ifndef __FreeBSD__
    struct user_regs_struct regs;
    struct iovec io = {&regs, sizeof(regs)};
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert(io.iov_len == sizeof(regs) && (regs.eflags & 1) == 1);
#endif
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    int status = wait_for_child(child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _UPT_destroy(ui);
}

__attribute__((noinline, used))
static unsigned long call_std_interrupted(void)
{
    unsigned long flags = 0;
    x64_std_interrupted();
    __asm__ volatile ("pushfq; pop %0; cld; int3" : "=r"(flags) :: "cc");
    return flags;
}

static void check_non_trampoline_s_frame_rflags(unw_addr_space_t as)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        unsigned long flags = 0;
        unsigned long fill_count = 32;
        void *fill_ptr;
        __asm__ volatile ("sub $256, %%rsp\n"
                          "mov %%rsp, %%rdi\n"
                          "mov $-1, %%rax\n"
                          "cld\n"
                          "rep stosq\n"
                          "call x64_s_frame_trap\n"
                          "pushfq\n"
                          "pop %0\n"
                          "cld\n"
                          "add $256, %%rsp\n"
                          "int3\n"
                          : "=r"(flags), "=D"(fill_ptr), "+c"(fill_count)
                          :
                          : "rax", "r11", "cc", "memory");
        _exit((flags & 0x500) == 0 ? 0 : 5);
    }
    wait_for_trap(child);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    void *ui = _UPT_create(child);
    assert(ui);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_step(&c) == 1);
    assert(unw_resume(&c) == 0);
    wait_for_trap(child);
#ifndef __FreeBSD__
    struct user_regs_struct regs;
    struct iovec io = {&regs, sizeof(regs)};
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert(io.iov_len == sizeof(regs) && (regs.eflags & 0x500) == 0);
#endif
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    int status = wait_for_child(child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _UPT_destroy(ui);
}

static void check_caller_resume_clears_df(unw_addr_space_t as)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        struct sigaction action = {.sa_handler = stop_in_x64_handler};
        sigemptyset(&action.sa_mask);
        assert(sigaction(SIGTRAP, &action, NULL) == 0);
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        unsigned long flags = call_std_interrupted();
        _exit((flags & 0x400) == 0 ? 0 : 6);
    }
    wait_for_trap(child);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    assert(ptrace(PTRACE_CONT, child, NULL, (void *)(uintptr_t)SIGTRAP) == 0);
    wait_for_trap(child);
    void *ui = _UPT_create(child);
    assert(ui);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_step(&c) == 1);
#ifdef __FreeBSD__
    for (int i = 0; i < 2 && unw_is_signal_frame(&c) == 0; ++i)
        assert(unw_step(&c) == 1);
#endif
    assert(unw_is_signal_frame(&c) > 0);
    assert(unw_step(&c) == 1 && unw_is_signal_frame(&c) > 0);
    assert(unw_step(&c) == 1 && unw_is_signal_frame(&c) == 0);
    assert(unw_resume(&c) == 0);
    wait_for_trap(child);
#ifndef __FreeBSD__
    struct user_regs_struct regs;
    struct iovec io = {&regs, sizeof(regs)};
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert(io.iov_len == sizeof(regs) && (regs.eflags & 0x400) == 0);
#endif
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    int status = wait_for_child(child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _UPT_destroy(ui);
}

static void check_interrupted_rflags(unw_addr_space_t as)
{
    check_interrupted_rflags_mode(as, 0);
#ifndef __FreeBSD__
    check_interrupted_rflags_mode(as, 1);
#endif
    check_non_trampoline_s_frame_rflags(as);
    check_caller_resume_clears_df(as);
    puts("PASS: restored x86-64 RFLAGS on remote signal resume");
}
#endif

#if defined(PTRACE_NATIVE_COMPANION) && defined(__x86_64__) && !defined(__FreeBSD__)
/* x86-64-restorer-syscall: stop at rt_sigreturn syscall entry (saved RIP just
   after syscall) inside a restorer with no CFI and verify the walk recovers
   the interrupted frame. */
__attribute__((noinline, used))
static void ptrace_sigreturn_interrupted(void)
{
    long pid = getpid(), ret;
    __asm__ volatile ("syscall"
                      : "=a"(ret)
                      : "0"(SYS_tgkill), "D"(pid), "S"(pid), "d"((long)SIGUSR1)
                      : "rcx", "r11", "memory");
    (void)ret;
}

__attribute__((noinline, used))
static void ptrace_after_restorer_caller(void)
{
    ((void (*)(void))x64_after_raw_restorer)();
    __asm__ volatile ("nop" ::: "memory");
}

static void check_rt_sigreturn_stop(unw_addr_space_t as)
{
    assert((uintptr_t)x64_after_raw_restorer == (uintptr_t)x64_raw_restorer + 9);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        struct x64_kernel_sigaction ksa = {
            .handler = noop_signal,
            .flags = 0x04000000UL,
            .restorer = x64_raw_restorer,
            .mask = 0,
        };
        assert(syscall(SYS_rt_sigaction, SIGUSR1, &ksa, NULL, 8) == 0);
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        raise(SIGSTOP);
        ptrace_sigreturn_interrupted();
        _exit(0);
    }
    int status = wait_for_child(child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    int sig = 0;
    struct user_regs_struct regs;
    struct iovec io = {&regs, sizeof(regs)};
    for (;;) {
        assert(ptrace(PTRACE_SYSCALL, child, NULL, (void *)(uintptr_t)sig) == 0);
        sig = 0;
        status = wait_for_child(child);
        assert(WIFSTOPPED(status));
        if (WSTOPSIG(status) == SIGUSR1) {
            sig = SIGUSR1;
            continue;
        }
        io.iov_len = sizeof(regs);
        assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
        if (regs.orig_rax == SYS_rt_sigreturn)
            break;
    }
    assert(regs.rip == (uintptr_t)x64_raw_restorer + 9);
    void *ui = _UPT_create(child);
    assert(ui);
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_is_signal_frame(&c) == 1);
    assert(unw_step(&c) == 1);
    assert(unw_is_signal_frame(&c) == 1);
    char name[128] = {0};
    unw_word_t off = 0;
    assert(unw_get_proc_name(&c, name, sizeof(name), &off) == 0);
    assert(strcmp(name, "ptrace_sigreturn_interrupted") == 0);
    _UPT_destroy(ui);
    assert(kill(child, SIGKILL) == 0);
    assert(WIFSIGNALED(wait_for_child(child)));

    /* Code placed immediately after rt_sigreturn without padding or CFI
       (such as musl's sigsetjmp) must still unwind through its callers. */
    child = fork();
    assert(child >= 0);
    if (!child) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        ptrace_after_restorer_caller();
        _exit(0);
    }
    wait_for_trap(child);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    io.iov_len = sizeof(regs);
    assert(ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert(regs.rip == (uintptr_t)x64_after_raw_restorer + 1);
    unsigned long long saved_rip = regs.rip;
    regs.rip = (uintptr_t)x64_after_raw_restorer;
    io.iov_len = sizeof(regs);
    assert(ptrace(PTRACE_SETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    ui = _UPT_create(child);
    assert(ui);
    assert(unw_init_remote(&c, as, ui) == 0);
    assert(unw_is_signal_frame(&c) == 0);
    assert(unw_step(&c) == 1);
    memset(name, 0, sizeof(name));
    off = 0;
    assert(unw_get_proc_name(&c, name, sizeof(name), &off) == 0);
    assert(strcmp(name, "ptrace_after_restorer_caller") == 0);
    assert(unw_step(&c) == 1);
    _UPT_destroy(ui);
    regs.rip = saved_rip;
    io.iov_len = sizeof(regs);
    assert(ptrace(PTRACE_SETREGSET, child, (void *)NT_PRSTATUS, &io) == 0);
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    status = wait_for_child(child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("PASS: recovered interrupted frame from rt_sigreturn syscall stop");
}
#endif

#if defined(COMPAT_EXEC) && defined(PTRACE_NATIVE_COMPANION)
#include <elf.h>
#include <sys/uio.h>

/* PTRACE_GETREGSET reports the current tracee ABI, even on a handle
   that was opened before the process executed a different ELF class. */
static void check_compat_exec(unw_addr_space_t as)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        raise(SIGTRAP);
        execl(COMPAT_EXEC, COMPAT_EXEC, (char *)NULL);
        _exit(errno == ENOEXEC ? 77 : 1);
    }
    wait_for_trap(pid);
    void *ui = _UPT_create(pid);
    unw_word_t word;
    assert(ui && !_UPT_access_reg(as, UNW_X86_64_R15, &word, 0, ui));
    assert(!ptrace(PTRACE_CONT, pid, NULL, NULL));
    int status = wait_for_child(pid);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
        puts("SKIP: kernel does not execute i386 binaries");
        _UPT_destroy(ui);
        return;
    }
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
    /* Linux asm/ptrace-abi.h, i386 user_regs_struct. */
    unsigned char before[216], after[216];
    struct iovec io = {before, sizeof(before)};
    assert(!ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &io));
    assert(io.iov_len == 68);
    for (int reg = UNW_X86_64_RAX; reg <= UNW_X86_64_RIP; ++reg) {
        word = ~0UL;
        assert(_UPT_access_reg(as, reg, &word, 0, ui) == -UNW_EBADREG);
        assert(_UPT_access_reg(as, reg, &word, 1, ui) == -UNW_EBADREG);
        io = (struct iovec){after, sizeof(after)};
        assert(!ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &io));
        assert(io.iov_len == 68 && !memcmp(before, after, io.iov_len));
    }
    _UPT_destroy(ui);
    assert(!kill(pid, SIGKILL));
    assert(WIFSIGNALED(wait_for_child(pid)));
    puts("PASS: rejected incompatible i386 register access after exec");
}
#endif

int main(void)
{
#ifdef PTRACE_BATCH_EXPERIMENT
    prepare_ptrace_pages();
#endif
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
#ifdef PTRACE_BATCH_EXPERIMENT
        unmap_ptrace_guard();
#endif
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("PTRACE_TRACEME");
            _exit(1);
        }
        ptrace_outer();
        _exit(0);
    }

    struct sigaction action = {.sa_handler = wait_expired};
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGALRM, &action, NULL) == 0);
    wait_for_trap(child);
    assert(ptrace(PTRACE_SETOPTIONS, child, NULL, (void *)(uintptr_t)PTRACE_O_EXITKILL) == 0);
    unw_accessors_t accessors = _UPT_accessors;
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    assert(unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
    void *ui = _UPT_create(child);
    assert(ui);

#if defined(__loongarch64)
    regset_child = child;
    unw_word_t kernel_sp, pinned_sp;
    assert(kernel_reg(as, UNW_REG_SP, &kernel_sp, 0, ui) == 0);
    assert(_UPT_access_reg(as, UNW_REG_SP, &pinned_sp, 0, ui) == 0);
    unw_word_t kernel_pc, live_pc;
    assert(kernel_reg(as, LIVE_PC, &kernel_pc, 0, ui) == 0 && kernel_pc == (uintptr_t)ptrace_first_stop);
    int pc_rc = _UPT_access_reg(as, LIVE_PC, &live_pc, 0, ui);
    if (pinned_sp != kernel_sp || pc_rc < 0 || live_pc != kernel_pc) {
        fprintf(stderr, "LoongArch SP: accessor=%#lx kernel=%#lx; PC: rc=%d accessor=%#lx kernel=%#lx\n",
                (unsigned long)pinned_sp, (unsigned long)kernel_sp, pc_rc,
                pc_rc < 0 ? 0UL : (unsigned long)live_pc, (unsigned long)kernel_pc);
#ifndef PTRACE_LOONGARCH_ASSISTED
        return 1;
#else
        unw_word_t probe;
        int rc = _UPT_access_mem(as, pinned_sp, &probe, 0, ui);
        printf("pinned SP=%#lx, kernel SP=%#lx, pinned stack read=%d\n",
               (unsigned long)pinned_sp, (unsigned long)kernel_sp, rc);
        unw_destroy_addr_space(as);
        accessors.access_reg = kernel_reg;
        as = unw_create_addr_space(&accessors, 0);
        assert(as && unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
        puts("ASSISTED: walking with Linux NT_PRSTATUS register access");
#endif
    }
#endif
    unw_cursor_t stopped;
    check_ptrace_walk(as, ui, &stopped, 1);
#ifdef PTRACE_NATIVE_COMPANION
    check_native_registers(as, ui);
    check_vdso_name(as, ui);
#ifdef __i386__
    check_xmm(child, as, ui);
#endif
#ifdef __arm__
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);
    check_ptrace_walk(as, ui, &stopped, 0);
    unw_flush_cache(as, 0, 0);
    check_ptrace_walk(as, ui, &stopped, 0);
#endif
#endif
#ifdef PTRACE_BATCH_EXPERIMENT
    compare_ptrace_reads(child);
#endif
#ifdef PTRACE_BACKEND_TEST
    extern void check_ptrace_accessors(unw_addr_space_t, void *, pid_t);
    check_ptrace_accessors(as, ui, child);
#endif
#ifdef PTRACE_PROCMAP_EXPERIMENT
    extern int compare_procmaps(pid_t);
    int comparison_status = compare_procmaps(child);
#endif
#ifdef PTRACE_REGSET_EXPERIMENT
    extern void compare_regsets(pid_t);
    compare_regsets(child);
#endif
    unw_word_t word;
#if defined(PTRACE_NATIVE_COMPANION) && defined(__aarch64__)
    /* Skip the second trap in the leaf. The middle frame traps before
       its epilogue so the kernel can report the installed registers. */
    extern const char ptrace_resumed_stop[];
    unw_word_t sp = read_reg(&stopped, UNW_REG_SP);
    assert(unw_step(&stopped) == 1);
    assert(unw_resume(&stopped) == 0);
    wait_for_trap(child);
    assert(accessors.access_reg(as, LIVE_PC, &word, 0, ui) == 0);
    assert(word == (uintptr_t)ptrace_resumed_stop);
    assert(accessors.access_reg(as, UNW_REG_SP, &word, 0, ui) == 0);
    assert(word == sp + FRAME_BYTES);
    assert(accessors.access_reg(as, SAVED_REG, &word, 0, ui) == 0 && word == 0x2222);
#else
    /* libunwind-ptrace(3): the resume accessor continues the stopped thread. */
    assert(_UPT_resume(as, &stopped, ui) == 0);
    wait_for_trap(child);
    assert(accessors.access_reg(as, LIVE_PC, &word, 0, ui) == 0);
    assert(word == (uintptr_t)ptrace_second_stop);
#endif
#if defined(PTRACE_NATIVE_COMPANION) && defined(__arm__)
    extern const char ptrace_resumed_stop[], ptrace_outer_resumed_stop[];
#ifdef __FreeBSD__
    /* arm-ptrace-instruction-set: the stopped code is Arm code. */
    assert(accessors.access_reg(as, LIVE_PC, &word, 0, ui) == 0);
    unw_word_t thumb = (uintptr_t)ptrace_middle_return;
    assert(accessors.access_reg(as, LIVE_PC, &thumb, 1, ui) == 0);
    for (int i = 0; i < 2; i++)
        assert(_UPT_resume(as, &stopped, ui) == -UNW_EBADREG);
    assert(accessors.access_reg(as, LIVE_PC, &word, 1, ui) == 0);
    (void)ptrace_resumed_stop;
#else
    check_resume_to_caller(as, ui, child, ptrace_resumed_stop, 0x2222);
#endif
    check_resume_to_caller(as, ui, child, ptrace_outer_resumed_stop, 0x1111);
#endif
    assert(ptrace(PTRACE_DETACH, child, NULL, NULL) == 0);
    int status = wait_for_child(child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(_UPT_resume(as, &stopped, ui) == -1);
    _UPT_destroy(ui);
#if defined(PTRACE_NATIVE_COMPANION) && defined(__i386__)
    if (__builtin_cpu_supports("sse2"))
        check_interrupted_xmm(as);
#endif
#if defined(PTRACE_NATIVE_COMPANION) && defined(__x86_64__)
    check_interrupted_rflags(as);
#ifndef __FreeBSD__
    check_rt_sigreturn_stop(as);
#endif
#endif
#if defined(PTRACE_NATIVE_COMPANION) && !defined(__FreeBSD__) && \
    (defined(__x86_64__) || defined(__i386__))
    check_syscall_resume(as);
#endif
#if defined(COMPAT_EXEC) && defined(PTRACE_NATIVE_COMPANION)
    check_compat_exec(as);
#endif
    unw_destroy_addr_space(as);
    puts("PASS: resumed to the second SIGTRAP stop, detached, and reaped child");
#ifdef PTRACE_PROCMAP_EXPERIMENT
    return comparison_status;
#else
    return 0;
#endif
}
