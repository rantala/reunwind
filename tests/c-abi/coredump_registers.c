/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Build either the crashing program or its reader. The executable writes
   its own return labels and the kernel's interrupted PC/SP to an oracle.
   run-coredump-native.sh also reads a core of a copy whose .eh_frame_hdr
   has an unknown version. */
#define _GNU_SOURCE
/* The kernel writes 32-bit times on 32-bit targets, but struct elf_prstatus of glibc follows
   _TIME_BITS, which is 64 by default in the armhf compiler of Ubuntu 24.04. */
#undef _TIME_BITS
#include "coredump_sparse.h"
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ucontext.h>
#include <sys/syscall.h>
#include <unistd.h>

struct oracle {
    uintptr_t labels[3], interrupted_pc, interrupted_sp, entry_start, entry_end, sparse_probe;
    unsigned int signed_frames;
};

#ifdef CORE_CAPTURE
extern const char ptrace_first_stop[], ptrace_middle_return[], ptrace_outer_return[];
extern void ptrace_outer(void);
static int fd;
static struct oracle expected;

static void crash(int sig, siginfo_t *info, void *arg)
{
    (void)sig;
    (void)info;
    if (arg) {
        const mcontext_t *m = &((ucontext_t *)arg)->uc_mcontext;
        /* GNU/Linux sys/ucontext.h register layout for the native target. */
#if defined(__x86_64__)
        expected.interrupted_pc = m->gregs[REG_RIP];
        expected.interrupted_sp = m->gregs[REG_RSP];
#elif defined(__i386__)
        expected.interrupted_pc = m->gregs[REG_EIP];
        expected.interrupted_sp = m->gregs[REG_ESP];
#elif defined(__aarch64__)
        expected.interrupted_pc = m->pc;
        expected.interrupted_sp = m->sp;
#elif defined(__arm__)
        expected.interrupted_pc = m->arm_pc;
        expected.interrupted_sp = m->arm_sp;
#elif defined(__riscv)
        expected.interrupted_pc = m->__gregs[REG_PC];
        expected.interrupted_sp = m->__gregs[REG_SP];
#elif defined(__s390x__)
        expected.interrupted_pc = m->psw.addr;
        expected.interrupted_sp = m->gregs[15];
#elif defined(__loongarch64)
        expected.interrupted_pc = m->__pc;
        expected.interrupted_sp = m->__gregs[3];
#endif
    }
    assert(write(fd, &expected, sizeof(expected)) == sizeof(expected));
    ptrace_outer();
    _exit(1);
}

extern const char __start_core_entry[], __stop_core_entry[];
__attribute__((noinline, section("core_entry")))
static void run_case(const char *mode)
{
    if (!strcmp(mode, "signal") || !strcmp(mode, "vdso")) {
        struct sigaction action = {.sa_sigaction = crash, .sa_flags = SA_SIGINFO};
        sigemptyset(&action.sa_mask);
        assert(sigaction(SIGUSR1, &action, NULL) == 0);
#ifdef __i386__
        if (!strcmp(mode, "signal")) {
            /* Linux i386 syscall ABI. Interrupt a known application instruction. */
            long result;
            __asm__ volatile ("int $0x80" : "=a"(result) : "0"(SYS_kill),
                              "b"(getpid()), "c"(SIGUSR1) : "memory", "cc");
            assert(result == 0);
        } else
#endif
            raise(SIGUSR1);
    } else {
        crash(0, NULL, NULL);
    }
}

int main(int argc, char **argv)
{
    assert(argc == 3);
#ifdef PTRACE_SIGNED_RA
    expected.signed_frames = 1;
#endif
    expected.labels[0] = (uintptr_t)ptrace_first_stop;
    expected.labels[1] = (uintptr_t)ptrace_middle_return;
    expected.labels[2] = (uintptr_t)ptrace_outer_return;
    fd = open(argv[2], O_CREAT | O_TRUNC | O_RDWR, 0600);
    assert(fd >= 0);
    if (!strcmp(argv[1], "sparse"))
        expected.sparse_probe = map_sparse_probe(fd);
    expected.entry_start = (uintptr_t)__start_core_entry;
    expected.entry_end = (uintptr_t)__stop_core_entry;
    run_case(argv[1]);
    return 1;
}
#else
#include <libunwind-coredump.h>
#include <link.h>
#include <sys/procfs.h>

/* Read the kernel register image independently of either unwinder.
   Linux elfcore.h defines pr_reg; the native asm/ptrace.h defines its slots. */
static struct core_registers {
    uintptr_t pc, sp, insn_mask;
} read_registers(const char *path)
{
    FILE *f = fopen(path, "rb");
    ElfW(Ehdr) eh;
    assert(f && fread(&eh, sizeof(eh), 1, f) == 1);
    struct core_registers regs = {0};
    for (unsigned i = 0; i < eh.e_phnum; ++i) {
        ElfW(Phdr) ph;
        assert(fseeko(f, eh.e_phoff + i * eh.e_phentsize, SEEK_SET) == 0);
        assert(fread(&ph, sizeof(ph), 1, f) == 1);
        if (ph.p_type != PT_NOTE)
            continue;
        off_t pos = ph.p_offset, end = pos + ph.p_filesz;
        while (end - pos >= (off_t)sizeof(ElfW(Nhdr))) {
            ElfW(Nhdr) nh;
            assert(fseeko(f, pos, SEEK_SET) == 0 && fread(&nh, sizeof(nh), 1, f) == 1);
            pos += sizeof(nh) + ((nh.n_namesz + 3u) & ~3u);
            assert(pos <= end && nh.n_descsz <= (uint64_t)(end - pos));
            assert(fseeko(f, pos, SEEK_SET) == 0);
            if (nh.n_type == NT_PRSTATUS) {
                struct elf_prstatus status;
                assert(nh.n_descsz >= sizeof(status));
                assert(fread(&status, sizeof(status), 1, f) == 1);
#if defined(__x86_64__)
                const int pc = 16, sp = 19;
#elif defined(__i386__)
                const int pc = 12, sp = 15;
#elif defined(__aarch64__)
                const int pc = 32, sp = 31;
#elif defined(__arm__)
                const int pc = 15, sp = 13;
#elif defined(__riscv)
                const int pc = 0, sp = 2;
#elif defined(__s390x__)
                const int pc = 1, sp = 17;
#elif defined(__loongarch64)
                const int pc = 33, sp = 3;
#endif
                const char *bank = (const char *)&status.pr_reg;
                memcpy(&regs.pc, bank + pc * sizeof(uintptr_t), sizeof(regs.pc));
                memcpy(&regs.sp, bank + sp * sizeof(uintptr_t), sizeof(regs.sp));
            }
#ifdef __aarch64__
            if (nh.n_type == NT_ARM_PAC_MASK) {
                /* Linux asm/ptrace.h: user_pac_mask has data and instruction masks. */
                uintptr_t masks[2];
                assert(nh.n_descsz == sizeof(masks) && fread(masks, sizeof(masks), 1, f) == 1);
                regs.insn_mask = masks[1];
            }
#endif
            pos += (nh.n_descsz + 3u) & ~3u;
        }
    }
    fclose(f);
    assert(regs.pc && regs.sp);
    return regs;
}



#if defined(__x86_64__)
#define SAVED UNW_X86_64_R12
#elif defined(__i386__)
#define SAVED UNW_X86_ESI
#elif defined(__aarch64__)
#define SAVED UNW_AARCH64_X19
#elif defined(__arm__)
#define SAVED UNW_ARM_R4
#elif defined(__riscv)
#define SAVED UNW_RISCV_X18
#elif defined(__s390x__)
#define SAVED UNW_S390X_R6
#elif defined(__loongarch64)
#define SAVED UNW_LOONGARCH64_R23
#endif

#ifdef __aarch64__
static unw_word_t note_mask;
static unw_word_t reference_mask(unw_addr_space_t as, void *arg)
{
    (void)as;
    (void)arg;
    return note_mask;
}
#endif

int main(int argc, char **argv)
{
    int initial = argc == 4 && !strcmp(argv[3], "--initial");
    int full = argc == 4 && !strcmp(argv[3], "--full");
    int through_interrupt = argc == 4 && !strcmp(argv[3], "--through-interrupt");
    int signed_ref = argc == 4 && !strcmp(argv[3], "--reference-signed");
    assert(argc == 3 || initial || full || signed_ref || through_interrupt);
    struct oracle expected;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int fd = open(argv[2], O_RDONLY);
    assert(fd >= 0 && read(fd, &expected, sizeof(expected)) == sizeof(expected));
    close(fd);
    struct UCD_info *core = _UCD_create(argv[1]);
    assert(core && _UCD_get_num_threads(core) == 1);
    if (expected.sparse_probe)
        check_sparse_probe(argv[1], expected.sparse_probe);
    struct core_registers regs = read_registers(argv[1]);
    unw_accessors_t accessors = _UCD_accessors;
#ifdef __aarch64__
    /* coredump-aarch64-pac-mask: supply the omitted callback to the pinned reader. */
    if (signed_ref && !accessors.ptrauth_insn_mask) {
        assert(regs.insn_mask);
        fprintf(stderr, "reference uses fixture callback for NT_ARM_PAC_MASK\n");
        note_mask = regs.insn_mask;
        accessors.ptrauth_insn_mask = reference_mask;
    }
    if (expected.signed_frames)
        assert(regs.insn_mask && accessors.ptrauth_insn_mask);
    if (accessors.ptrauth_insn_mask)
        assert(accessors.ptrauth_insn_mask(NULL, core) == regs.insn_mask);
#endif
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    unw_cursor_t cursor;
    assert(as && unw_init_remote(&cursor, as, core) == 0);
    unsigned int n = 0;
    int interrupted = 0, reached_entry = 0, rc = 0;
    do {
        unw_word_t pc, sp, saved;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
        assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
        unw_word_t instruction = pc;
#if defined(__arm__)
        /* AAPCS32 §6.3.4. The Thumb state bit is outside the instruction address. */
        instruction &= ~(unw_word_t)1;
#endif
        if (!n)
            assert(instruction == regs.pc && sp == regs.sp);
        int at_interrupt = instruction == expected.interrupted_pc && sp == expected.interrupted_sp;
        printf("%#lx %#lx signal=%d\n", (unsigned long)(at_interrupt ? instruction : pc), (unsigned long)sp,
               unw_is_signal_frame(&cursor) > 0);
        if (n < 3) {
            assert(pc == expected.labels[n]);
#ifdef __aarch64__
            if (expected.signed_frames && n < 2) {
                /* The fixture stores the signed LR one word above SP. */
                unw_word_t lr;
                assert(_UCD_access_mem(as, sp + sizeof(lr), &lr, 0, core) == 0);
                assert((lr & ~regs.insn_mask) == expected.labels[n + 1]);
            }
#endif
            assert(unw_get_reg(&cursor, SAVED, &saved) == 0);
            assert(saved == (3 - n) * 0x1111);
        }
        interrupted |= at_interrupt;
        reached_entry |= instruction >= expected.entry_start && instruction < expected.entry_end;
        if (initial || (through_interrupt && at_interrupt) || (reached_entry && !full))
            break;
        assert(++n < 64);
        rc = unw_step(&cursor);
    } while (rc > 0);
    if (!initial && expected.interrupted_pc && !interrupted)
        fprintf(stderr, "missing interrupted PC=%#lx SP=%#lx after %u frames (step %d)\n",
                (unsigned long)expected.interrupted_pc, (unsigned long)expected.interrupted_sp, n, rc);
    assert(initial || ((reached_entry || (through_interrupt && interrupted)) && n >= 3 &&
                       (!expected.interrupted_pc || interrupted)));
    if (full) {
        assert(rc == 0);
        printf("terminal %d\n", rc);
    }
    _UCD_destroy(core);
    unw_destroy_addr_space(as);
}
#endif
