/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* libunwind-coredump.so.0 reader test on a synthesized native core, for
   every target. ELF gABI chapters 4 and 5, Linux elfcore.h. A load with a
   partial word in the dump and a suffix on disk exercises both ELF classes
   and orders. Reads fail and leave the word intact until the NT_FILE backing
   file appears (`coredump-partial-word`), and a truncated ELF header is
   rejected. Also reject FIFO and character device paths as backing files.
   A function of the test program itself, in Thumb state on Arm, checks name
   lookup through an explicit backing file. On native runs, a copied image
   with a flipped GNU build ID is rejected for names, unwind info and
   undumped memory reads (`coredump-backing-build-id`).
   --reference runs only the missing-memory and truncation checks.

   Register notes for 67 threads exercise per-thread selection across several
   allocation blocks. Each thread reports its own SP and, except on x86-64
   and LoongArch64, its first FP register.
   - i386: zero extension and missing or truncated extended notes while
     reading x87 registers from NT_PRFPREG. The x87 environment and MXCSR
     follow `x86-fp-controls`. XMM registers and halves come from
     NT_PRXFPREG, and each complete slot of a short note stays readable
     (`x86-companion-xmm`). XSAVE-only threads cover live, initial and
     truncated components (`x86-core-xstate`). FXSAVE-only threads cover the
     x87 registers and the rebuilt tag word of a complete and a short image.
   - AArch64: absent, inactive (8 and 16 bytes) and malformed SVE and SSVE
     headers with distinct vector lengths. V0-V31
     and both control words come from the active scalable note without a
     fixed FP note, including GDB's packed layout, streaming state and
     truncated payloads (`aarch64-core-sve`). NT_ARM_PAC_MASK supplies the
     instruction mask.
   - RV64: per-thread vector lengths, absent, malformed and short vector
     notes (`riscv-companion-vlenb`).
   - Arm reads D0 from NT_ARM_VFP, not the legacy FPA NT_PRFPREG record. */
#define _GNU_SOURCE
#include <assert.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <libunwind-coredump.h>
#include <link.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/procfs.h>
#ifdef __aarch64__
#include <asm/ptrace.h>
#ifndef NT_ARM_SSVE
#define NT_ARM_SSVE 0x40b /* Linux UAPI linux/elf.h */
#endif
#endif
#ifdef __i386__
#include <sys/user.h>
#endif
#include <unistd.h>

static void emit(FILE *f, const void *bytes, size_t size)
{
    assert(fwrite(bytes, 1, size, f) == size);
}

static void note(FILE *f, const char *owner, unsigned kind, const void *data, size_t size)
{
    ElfW(Nhdr) nh = {.n_namesz = strlen(owner) + 1, .n_descsz = size, .n_type = kind};
    emit(f, &nh, sizeof(nh));
    emit(f, owner, nh.n_namesz);
    emit(f, "\0\0", (4 - nh.n_namesz % 4) % 4);
    emit(f, data, size);
    emit(f, "\0\0", (4 - size % 4) % 4);
}

/* Linux UAPI elfcore.h and asm/ptrace.h define the note types and banks. */
static void thread(FILE *f, unsigned char marker)
{
    struct elf_prstatus status = {.pr_pid = marker, .pr_cursig = SIGTRAP};
    memset(&status.pr_reg, marker, sizeof(status.pr_reg));
    note(f, "CORE", NT_PRSTATUS, &status, sizeof(status));
#ifdef __i386__
    /* x86-core-xstate: Intel SDM Vol. 1 §13.4, no legacy notes. */
    if (marker >= 80) {
        struct { struct user_fpxregs_struct fx; uint64_t header[8]; } xstate = {0};
        memset(&xstate.fx, marker, sizeof(xstate.fx));
        memset((unsigned char *)xstate.fx.xmm_space + 8, marker + 1, 8);
        xstate.header[0] = marker == 81 ? 0 : marker == 82 ? 1 : 3;
        note(f, "LINUX", NT_X86_XSTATE, &xstate, sizeof(xstate) - (marker == 83));
        return;
    }
    /* Intel SDM Vol. 2, FXSAVE (32-bit mode): no legacy or XSAVE note. TOP is
       2, ST0 is 1.0, ST1 zero, physical register 0 empty and the rest are not
       normal numbers. The second image ends inside ST4. */
    if (marker == 78 || marker == 79) {
        struct user_fpxregs_struct fx = {.cwd = 0x27f, .swd = 0x1000, .twd = 0xfe, .fop = 0x345,
                                         .fip = 0x1234, .foo = 0x5678, .mxcsr = 0x1f80};
        unsigned char *st = (unsigned char *)fx.st_space;
        memcpy(st, "\0\0\0\0\0\0\0\x80\xff\x3f", 10);
        for (int i = 2; i < 8; ++i)
            memset(st + 16 * i, marker + i, 10);
        note(f, "LINUX", NT_PRXFPREG, &fx, marker == 78 ? sizeof(fx) : 32 + 16 * 4 + 9);
        return;
    }
#endif
#ifdef __aarch64__
    /* aarch64-core-sve: Linux sve.rst §7 SVE_PT_* and GDB's packed
       sve_regmap, where FPSR immediately follows FFR. */
    if (marker >= 73) {
        const int fixed = marker == 77;
        const int streaming = marker == 75 || marker == 76 || marker == 79 || marker == 82;
        const int packed = marker == 81 || marker == 82;
        unsigned char data[SVE_PT_SIZE(2, SVE_PT_REGS_SVE)] = {0};
        size_t fpsr = fixed ? sizeof(struct user_sve_header) + 512 :
            packed ? SVE_PT_SVE_FFR_OFFSET(2) + SVE_PT_SVE_FFR_SIZE(2) :
                     SVE_PT_SVE_FPSR_OFFSET(2);
        struct user_sve_header h = {.vl = 32, .max_vl = 32, .max_size = sizeof(data),
                                     .flags = fixed ? 0 : SVE_PT_REGS_SVE};
        h.size = packed ? fpsr + 8 : SVE_PT_SIZE(2, h.flags);
        if (packed) {
            /* GDB arch/aarch64-scalable-linux.h SVE_CORE_DUMMY_MAX_*
               are fixed even for a short VL and packed controls. */
            h.max_vl = 0x100;
            h.max_size = 0x2240;
        }
        if (marker < 77) {
            /* Linux arm64 ptrace.c, sve_init_header_from_task, before
               and after c3f83d021162. Only the live bank has VL 32. */
            struct user_sve_header inactive = {.vl = 64, .max_vl = 64,
                .max_size = SVE_PT_SIZE(4, SVE_PT_REGS_SVE),
                .size = marker % 2 ? 8 : sizeof(inactive)};
            note(f, "LINUX", streaming ? NT_ARM_SVE : NT_ARM_SSVE,
                 &inactive, sizeof(inactive));
        }
        if (marker == 82) {
            /* GDB emits a dummy FPSIMD record opposite the live SSVE. */
            struct user_sve_header dummy = {.vl = 16, .max_vl = h.max_vl,
                .max_size = h.max_size, .size = SVE_PT_SIZE(1, 0)};
            memcpy(data, &dummy, sizeof(dummy));
            note(f, "LINUX", NT_ARM_SVE, data, dummy.size);
        }
        memcpy(data, &h, sizeof(h));
        for (int i = 0; i < 32; ++i)
            memset(data + sizeof(h) + i * (fixed ? 16 : 32), marker + i, 16);
        const uint32_t controls[2] = {0x1234, 0x5678};
        memcpy(data + fpsr, controls, sizeof(controls));
        size_t len = marker == 80 ? h.size - 1 : marker == 83 ? sizeof(h) : h.size;
        note(f, "LINUX", streaming ? NT_ARM_SSVE : NT_ARM_SVE, data, len);
        return;
    }
#endif
#ifdef __riscv
#ifndef NT_RISCV_VECTOR
#define NT_RISCV_VECTOR 0x901 /* Linux UAPI linux/elf.h */
#endif
    /* Linux asm/ptrace.h, __riscv_v_regset_state plus 32 vector registers.
       Omit notes on both sides of valid state to catch cross-thread reuse. */
    if (marker != 17 && marker != 83) {
        uint64_t state[5 + 32 * 32 / 8] = {0, 3, 0, 0, marker % 2 ? 16 : 32};
        size_t len = 5 * sizeof(*state) + 32 * state[4];
        if (marker == 18) len = 5 * sizeof(*state) - 1;
        if (marker == 19) state[4] = 0;
        if (marker == 20) state[4] = 24;
        if (marker == 21) state[4] = 16384;
        if (marker == 22) len--;
        note(f, "LINUX", NT_RISCV_VECTOR, state, len);
    }
#endif
    unsigned char fp[528];
    memset(fp, marker, sizeof(fp));
#ifdef __arm__
    note(f, "LINUX", NT_ARM_VFP, fp, sizeof(fp));
    memset(fp, 0, sizeof(fp)); /* The legacy FPA record has a different layout. */
#endif
    note(f, "CORE", NT_PRFPREG, fp, sizeof(fp));
#ifdef __i386__
    /* Linux UAPI linux/elf.h, NN_PRXFPREG. Leave the first thread
       without an extended note and truncate the second after XMM0_lo. */
    if (marker != 17) {
        struct user_fpxregs_struct xfp = {.fop = 0x345, .mxcsr = 0x1f80};
        unsigned char *xmm = (unsigned char *)xfp.xmm_space;
        for (size_t i = 0; i < sizeof(xfp.xmm_space); ++i)
            xmm[i] = marker + i;
        size_t size = marker == 18 ? offsetof(struct user_fpxregs_struct, xmm_space) + 8 : sizeof(xfp);
        note(f, "LINUX", NT_PRXFPREG, &xfp, size);
    }
#endif
#ifdef __aarch64__
    /* Linux arm64 sve.rst §7. Header-only SSVE is inactive. */
    struct user_sve_header h = {.size = sizeof(h), .max_size = SVE_PT_SIZE(1, SVE_PT_REGS_SVE),
                                .vl = 16, .max_vl = 16};
    if (marker == 18)
        note(f, "LINUX", NT_ARM_SVE, &h, sizeof(h));
    if (marker == 19 || marker == 20) {
        h.flags = SVE_PT_REGS_SVE;
        h.size = h.max_size;
        if (marker == 20) h.max_size--;
    }
    note(f, "LINUX", NT_ARM_SSVE, &h, sizeof(h));
    const uintptr_t mask[] = {0, (uintptr_t)marker << 48};
    note(f, "LINUX", NT_ARM_PAC_MASK, mask, marker == 17 ? sizeof(mask[0]) : sizeof(mask));
#endif
}

enum { thread_count = 67 }; /* Exercise several allocation blocks. */

static void check_threads(struct UCD_info *core)
{
    assert(_UCD_get_num_threads(core) == thread_count);
    /* libunwind-common.h: an unmapped number is a bad register in both banks. */
    unw_fpreg_t unmapped;
    unw_word_t unmapped_word;
    assert(_UCD_access_fpreg(NULL, -1, &unmapped, 0, core) == -UNW_EBADREG);
    assert(_UCD_access_reg(NULL, -1, &unmapped_word, 0, core) == -UNW_EBADREG);
    /* A core is not writable (docs/intended-behaviour.md). */
    unmapped_word = 0;
    assert(_UCD_access_reg(NULL, UNW_REG_SP, &unmapped_word, 1, core) == -UNW_EINVAL);
    assert(_UCD_access_reg(NULL, -1, &unmapped_word, 1, core) == -UNW_EINVAL);
    assert(_UCD_access_mem(NULL, 0x10000, &unmapped_word, 1, core) == -UNW_EINVAL);
    /* unw_create_addr_space(3): zero means that no list address is available. */
    unw_word_t list = 1;
    assert(_UCD_get_dyn_info_list_addr(NULL, &list, core) == -UNW_ENOINFO && list == 0);
    assert(_UCD_get_dyn_info_list_addr(NULL, NULL, core) == -UNW_EINVAL);
    for (int i = thread_count - 1; i >= 0; --i) {
        unsigned char marker = 17 + i;
        _UCD_select_thread(core, i);
        assert(_UCD_get_pid(core) == marker && _UCD_get_cursig(core) == SIGTRAP);
        unw_word_t sp, expected;
        memset(&expected, marker, sizeof(expected));
        assert(_UCD_access_reg(NULL, UNW_REG_SP, &sp, 0, core) == 0 && sp == expected);
#ifdef __riscv
        /* RISC-V psABI, DWARF Register Numbers, DWARF column for vlenb. */
        unw_word_t vlenb = 123;
        int rc = _UCD_access_reg(NULL, 4096 + 0xc22, &vlenb, 0, core);
        if (marker < 23 || marker == 83)
            assert(rc == -UNW_EBADREG && vlenb == 123);
        else
            assert(!rc && vlenb == (marker % 2 ? 16 : 32));
#endif
#ifdef __aarch64__
        unw_word_t vg;
        int rc = _UCD_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, core);
        if (marker >= 73) {
            assert(!rc && vg == 4);
            const int missing = marker == 80 || marker == 83;
            for (int j = 0; j < 32; ++j) {
                unw_fpreg_t v;
                rc = _UCD_access_fpreg(NULL, UNW_AARCH64_V0 + j, &v, 0, core);
                assert(rc == (missing ? -UNW_EBADREG : 0));
                if (!missing)
                    for (size_t b = 0; b < sizeof(v); ++b)
                        assert(((unsigned char *)&v)[b] == marker + j);
            }
            for (int j = 0; j < 2; ++j) {
                unw_word_t word = UINT64_MAX;
                rc = _UCD_access_reg(NULL, UNW_AARCH64_FPSR + j, &word, 0, core);
                assert(rc == (missing ? -UNW_EBADREG : 0));
                if (!missing) assert(word == (j ? 0x5678 : 0x1234));
            }
            continue;
        }
        assert(marker == 19 ? !rc && vg == 2 : rc == -UNW_EBADREG);
        assert(_UCD_accessors.ptrauth_insn_mask(NULL, core) == (marker == 17 ? 0 : (uintptr_t)marker << 48));
#endif
#if defined(__aarch64__) || defined(__arm__) || defined(__riscv) || defined(__s390x__) || defined(__i386__)
        unw_fpreg_t value;
#if defined(__aarch64__)
        const int reg = UNW_AARCH64_V0, size = 16;
#elif defined(__arm__)
        const int reg = UNW_ARM_D0, size = 8;
#elif defined(__riscv)
        const int reg = UNW_RISCV_F0, size = 8;
#elif defined(__s390x__)
        const int reg = UNW_S390X_F0, size = 8;
#else
        if (marker == 78 || marker == 79) {
            const struct { int reg; unw_word_t want; } controls[] = {
                {UNW_X86_FCW, 0x27f}, {UNW_X86_FSW, 0x1000}, {UNW_X86_FTW, 0xaa4b},
                {UNW_X86_FOP, 0x345}, {UNW_X86_FIP, 0x1234}, {UNW_X86_FEA, 0x5678},
                {UNW_X86_MXCSR, 0x1f80}};
            for (int n = 0; n < 7; ++n) {
                unw_word_t control;
                int rc = _UCD_access_reg(NULL, controls[n].reg, &control, 0, core);
                /* The full tag word needs every ST register. */
                if (marker == 79 && controls[n].reg == UNW_X86_FTW)
                    assert(rc == -UNW_EBADREG);
                else
                    assert(!rc && control == controls[n].want);
            }
            for (int n = 0; n < 8; ++n) {
                int rc = _UCD_access_fpreg(NULL, UNW_X86_ST0 + n, &value, 0, core);
                if (marker == 79 && n >= 4) {
                    assert(rc == -UNW_EBADREG);
                    continue;
                }
                unw_fpreg_t want = {0};
                if (n == 0)
                    memcpy(&want, "\0\0\0\0\0\0\0\x80\xff\x3f", 10);
                else if (n > 1)
                    memset(&want, marker + n, 10);
                assert(!rc && !memcmp(&want, &value, sizeof(value)));
            }
            continue;
        }
        if (marker >= 80) {
            const int regs[] = {UNW_X86_ST0, UNW_X86_XMM0, UNW_X86_XMM0_lo, UNW_X86_XMM0_hi};
            const int widths[] = {10, 16, 8, 8};
            for (int n = 0; n < 4; ++n) {
                int rc = _UCD_access_fpreg(NULL, regs[n], &value, 0, core);
                if (marker == 83) {
                    assert(rc == -UNW_EBADREG);
                    continue;
                }
                assert(!rc);
                unw_fpreg_t want = {0};
                if (marker == 80 || (!n && marker == 82))
                    memset(&want, marker, widths[n]);
                if (marker == 80 && (n == 1 || n == 3))
                    memset((unsigned char *)&want + (n == 1 ? 8 : 0), marker + 1, 8);
                assert(!memcmp(&want, &value, sizeof(value)));
            }
            if (marker == 81) {
                unw_word_t control;
                assert(!_UCD_access_reg(NULL, UNW_X86_FCW, &control, 0, core) && control == 0x37f);
                assert(!_UCD_access_reg(NULL, UNW_X86_FTW, &control, 0, core) && control == 0xffff);
                assert(!_UCD_access_reg(NULL, UNW_X86_MXCSR, &control, 0, core) && control == 0x1f80);
            }
            continue;
        }
        const int reg = UNW_X86_ST0, size = 10;
#endif
        assert(_UCD_access_fpreg(NULL, reg, &value, 0, core) == 0);
        for (int j = 0; j < size; ++j)
            assert(((unsigned char *)&value)[j] == marker);
#ifdef __i386__
        /* x86-fp-controls: the legacy FCS high half is not FOP. */
        for (int n = UNW_X86_FCW; n <= UNW_X86_FDS; ++n) {
            unw_word_t field;
            int rc = _UCD_access_reg(NULL, n, &field, 0, core);
            if (n == UNW_X86_FOP && marker == 17) {
                assert(rc == -UNW_EBADREG);
                continue;
            }
            assert(!rc);
            assert(field == (n == UNW_X86_FOP ? 0x345 :
                   n == UNW_X86_FIP || n == UNW_X86_FEA ? expected : expected & 0xffff));
        }
        unw_word_t csr;
        int csr_rc = _UCD_access_reg(NULL, UNW_X86_MXCSR, &csr, 0, core);
        assert(marker == 17 ? csr_rc == -UNW_EBADREG : !csr_rc && csr == 0x1f80);
        /* x86-companion-xmm: the pinned core reader lacks i386 FP access.
           Each complete slot remains readable even in a short note. */
        for (int r = 0; r < 8; ++r) {
            const int regs[] = {UNW_X86_XMM0 + r, UNW_X86_XMM0_lo + 2 * r, UNW_X86_XMM0_hi + 2 * r};
            for (int part = 0; part < 3; ++part) {
                memset(&value, 0xff, sizeof(value));
                int rc = _UCD_access_fpreg(NULL, regs[part], &value, 0, core);
                if (marker == 17 || (marker == 18 && regs[part] != UNW_X86_XMM0_lo)) {
                    assert(rc == -UNW_EBADREG);
                    continue;
                }
                assert(rc == 0);
                unw_fpreg_t expected = {.val128 = {{0}}};
                for (int b = 0; b < (part == 0 ? 16 : 8); ++b)
                    expected.val128.b[b] = marker + 16 * r + (part == 2 ? 8 : 0) + b;
                assert(memcmp(&value, &expected, sizeof(value)) == 0);
            }
        }
#endif
#endif
    }
}

/* AAELF32 §5.5.3: a Thumb symbol's value has bit 0 set, and proc-name offsets
   count from that value. Other targets have no such bit. */
#ifdef __arm__
__attribute__((target("thumb")))
#endif
__attribute__((noinline, noclone, used))
void core_named_function(void)
{
    __asm__ volatile ("nop\n\tnop\n\tnop");
}

/* Back a dumpless load with this program and name one of its functions. */
static void check_names(ElfW(Ehdr) eh)
{
    const uintptr_t entry = (uintptr_t)core_named_function, at = (entry & ~(uintptr_t)1) + 4;
    /* proc_pid_maps(5). The path is right even when ld.so ran the program. */
    unsigned long start, end, offset;
    char exe[4096], line[4096 + 128], path[] = "./ucd-name-XXXXXX";
    FILE *f = fopen("/proc/self/maps", "r");
    assert(f);
    do
        assert(fgets(line, sizeof(line), f));
    while (sscanf(line, "%lx-%lx %*s %lx %*s %*s %4095[^\n]", &start, &end, &offset, exe) != 4 ||
           at - start >= end - start);
    fclose(f);
    ElfW(Phdr) ph[2] = {{.p_type = PT_NOTE, .p_align = 4},
                         {.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_vaddr = start,
                          .p_memsz = end - start, .p_align = 1}};
    int fd = mkstemp(path);
    assert(fd >= 0 && (f = fdopen(fd, "wb")));
    assert(fseek(f, sizeof(eh) + sizeof(ph), SEEK_SET) == 0);
    thread(f, 17);
    ph[0].p_offset = sizeof(eh) + sizeof(ph);
    ph[0].p_filesz = ftell(f) - ph[0].p_offset;
    rewind(f);
    emit(f, &eh, sizeof(eh));
    emit(f, ph, sizeof(ph));
    fclose(f);
    struct UCD_info *core = _UCD_create(path);
    assert(core && _UCD_add_backing_file_at_vaddr(core, start, offset, exe) == 0);
    char name[64];
    unw_word_t off = 0;
    assert(_UCD_get_proc_name(NULL, at, name, sizeof(name), &off, core) == 0);
    assert(!strcmp(name, "core_named_function") && off == at - entry);
    _UCD_destroy(core);
    assert(unlink(path) == 0);
}

#ifndef NT_GNU_BUILD_ID
#define NT_GNU_BUILD_ID 3
#endif

/* Flip the first byte of the GNU build ID note descriptor in a copied ELF. */
static int flip_copy_build_id(const char *path)
{
    FILE *f = fopen(path, "r+b");
    if (!f)
        return 0;
    ElfW(Ehdr) eh;
    if (fread(&eh, sizeof(eh), 1, f) != 1 || eh.e_phnum == PN_XNUM) {
        fclose(f);
        return 0;
    }
    int flipped = 0;
    for (size_t i = 0; i < eh.e_phnum && !flipped; ++i) {
        ElfW(Phdr) ph;
        if (fseek(f, (long)(eh.e_phoff + i * eh.e_phentsize), SEEK_SET) != 0 ||
            fread(&ph, sizeof(ph), 1, f) != 1 || ph.p_type != PT_NOTE || ph.p_filesz < 16)
            continue;
        size_t off = 0;
        while (off + 12 <= ph.p_filesz) {
            uint32_t hdr[3];
            if (fseek(f, (long)(ph.p_offset + off), SEEK_SET) != 0 ||
                fread(hdr, sizeof(hdr), 1, f) != 1)
                break;
            size_t name_off = off + 12;
            size_t desc_off = name_off + ((hdr[0] + 3u) & ~3u);
            size_t next_off = desc_off + ((hdr[1] + 3u) & ~3u);
            if (next_off > ph.p_filesz)
                break;
            if (hdr[0] == 4 && hdr[1] > 0 && hdr[2] == NT_GNU_BUILD_ID) {
                char owner[4];
                unsigned char first;
                if (fread(owner, 1, 4, f) == 4 && memcmp(owner, "GNU", 4) == 0 &&
                    fseek(f, (long)(ph.p_offset + desc_off), SEEK_SET) == 0 &&
                    fread(&first, 1, 1, f) == 1) {
                    first ^= 1;
                    assert(fseek(f, (long)(ph.p_offset + desc_off), SEEK_SET) == 0);
                    assert(fwrite(&first, 1, 1, f) == 1);
                    flipped = 1;
                    break;
                }
            }
            off = next_off;
        }
    }
    fclose(f);
    return flipped;
}

/* coredump-backing-build-id: reject an NT_FILE backing image whose build ID
   differs from the ELF header dumped in the core. */
static void check_build_id_mismatch(ElfW(Ehdr) eh)
{
    const uintptr_t entry = (uintptr_t)core_named_function, at = (entry & ~(uintptr_t)1) + 4;
    struct {
        unsigned long start, end, off;
    } maps[8];
    size_t nmaps = 0, hdr_idx = 0;
    unsigned long hdr_start = 0;
    char exe[4096], line[4096 + 128];
    FILE *f = fopen("/proc/self/maps", "r");
    assert(f);
    while (fgets(line, sizeof(line), f)) {
        unsigned long s, e, o;
        char p[4096];
        if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %4095[^\n]", &s, &e, &o, p) != 4)
            continue;
        if (at - s < e - s) {
            memcpy(exe, p, sizeof(exe));
            break;
        }
    }
    assert(exe[0] == '/');
    rewind(f);
    while (fgets(line, sizeof(line), f) && nmaps < 8) {
        unsigned long s, e, o;
        char p[4096];
        if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %4095[^\n]", &s, &e, &o, p) != 4)
            continue;
        if (strcmp(p, exe) != 0)
            continue;
        if (o == 0 && !hdr_start) {
            hdr_start = s;
            hdr_idx = nmaps;
        }
        maps[nmaps].start = s;
        maps[nmaps].end = e;
        maps[nmaps].off = o;
        ++nmaps;
    }
    fclose(f);
    assert(nmaps > 0 && hdr_start);
    unsigned char first_page[4096];
    memcpy(first_page, (const void *)hdr_start, sizeof(first_page));

    char copy_path[] = "./ucd-bid-exe-XXXXXX", core_path[] = "./ucd-bid-core-XXXXXX";
    int cfd = mkstemp(copy_path);
    assert(cfd >= 0);
    FILE *src = fopen(exe, "rb"), *dst = fdopen(cfd, "wb");
    assert(src && dst);
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), src)) > 0)
        assert(fwrite(buf, 1, n, dst) == n);
    fclose(src);
    fclose(dst);

    char abs_copy[4096];
    assert(realpath(copy_path, abs_copy));
    const size_t path_len = strlen(abs_copy) + 1;
    unsigned char desc[sizeof(unsigned long) * (2 + 3 * 8) + sizeof(abs_copy) * 8];
    unsigned long *hdr = (unsigned long *)desc;
    hdr[0] = nmaps;
    hdr[1] = 4096;
    size_t names_off = sizeof(unsigned long) * (2 + 3 * nmaps);
    size_t desc_len = names_off;
    for (size_t i = 0; i < nmaps; ++i) {
        hdr[2 + 3 * i] = maps[i].start;
        hdr[3 + 3 * i] = maps[i].end;
        hdr[4 + 3 * i] = maps[i].off / 4096;
        memcpy(desc + desc_len, abs_copy, path_len);
        desc_len += path_len;
    }

    eh.e_phnum = (ElfW(Half))(1 + nmaps);
    ElfW(Phdr) ph[9];
    memset(ph, 0, sizeof(ph));
    ph[0].p_type = PT_NOTE;
    ph[0].p_align = 4;
    for (size_t i = 0; i < nmaps; ++i) {
        ph[1 + i].p_type = PT_LOAD;
        ph[1 + i].p_flags = PF_R | PF_X;
        ph[1 + i].p_vaddr = maps[i].start;
        ph[1 + i].p_filesz = (i == hdr_idx) ? sizeof(first_page) : 0;
        ph[1 + i].p_memsz = maps[i].end - maps[i].start;
        ph[1 + i].p_align = 1;
    }
    int fd = mkstemp(core_path);
    assert(fd >= 0 && (f = fdopen(fd, "wb")));
    size_t ph_bytes = eh.e_phnum * sizeof(ElfW(Phdr));
    assert(fseek(f, (long)(sizeof(eh) + ph_bytes), SEEK_SET) == 0);
    thread(f, 17);
    note(f, "CORE", NT_FILE, desc, desc_len);
    ph[0].p_offset = sizeof(eh) + ph_bytes;
    ph[0].p_filesz = (size_t)ftell(f) - ph[0].p_offset;
    ph[1 + hdr_idx].p_offset = ph[0].p_offset + ph[0].p_filesz;
    emit(f, first_page, sizeof(first_page));
    rewind(f);
    emit(f, &eh, sizeof(eh));
    emit(f, ph, ph_bytes);
    fclose(f);

    unw_addr_space_t as = unw_create_addr_space(&_UCD_accessors, 0);
    assert(as);

    /* Matching build ID: symbol resolution, unwind info and undumped read work. */
    struct UCD_info *core = _UCD_create(core_path);
    assert(core);
    char name[64];
    unw_word_t off = 0, word = 0;
    assert(_UCD_get_proc_name(as, at, name, sizeof(name), &off, core) == 0);
    assert(!strcmp(name, "core_named_function") && off == at - entry);
    unw_proc_info_t pi;
    assert(_UCD_find_proc_info(as, at, &pi, 0, core) == 0);
    if (at >= hdr_start + sizeof(first_page))
        assert(_UCD_access_mem(as, at, &word, 0, core) == 0);
    _UCD_destroy(core);

    /* Mismatched build ID: reject backing file while keeping dumped page 0. */
    if (!flip_copy_build_id(copy_path)) {
        puts("SKIP: executable has no GNU build ID");
    } else {
        core = _UCD_create(core_path);
        assert(core);
        assert(_UCD_get_proc_name(as, at, name, sizeof(name), &off, core) == -UNW_ENOINFO);
        assert(_UCD_find_proc_info(as, at, &pi, 0, core) == -UNW_ENOINFO);
        if (at >= hdr_start + sizeof(first_page))
            assert(_UCD_access_mem(as, at, &word, 0, core) == -UNW_EINVAL);
        assert(_UCD_access_mem(as, hdr_start, &word, 0, core) == 0);
        assert(memcmp(&word, ELFMAG, SELFMAG) == 0);
        _UCD_destroy(core);
    }
    unw_destroy_addr_space(as);
    assert(unlink(core_path) == 0);
    assert(unlink(copy_path) == 0);
}

int main(int argc, char **argv)
{
    assert(argc == 1 || (argc == 2 && !strcmp(argv[1], "--reference")));
    /* Use the running executable's native class, data encoding and e_machine. */
    ElfW(Ehdr) eh;
    FILE *f = fopen("/proc/self/exe", "rb");
    assert(f && fread(&eh, sizeof(eh), 1, f) == 1);
    fclose(f);
    eh.e_type = ET_CORE;
    eh.e_entry = eh.e_shoff = eh.e_shnum = eh.e_shstrndx = 0;
    eh.e_phoff = sizeof(eh);
    eh.e_phnum = 2;

    const size_t width = sizeof(unw_word_t), prefix = width / 2;
    const unw_word_t base = 0x10000;
    char back[] = "./ucd-map-XXXXXX", path[] = "./ucd-core-XXXXXX";
    int fd = mkstemp(back);
    assert(fd >= 0);
    close(fd);
    assert(unlink(back) == 0);
    fd = mkstemp(path);
    assert(fd >= 0 && (f = fdopen(fd, "wb+")));
    const unsigned long mapping[] = {1, 4096, base, base + width * 2, 1};
    unsigned char desc[sizeof(mapping) + sizeof(back)];
    memcpy(desc, mapping, sizeof(mapping));
    memcpy(desc + sizeof(mapping), back, sizeof(back));
    ElfW(Phdr) ph[2] = {{.p_type = PT_NOTE, .p_align = 4},
                         {.p_type = PT_LOAD, .p_vaddr = base, .p_filesz = prefix,
                          .p_memsz = width * 2, .p_flags = PF_R, .p_align = 1}};
    ph[0].p_offset = sizeof(eh) + sizeof(ph);
    emit(f, &eh, sizeof(eh));
    emit(f, ph, sizeof(ph));
    for (int i = 0; i < thread_count; ++i)
        thread(f, 17 + i);
    note(f, "CORE", NT_FILE, desc, sizeof(desc));
    ph[1].p_offset = ftell(f);
    ph[0].p_filesz = ph[1].p_offset - ph[0].p_offset;
    emit(f, "CORE", prefix);
    assert(fseek(f, sizeof(eh), SEEK_SET) == 0);
    emit(f, ph, sizeof(ph));
    fclose(f);

    struct UCD_info *core = _UCD_create(path);
    unw_word_t word = 123;
    assert(core && _UCD_access_mem(NULL, base, &word, 0, core) < 0);
    if (argc == 1) {
        assert(word == 123);
        check_threads(core);
        /* A FIFO with no writer must never stall a core lookup (fifo(7)).
           A character device must not become a mapped backing image. */
        alarm(10);
        assert(mkfifo(back, 0600) == 0);
        assert(_UCD_access_mem(NULL, base, &word, 0, core) < 0 && word == 123);
        assert(unlink(back) == 0 && symlink("/dev/null", back) == 0);
        assert(_UCD_access_mem(NULL, base, &word, 0, core) < 0 && word == 123);
        assert(unlink(back) == 0);
        alarm(0);
        f = fopen(back, "wb");
        assert(f && fseek(f, 4096, SEEK_SET) == 0);
        const char backing[] = "abcdefghijklmnop";
        emit(f, backing, width * 2);
        fclose(f);
        assert(_UCD_access_mem(NULL, base, &word, 0, core) == 0);
        assert(!memcmp(&word, "CORE", prefix));
        assert(!memcmp((const char *)&word + prefix, backing + prefix, width - prefix));
        assert(_UCD_access_mem(NULL, base + width, &word, 0, core) == 0);
        assert(!memcmp(&word, backing + width, width));
        assert(_UCD_access_mem(NULL, base + width + 1, &word, 0, core) < 0);
        assert(unlink(back) == 0);
        check_names(eh);
        check_build_id_mismatch(eh);
    }
    _UCD_destroy(core);
    assert(truncate(path, sizeof(eh) - 1) == 0 && !_UCD_create(path));
    assert(unlink(path) == 0);
    puts("PASS: missing memory and truncated core");
}
