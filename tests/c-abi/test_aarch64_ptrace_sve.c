/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* AArch64 libunwind-ptrace.so.0 fixture for a stopped child on CPUs with SVE
   or SME; it skips otherwise. It needs a target kernel, on hardware or in a
   full-system guest. For NT_ARM_SVE and NT_ARM_SSVE at the maximum VL it
   installs a full regset, then:
   - compares the complete regset after each V0-V31, FPSR and FPCR write
     (`aarch64-ptrace-sve-writes`) and reads FPSR and FPCR back;
   - writes distinct bytes in each V register to expose byte-order mistakes
     between Z storage and the native-endian FPSIMD value;
   - verifies the active VG. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind-ptrace.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <elf.h>

#include "aarch64_context.h"
#include "test_ptrace.h"

#ifdef __FreeBSD__
#include <machine/reg.h>

/* <machine/reg.h>, struct svereg_header, and sve_store() in sys/arm64/arm64/vfp.c. */
#define user_sve_header svereg_header
#define size sve_size
#define flags sve_flags
#define vl sve_vec_len
#define __SVE_VQ_BYTES 16
#define SVE_PT_REGS_SVE SVEREG_FLAG_SVE
#define SVE_PT_SVE_ZREGS_OFFSET 16
#define SVE_PT_SVE_ZREGS_SIZE(vq) (32 * 16 * (vq))
#define SVE_PT_SVE_ZREG_OFFSET(vq, n) (16 + (n) * 16 * (vq))
#define SVE_PT_SVE_PREGS_OFFSET(vq) (16 + SVE_PT_SVE_ZREGS_SIZE(vq))
#define SVE_PT_SVE_PREGS_SIZE(vq) (16 * 2 * (vq))
#define SVE_PT_SVE_FFR_OFFSET(vq) (SVE_PT_SVE_PREGS_OFFSET(vq) + SVE_PT_SVE_PREGS_SIZE(vq))
#define SVE_PT_SVE_FFR_SIZE(vq) (2 * (vq))
#define SVE_PT_SVE_FPSR_OFFSET(vq) (SVE_PT_SVE_FFR_OFFSET(vq) + SVE_PT_SVE_FFR_SIZE(vq))
#define SVE_PT_SVE_FPCR_OFFSET(vq) (SVE_PT_SVE_FPSR_OFFSET(vq) + 4)
#define SVE_PT_SIZE(vq, flags) (SVE_PT_SVE_FPSR_OFFSET(vq) + 16)
#define HWCAP_SVE (1 << 22) /* <machine/elf.h> */
#else
#include <asm/ptrace.h>
#endif

#ifndef NT_ARM_SSVE
#define NT_ARM_SSVE 0x40b /* Linux UAPI linux/elf.h */
#endif

static void read_header(pid_t pid, int note, struct user_sve_header *header)
{
    struct iovec io = {header, sizeof(*header)};
#ifdef __FreeBSD__
    /* Only the full size is accepted. */
    static unsigned char state[16 * 1024];
    io.iov_base = NULL;
    assert(ptrace_regset(0, pid, note, &io) == 0 && io.iov_len <= sizeof(state));
    io.iov_base = state;
    assert(ptrace_regset(0, pid, note, &io) == 0);
    memcpy(header, state, sizeof(*header));
    assert(header->sve_flags == SVEREG_FLAG_SVE);
#else
    assert(ptrace_regset(0, pid, note, &io) == 0);
    assert(io.iov_len == sizeof(*header));
    header->vl = header->max_vl;
#endif
}

/* Stop the child. FreeBSD transfers scalable state only once the thread has some. */
static void stop(int sve)
{
#ifdef __FreeBSD__
    if (sve)
        __asm__ volatile (".arch_extension sve\n\tptrue p0.b\n\tbrk #0" ::: "p0");
#else
    (void)sve;
    raise(SIGSTOP);
#endif
}

static void check_state(pid_t pid, int note, const void *expected, size_t size)
{
    unsigned char *actual = calloc(1, size);
    assert(actual);
    struct iovec io = {actual, size};
    assert(ptrace_regset(0, pid, note, &io) == 0);
    assert(io.iov_len == size);
    assert(memcmp(expected, actual, size) == 0);
    free(actual);
}

/* Linux arm64 sve.rst §7 and asm/ptrace.h, SVE_PT_* layout. Install a full
   regset after the stop so a syscall in the child cannot discard the test data. */
static void exercise(pid_t pid, void *ui, int note)
{
    struct user_sve_header header;
    read_header(pid, note, &header);
    unsigned vq = header.vl / __SVE_VQ_BYTES;
    header.flags = SVE_PT_REGS_SVE;
    header.size = SVE_PT_SIZE(vq, header.flags);
    unsigned char *state = calloc(1, header.size);
    assert(state);
    memcpy(state, &header, sizeof(header));
    memset(state + SVE_PT_SVE_ZREGS_OFFSET, 0x5a, SVE_PT_SVE_ZREGS_SIZE(vq));
    memset(state + SVE_PT_SVE_PREGS_OFFSET(vq), 0x33, SVE_PT_SVE_PREGS_SIZE(vq));
    if (note == NT_ARM_SVE)
        memset(state + SVE_PT_SVE_FFR_OFFSET(vq), 0xff, SVE_PT_SVE_FFR_SIZE(vq));
    struct iovec io = {state, header.size};
    assert(ptrace_regset(1, pid, note, &io) == 0);
    check_state(pid, note, state, header.size);
    /* AAPCS64 VG uses the active bank even when the other is inactive. */
    unw_word_t vg;
    assert(!_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui));
    assert(vg == header.vl / 8u);

    /* aarch64-ptrace-sve-writes: check the whole regset after each write.
       The pin rejects V writes and leaves FPSR and FPCR unchanged on success. */
    unw_fpreg_t value;
    _Static_assert(sizeof(value) == sizeof(__uint128_t), "FPSIMD V register width");
    for (int reg = UNW_AARCH64_V0; reg <= UNW_AARCH64_V31; reg++) {
        /* Linux arm64 sve.rst §7 stores Z byte i at increasing offsets,
           while the FPSIMD input is a native-endian 128-bit integer. */
        unsigned char *z = state + SVE_PT_SVE_ZREG_OFFSET(vq, reg - UNW_AARCH64_V0);
        __uint128_t bits = 0;
        for (size_t i = 0; i < sizeof(value); i++) {
            z[i] = (unsigned char)(reg + i);
            bits |= (__uint128_t)z[i] << (8 * i);
        }
        memcpy(&value, &bits, sizeof(value));
        assert(_UPT_access_fpreg(NULL, reg, &value, 1, ui) == 0);
        check_state(pid, note, state, header.size);
    }
    /* Arm ARM FPSR.IOC and FPCR.RMode. */
    unw_word_t fpsr = 1, fpcr = 1u << 22;
    assert(_UPT_access_reg(NULL, UNW_AARCH64_FPSR, &fpsr, 1, ui) == 0);
    memcpy(state + SVE_PT_SVE_FPSR_OFFSET(vq), &(uint32_t){fpsr}, sizeof(uint32_t));
    check_state(pid, note, state, header.size);
    assert(_UPT_access_reg(NULL, UNW_AARCH64_FPCR, &fpcr, 1, ui) == 0);
    memcpy(state + SVE_PT_SVE_FPCR_OFFSET(vq), &(uint32_t){fpcr}, sizeof(uint32_t));
    check_state(pid, note, state, header.size);
    unw_word_t readback = UINT64_MAX;
    assert(!_UPT_access_reg(NULL, UNW_AARCH64_FPSR, &readback, 0, ui) && readback == fpsr);
    assert(!_UPT_access_reg(NULL, UNW_AARCH64_FPCR, &readback, 0, ui) && readback == fpcr);
    printf("PASS: preserved %s state at VL %u\n", note == NT_ARM_SVE ? "SVE" : "SSVE", header.vl);
    free(state);
}

int main(void)
{
    int sve = (hardware_capabilities() & HWCAP_SVE) != 0;
#ifdef __FreeBSD__
    int sme = 0; /* The kernel does not support it. */
#else
    int sme = (getauxval(AT_HWCAP2) & HWCAP2_SME) != 0;
#endif
    if (!sve && !sme) {
        puts("SKIP: no SVE or SME");
        return 0;
    }
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
        stop(sve);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
    void *ui = _UPT_create(pid);
    assert(ui);
    if (sve)
        exercise(pid, ui, NT_ARM_SVE);
    if (sme)
        exercise(pid, ui, NT_ARM_SSVE);
    _UPT_destroy(ui);
    assert(ptrace(PTRACE_CONT, pid, NULL, (void *)(uintptr_t)SIGKILL) == 0);
    assert(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status));
    return 0;
}
