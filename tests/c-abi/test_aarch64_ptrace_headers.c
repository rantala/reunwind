/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* AArch64 libunwind-ptrace.so.0 VG check with an interposed ptrace(2) and
   no tracee. Simulate header-sized ptrace(2) reads, Linux arm64 sve.rst §7,
   for absent, inactive and malformed NT_ARM_SVE and NT_ARM_SSVE headers.
   Check both Linux inactive sizes and use only the active bank for VG,
   with distinct streaming and non-streaming vector lengths. */
#define _GNU_SOURCE
#include <asm/ptrace.h>
#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <libunwind-ptrace.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>

#ifndef NT_ARM_SSVE
#define NT_ARM_SSVE 0x40b /* Linux UAPI linux/elf.h */
#endif

static struct user_sve_header sve, ssve;

long ptrace(enum __ptrace_request request, ...)
{
    assert(request == PTRACE_GETREGSET);
    va_list ap;
    va_start(ap, request);
    (void)va_arg(ap, int);
    unsigned long note = va_arg(ap, unsigned long);
    struct iovec *io = va_arg(ap, struct iovec *);
    va_end(ap);
    assert(note == NT_ARM_SVE || note == NT_ARM_SSVE);
    struct user_sve_header *h = note == NT_ARM_SVE ? &sve : &ssve;
    if (!h->size) {
        errno = EINVAL;
        return -1;
    }
    assert(io->iov_len == sizeof(*h));
    memcpy(io->iov_base, h, sizeof(*h));
    return 0;
}

int main(void)
{
    void *ui = _UPT_create(1);
    assert(ui);
    unw_word_t vg;
    ssve = (struct user_sve_header){.size = sizeof(ssve), .vl = 64, .max_vl = 64,
                                    .max_size = SVE_PT_SIZE(4, SVE_PT_REGS_SVE)};
    assert(_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) == -UNW_EBADREG);
    sve = ssve;
    assert(_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) == -UNW_EBADREG);
    sve.size = 0;
    ssve.flags = SVE_PT_REGS_SVE;
    ssve.size = ssve.max_size;
    assert(!_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) && vg == 8);
    ssve.max_size--;
    assert(_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) == -UNW_EBADREG);
    sve = ssve;
    ssve.size = 0;
    sve.size = sizeof(sve) + 1;
    assert(_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) == -UNW_EBADREG);
    /* Linux arm64 ptrace.c, sve_init_header_from_task: inactive
       header.size was sizeof(pointer) until c3f83d021162 (Linux 7.3).
       Both versions return the full header on this GETREGSET request. */
    const unsigned int sizes[] = {8, sizeof(sve)};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        sve = (struct user_sve_header){.size = sizes[i], .vl = 32, .max_vl = 32,
            .max_size = SVE_PT_SIZE(2, SVE_PT_REGS_SVE)};
        ssve = (struct user_sve_header){.size = sizes[i], .vl = 64, .max_vl = 64,
            .max_size = SVE_PT_SIZE(4, SVE_PT_REGS_SVE)};
        assert(_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) == -UNW_EBADREG);
        sve.flags = SVE_PT_REGS_SVE;
        sve.size = sve.max_size;
        assert(!_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) && vg == 4);
        sve.flags = 0;
        sve.size = sizes[i];
        ssve.flags = SVE_PT_REGS_SVE;
        ssve.size = ssve.max_size;
        assert(!_UPT_access_reg(NULL, UNW_AARCH64_VG, &vg, 0, ui) && vg == 8);
    }
    _UPT_destroy(ui);
    return 0;
}
