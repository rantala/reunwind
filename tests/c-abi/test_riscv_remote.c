/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Remote RV64 fixture for the generic libunwind-riscv.so.11, hosted on x86-64 and run
   natively under QEMU, with perf-style callbacks at addresses above 4 GiB.
   - Evaluates the vector CFA from test_riscv_vector_cfi.c through the register callback
     with and without a captured vlenb. The PTRACE_VECTOR build reads it through
     libunwind-ptrace and an interposed ptrace(2) (`riscv-companion-vlenb`).
   - Samples each instruction of ordinary and compressed prologues and epilogues without
     CFI, checking SP, s0, the return address and its save location. Also covers Zcb ALU
     instructions (`c.mul`, `c.not`) and reserved `LOAD` `funct3 = 7`
     (`riscv-prologue-unknown-insn`). Two consecutive frames test a return address at the
     end of the symbol.
   - With a valid DWARF row or a scanned prologue and a truncated stack, negative accessor
     errors propagate even when the link register is readable; a failed scanned prologue
     leaves SP, RA and saved registers unchanged so retrying after the error recovers.
   - A short read that returns positive 1 and clears the saved PC ends the walk as in
     Linux perf. Nonzero or untouched words (-UNW_EUNSPEC) and status 2 (-UNW_ENOMEM)
     are rejected. A short instruction fetch aborts the prologue scan.
   - A stop from get_proc_name or the signal-trampoline probe ends the walk
     (`fallback-stop-unwind`).
   - A caller without CFI does not reuse the RA slot that supplied its own PC
     (`riscv-consumed-ra`). The pin reports that frame twice.
   - Also covers the zRS return column, register-state replay, resume and name lookups.
   - Mirrors RV64 Zicfiss (`DW_CFA_expression ra: DW_OP_bregx 4113, 0`) to confirm
     a missing `ssp` stops with `-UNW_EBADREG` instead of fabricating a caller from
     `x1` (`expression-unknown-register`), and a supplied `ssp` recovers `ra` from
     the shadow stack once before stopping with `-UNW_EBADREG` if `ssp` is not updated.
   - A registered DYNAMIC procedure is reported by IP and for a cursor
     (test_remote_dynamic.h, `remote-dyn-cursor-proc-info`).
   - Only a zero accessor status is a success, and an unreadable or rejected
     register prevents resume (test_remote_access.h, `remote-resume-errors`).
   A second frame uses captured fs0 (`riscv-fp-register-source`).
   `--pinned` skips the vector CFA, the stricter short-read checks, the stop and the
   resume errors, and maps Zicfiss column 4113 to hardwired-zero `x0`. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind-riscv.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_alloc.h"
#include "test_remote_access.h"
#include "test_remote_dynamic.h"

#ifdef PTRACE_VECTOR
#include <elf.h>
#include <errno.h>
#include <libunwind-ptrace.h>
#include <stdarg.h>
#include <sys/ptrace.h>
#include <sys/uio.h>

#ifndef NT_RISCV_VECTOR
#define NT_RISCV_VECTOR 0x901 /* Linux UAPI linux/elf.h */
#endif

/* Linux UAPI asm/ptrace.h, __riscv_v_regset_state. Keep vl distinct
   from vlenb. Short reads and inactive state must leave the output alone. */
static uint64_t header[] = {0, 3, 0, 0, 0};
static size_t returned;
static void *tracee;

#ifdef __GLIBC__
long ptrace(enum __ptrace_request request, ...)
#else
long ptrace(int request, ...)
#endif
{
    assert(request == PTRACE_GETREGSET);
    va_list ap;
    va_start(ap, request);
    assert(va_arg(ap, int) == 1);
    assert(va_arg(ap, unsigned long) == NT_RISCV_VECTOR);
    struct iovec *io = va_arg(ap, struct iovec *);
    va_end(ap);
    assert(io->iov_len == sizeof(header));
    if (!returned) {
        errno = ENODATA;
        return -1;
    }
    memcpy(io->iov_base, header, returned);
    io->iov_len = returned;
    return 0;
}

static void check_vector_header(void)
{
    /* RISC-V psABI, DWARF Register Numbers, vlenb. Linux supports Zve32x through RISCV_MAX_VLENB. */
    const int reg = 4096 + 0xc22;
    const unsigned lengths[] = {0, 2, 4, 8, 16, 24, 32, 8192, 16384};
    unw_word_t word = 123;
    assert(_UPT_access_reg(NULL, reg, &word, 1, tracee) == -UNW_EREADONLYREG);
    header[4] = 16;
    returned = 0;
    assert(_UPT_access_reg(NULL, reg, &word, 0, tracee) == -UNW_EBADREG && word == 123);
    returned = sizeof(header) - 1;
    assert(_UPT_access_reg(NULL, reg, &word, 0, tracee) == -UNW_EBADREG && word == 123);
    returned = sizeof(header);
    for (size_t i = 0; i < sizeof(lengths) / sizeof(*lengths); ++i) {
        unsigned n = lengths[i];
        header[4] = n;
        word = 123;
        int rc = _UPT_access_reg(NULL, reg, &word, 0, tracee);
        if (n == 4 || n == 8 || n == 16 || n == 32 || n == 8192)
            assert(!rc && word == n);
        else
            assert(rc == -UNW_EBADREG && word == 123);
    }
}
#endif

/* libunwind-riscv.h and the RV64 GNU/Linux ABI baseline. The context type
   depends on the host's ucontext_t and is unused for remote unwinding. */
_Static_assert(sizeof(unw_word_t) == 8, "RV64 word size");
_Static_assert(sizeof(unw_cursor_t) == 32768, "RV64 cursor size");
_Static_assert(_Alignof(unw_cursor_t) == 8, "RV64 cursor alignment");
_Static_assert(sizeof(unw_proc_info_t) == 72, "RV64 procedure info size");
_Static_assert(offsetof(unw_proc_info_t, unwind_info) == 56, "RV64 unwind info offset");
_Static_assert(sizeof(unw_save_loc_t) == 24, "RV64 save location size");
_Static_assert(sizeof(unw_dyn_info_t) == 80, "RV64 dynamic info size");
_Static_assert(sizeof(unw_accessors_t) == 88, "RV64 accessor table size");
_Static_assert(offsetof(unw_accessors_t, access_fpreg) == 40, "RV64 FP accessor offset");
_Static_assert(_Generic((unw_fpreg_t)0, double: 1, default: 0), "RV64D FP register type");
_Static_assert(UNW_REG_IP == 64 && UNW_REG_SP == 2, "RV64 IP and SP numbers");

/* libunwind's remote table extension, also declared by Linux perf. */
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                             unw_proc_info_t *, int, void *);

/* Use addresses above 4 GiB to catch truncation to 32-bit words. */
#define ADDRESS_BASE UINT64_C(0x100000000)
#define CODE_START (ADDRESS_BASE + 0x1000)
#define CODE_END (ADDRESS_BASE + 0x1100)
#define STOPPED_PC (ADDRESS_BASE + 0x1020)
#define CFI_ADDR (ADDRESS_BASE + 0x4000)
#define TABLE_ADDR (ADDRESS_BASE + 0x4100)
#define STACK_ADDR (ADDRESS_BASE + 0x8000)
#define SAVED_FP (ADDRESS_BASE + 0x9000)
#define INCOMING_RA (ADDRESS_BASE + 0x1934)

/* DWARF 5 §6.4 and LSB Core 5.0 §10.5. The CIE uses pcrel/sdata4 FDE
   addresses and CFA = sp + 32. The FDE saves x8 at CFA - 32, x1 (the
   return address) at CFA - 24 (RISC-V psABI, Register Convention). At STOPPED_PC,
   it saves f8 (fs0) at CFA - 16 and marks a1 undefined. It leaves a0 alone. */
static const unsigned char eh_frame[] = {
    0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
    1, 0x78, 1, 1, 0x1b,  0x0c, 2, 32,
    0x18, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xcf, 0xff, 0xff,
    0, 1, 0, 0,  0,  0x88, 4,  0x81, 3,  0x60,  0xa8, 2,  0x07, 11, 0, 0,
    0, 0, 0, 0,  0, 0, 0, 0,
};

/* RISC-V psABI, DWARF Register Numbers. The zRS CIE names the alternate return column 64.
   The signal FDE saves x1 at CFA - 16 and column 64 at CFA - 8. */
static const unsigned char signal_eh_frame[] = {
    0x14, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 'S', 0,
    1, 0x78, 64, 1, 0x1b,  0x0c, 2, 16,  0, 0, 0,
    0x14, 0, 0, 0,  0x1c, 0, 0, 0,  0xe0, 0xcf, 0xff, 0xff,
    0, 1, 0, 0,  0,  0x81, 2,  0x05, 64, 1,  0, 0,
    0, 0, 0, 0,  0, 0, 0, 0,
};

struct fixture {
    unw_word_t regs[UNW_RISCV_PC + 1];
    unw_word_t stack[9]; /* Aligned SP when the final ra slot falls just outside. */
    unsigned char code[CODE_END - CODE_START];
    unw_word_t vlenb;
    unw_word_t ssp;
    int stack_error;
    int stack_keep_value;
    unw_word_t stack_error_value;
    int code_short_read;
    unw_fpreg_t fpreg;
    const unsigned char *cfi;
    size_t cfi_size;
    int32_t fde_offset;
    unw_word_t last_lookup_ip;
    int refuse_lookup;
    int resume_calls;
    unw_word_t stop_at; /* access_mem refuses this word */
};

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (f->stop_at && addr == f->stop_at)
        return -UNW_ESTOPUNWIND;
    if (addr >= STACK_ADDR && addr <= STACK_ADDR + sizeof(f->stack) - sizeof(*value)) {
        char *slot = (char *)f->stack + (addr - STACK_ADDR);
        if (write)
            memcpy(slot, value, sizeof(*value));
        else
            memcpy(value, slot, sizeof(*value));
        return 0;
    }
    if (write)
        return -UNW_EREADONLYREG;
    if (addr == STACK_ADDR + sizeof(f->stack) && f->stack_error) {
        if (!f->stack_keep_value)
            *value = f->stack_error_value;
        return f->stack_error;
    }

    /* .eh_frame_hdr pair data-relative to CFI_ADDR, LSB Core 5.0 §10.5. */
    const int32_t table[] = {-0x3000, f->fde_offset};
    if (addr >= CFI_ADDR && addr <= CFI_ADDR + f->cfi_size - sizeof(*value))
        memcpy(value, f->cfi + (addr - CFI_ADDR), sizeof(*value));
    else if (addr == TABLE_ADDR)
        memcpy(value, table, sizeof(*value));
    else if (f->refuse_lookup && addr >= CODE_START && addr <= CODE_END - sizeof(*value)) {
        if (f->code_short_read) {
            *value = 0;
            return 1;
        }
        memcpy(value, f->code + (addr - CODE_START), sizeof(*value));
    } else if (addr >= CODE_START && addr <= CODE_END + 8)
        /* Two RV64I NOPs (RISC-V Unprivileged ISA 20260120 §2.4.3). */
        *value = UINT64_C(0x0000001300000013);
    else
        return -UNW_EINVAL;
    return 0;
}

static int access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    /* RISC-V psABI, DWARF Register Numbers: CSR vlenb occupies column 4096 + 0xc22. */
    if (reg == 4096 + 0xc22 && !write) {
#ifdef PTRACE_VECTOR
        header[4] = f->vlenb;
        return _UPT_access_reg(as, reg, value, 0, tracee);
#else
        if (!f->vlenb)
            return -UNW_EBADREG;
        *value = f->vlenb;
        return 0;
#endif
    }
    /* RISC-V psABI, DWARF Register Numbers: CSR ssp (Zicfiss) occupies column 4096 + 0x011. */
    if (reg == 4096 + 0x011 && !write) {
        if (!f->ssp)
            return -UNW_EBADREG;
        *value = f->ssp;
        return 0;
    }
    /* Linux perf samples x1–x31 and PC. It does not provide x0. */
    if ((reg < UNW_RISCV_X1 || reg > UNW_RISCV_X31) && reg != UNW_RISCV_PC)
        return -UNW_EBADREG;
    if (write)
        f->regs[reg] = *value;
    else
        *value = f->regs[reg];
    return 0;
}

static int access_fpreg(unw_addr_space_t as, unw_regnum_t reg, unw_fpreg_t *value,
                        int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (reg != UNW_RISCV_F8)
        return -UNW_EBADREG;
    if (write)
        f->fpreg = *value;
    else
        *value = f->fpreg;
    return 0;
}

static int find_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                          int need_unwind_info, void *arg)
{
    struct fixture *f = arg;
    unw_dyn_info_t di = {
        .start_ip = CODE_START,
        .end_ip = CODE_END,
        .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .u.rti = {.segbase = CFI_ADDR, .table_len = 1, .table_data = TABLE_ADDR},
    };
    f->last_lookup_ip = ip;
    if (f->refuse_lookup < 0)
        return f->refuse_lookup;
    if (f->refuse_lookup || ip < CODE_START || ip >= CODE_END)
        return -UNW_ENOINFO;
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need_unwind_info, arg);
}

static void put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as;
    (void)pi;
    (void)arg;
}

static int get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
    (void)as;
    (void)addr;
    (void)arg;
    return -UNW_ENOINFO;
}

static unw_word_t reg_value(unw_cursor_t *cursor, unw_regnum_t reg)
{
    unw_word_t value = 0;
    assert(unw_get_reg(cursor, reg, &value) == 0);
    return value;
}

static int copy_metadata(unw_word_t ip, char *buf, size_t len, unw_word_t *offset,
                         const char *name)
{
    if (ip < CODE_START || ip >= CODE_END)
        return -UNW_ENOINFO;
    *offset = ip - CODE_START;
    if (strlen(name) >= len)
        return -UNW_ENOMEM;
    strcpy(buf, name);
    return 0;
}

static int get_proc_name(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                         unw_word_t *offset, void *arg)
{
    (void)as;
    assert(arg != NULL);
    return copy_metadata(ip, buf, len, offset, "workload");
}

static int stop_proc_name(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                          unw_word_t *offset, void *arg)
{
    (void)as; (void)ip; (void)buf; (void)len; (void)offset; (void)arg;
    return -UNW_ESTOPUNWIND;
}

static int get_elf_filename(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                            unw_word_t *offset, void *arg)
{
    (void)as;
    assert(arg != NULL);
    return copy_metadata(ip, buf, len, offset, "/guest/workload");
}

static struct fixture normal_frame(void)
{
    return (struct fixture){
        .regs = {
            [UNW_RISCV_PC] = STOPPED_PC,
            [UNW_RISCV_X1] = INCOMING_RA,
            [UNW_RISCV_X2] = STACK_ADDR,
            [UNW_RISCV_X3] = 0x3040,
            [UNW_RISCV_X4] = 0x4050,
            [UNW_RISCV_X9] = 0x9060,
            [UNW_RISCV_X10] = 0xa070,
            [UNW_RISCV_X11] = 0xb080,
        },
        /* IEEE 754 binary64 representation of 3.125 in the f8 spill slot. */
        .stack = {SAVED_FP, CODE_END, UINT64_C(0x4009000000000000)},
        .fpreg = 1.5,
        .cfi = eh_frame,
        .cfi_size = sizeof(eh_frame),
        .fde_offset = 20,
    };
}

static void check_vector_cfa(unw_addr_space_t as)
{
    /* Clang's sp + 32 + 1 * vlenb expression from test_riscv_vector_cfi.c.
       DWARF 5 §6.4.2.3 defines DW_CFA_def_cfa_expression. The CIE
       supplies the default return address in x1 (RISC-V psABI, DWARF Register Numbers). */
    static const unsigned char vector_frame[] = {
        0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
        1, 0x78, 1, 1, 0x1b,  0x0c, 2, 32,
        0x1c, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xcf, 0xff, 0xff,
        0, 1, 0, 0,  0,  0x0f, 0x0d, 0x72, 0, 0x11, 32, 0x22,
        0x11, 1, 0x92, 0xa2, 0x38, 0, 0x1e, 0x22,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    struct fixture f = normal_frame();
    f.cfi = vector_frame;
    f.cfi_size = sizeof(vector_frame);
    for (unsigned bytes = 0; bytes <= 32; bytes += 16) {
        f.vlenb = bytes;
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == (bytes ? 1 : -UNW_EBADREG));
        assert(reg_value(&cursor, UNW_REG_IP) == (bytes ? INCOMING_RA : STOPPED_PC));
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + (bytes ? 32 + bytes : 0));
    }
}

static void check_unwind(unw_addr_space_t as, int pinned)
{
    struct fixture f = normal_frame();
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    assert(reg_value(&cursor, UNW_RISCV_X1) == INCOMING_RA);
    assert(reg_value(&cursor, UNW_RISCV_X0) == 0);
    assert(reg_value(&cursor, UNW_RISCV_X10) == 0xa070);
    assert(reg_value(&cursor, UNW_RISCV_X11) == 0xb080);

    unw_save_loc_t loc;
    assert(unw_get_save_loc(&cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_REG_IP);

    unw_fpreg_t fpreg;
    assert(unw_is_fpreg(UNW_RISCV_F8));
    assert(!unw_is_fpreg(UNW_RISCV_X1));
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fpreg) == -UNW_EBADREG);
    assert(unw_set_fpreg(&cursor, UNW_RISCV_F8, -6.25) == -UNW_EBADREG);

    unw_proc_info_t pi;
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(pi.start_ip == CODE_START && pi.end_ip == CODE_END);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CODE_END);
    assert(reg_value(&cursor, UNW_RISCV_CFA) == STACK_ADDR + 32);
    assert(reg_value(&cursor, UNW_RISCV_X8) == SAVED_FP);
    assert(reg_value(&cursor, UNW_RISCV_X0) == 0);
    assert(reg_value(&cursor, UNW_RISCV_X3) == 0x3040);
    assert(reg_value(&cursor, UNW_RISCV_X4) == 0x4050);
    assert(reg_value(&cursor, UNW_RISCV_X9) == 0x9060);
    assert(reg_value(&cursor, UNW_RISCV_X10) == 0xa070);
    unw_word_t value;
    assert(unw_get_reg(&cursor, UNW_RISCV_X11, &value) == -UNW_EBADREG);
    assert(unw_is_signal_frame(&cursor) == 0);

    assert(unw_get_save_loc(&cursor, UNW_RISCV_X8, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR);
    assert(unw_get_save_loc(&cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_REG_IP);
    assert(unw_get_save_loc(&cursor, UNW_RISCV_X1, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR + 8);
    assert(unw_get_save_loc(&cursor, UNW_RISCV_F8, &loc) == 0);
    assert(loc.type == UNW_SLT_NONE);
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fpreg) == 0 && fpreg == 3.125);
    assert(unw_set_fpreg(&cursor, UNW_RISCV_F8, -6.25) == 0);
    assert(f.stack[2] == UINT64_C(0xc019000000000000));
    /* The return PC equals the FDE's exclusive end. The call lies inside the FDE. */
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(pi.start_ip == CODE_START && pi.end_ip == CODE_END);
    assert(unw_step(&cursor) == 0);

    /* riscv-consumed-ra: the caller has no CFI and no symbol, so the RA slot
       that supplied its PC describes no further caller. The pin repeats the
       frame once. */
    f = normal_frame();
    f.stack[1] = INCOMING_RA;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
    if (pinned) {
        assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 32);
    }
    assert(unw_step(&cursor) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == 0);

    /* A short perf stack sample ends just before the saved RA. The FDE
       still describes the frame. Falling back to x1 would invent a caller. */
    f = normal_frame();
    f.regs[UNW_REG_SP] = STACK_ADDR + sizeof(f.stack) - sizeof(f.stack[0]);
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == -UNW_EINVAL);
    f.stack_error = -UNW_EUNSPEC;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == -UNW_EUNSPEC);

    /* perf's access_dso_mem returns positive 1 on a short read and
       __libunwind__access_mem clears the word (util/unwind-libunwind.c).
       A zero PC ends the walk without discarding the collected frames. */
    f.stack_error = 1;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == 0);
    assert(reg_value(&cursor, UNW_REG_SP) == f.regs[UNW_REG_SP] + 32);

    /* Guard the narrow perf short-read rule: require rc == 1 with an explicit
       cleared word; reject nonzero/untouched words or other positive statuses. */
    if (!pinned) {
        f.stack_error = 1;
        f.stack_error_value = 0x1234;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_EUNSPEC);

        f.stack_error_value = 0;
        f.stack_keep_value = 1;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_EUNSPEC);

        f.stack_keep_value = 0;
        f.stack_error = 2;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_ENOMEM);
    }
}

/* A step that failed in a scanned prologue leaves PC, SP and RA of the frame alone.
   libunwind has advanced SP and consumed RA by then. */
static void check_unmoved(unw_cursor_t *cursor, const struct fixture *f)
{
    unw_save_loc_t loc;
    assert(reg_value(cursor, UNW_REG_IP) == f->regs[UNW_REG_IP]);
    assert(reg_value(cursor, UNW_REG_SP) == f->regs[UNW_REG_SP]);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_RISCV_PC);
    assert(unw_get_save_loc(cursor, UNW_RISCV_X1, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_RISCV_X1);
}

static void check_prologue(unw_addr_space_t as, int pinned)
{
    /* RISC-V Unprivileged ISA 20260120 §§2.4, 2.5.1, 4.3, 28.3.1, 28.4, 28.5.2,
       28.8 and ch. 36. Same LP64D frame using ordinary and compressed instructions:
       addi sp,sp,-32; sd ra,24(sp); sd s0,16(sp); addi s0,sp,32; jalr a0;
       ld ra,24(sp); ld s0,16(sp); addi sp,sp,32; ret. */
    static const uint32_t full[] = {
        0xfe010113, 0x00113c23, 0x00813823, 0x02010413, 0x000500e7,
        0x01813083, 0x01013403, 0x02010113, 0x00008067,
    };
    static const uint16_t compressed[] = {
        0x1101, 0xec06, 0xe822, 0x1000, 0x9502, 0x60e2, 0x6442, 0x6105, 0x8082,
    };
    if (!pinned) {
        /* ADDI sp,sp,-8 would imply a misaligned caller. Use the link register. */
        struct fixture f = normal_frame();
        f.refuse_lookup = 1;
        f.regs[UNW_REG_IP] = CODE_START + 4;
        memcpy(f.code, (uint32_t[]){0xff810113}, 4);
        unw_cursor_t c;
        assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
        assert(reg_value(&c, UNW_REG_IP) == INCOMING_RA);
        assert(reg_value(&c, UNW_REG_SP) == STACK_ADDR);
    }
    for (size_t width = 2; width <= 4; width += 2) {
        struct fixture f = normal_frame();
        f.refuse_lookup = 1;
        f.stack[2] = SAVED_FP;
        f.stack[3] = CODE_END;
        if (width == 2)
            memcpy(f.code, compressed, sizeof(compressed));
        else
            memcpy(f.code, full, sizeof(full));
        for (size_t i = 0; i < sizeof(full) / sizeof(*full); ++i) {
            f.regs[UNW_REG_IP] = CODE_START + i * width;
            unw_cursor_t cursor;
            assert(unw_init_remote(&cursor, as, &f) == 0);
            assert(unw_step(&cursor) == 1);
            int spilled = i >= 2 && i < 6;
            assert(reg_value(&cursor, UNW_REG_IP) == (spilled ? CODE_END : INCOMING_RA));
            assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + (i && i < 8 ? 32 : 0));
            assert(reg_value(&cursor, UNW_RISCV_X8) == (i >= 3 && i < 7 ? SAVED_FP : 0));
            unw_save_loc_t loc;
            assert(unw_get_save_loc(&cursor, UNW_REG_IP, &loc) == 0);
            if (spilled)
                assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR + 24);
            else
                assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_RISCV_X1);
            assert(unw_get_save_loc(&cursor, UNW_RISCV_X1, &loc) == 0);
            assert(loc.type == UNW_SLT_NONE);
        }
    }

    /* Two frames without CFI. The first return PC is one past the symbol.
       Lookup must use PC - 1 and the second scan must include the final
       C.JALR. Fill the intervening code with C.NOP (§28.5.5). */
    struct fixture f = normal_frame();
    f.refuse_lookup = 1;
    for (size_t i = 0; i < sizeof(f.code); i += 2)
        f.code[i] = 1;
    memcpy(f.code, compressed, 4);
    memcpy(f.code + sizeof(f.code) - 2, &compressed[4], 2);
    f.stack[3] = CODE_END;
    f.stack[7] = INCOMING_RA;
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == CODE_END);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 64);
    assert(unw_step(&cursor) == 0);

    /* A branch makes even the preceding allocation and save uncertain.
       C.BEQZ s0,0 (RISC-V Unprivileged ISA 20260120 §§28.4, 28.8). */
    const uint16_t branch = 0xc001;
    memcpy(f.code + 4, &branch, sizeof(branch));
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);

    /* Zcb ALU instructions (RISC-V Unprivileged ISA 20260120 §29.5.4) must not cancel
       the prologue scan: c.addi sp,-32; c.sdsp ra,24(sp); c.sdsp s0,16(sp);
       c.mul a0,a1; c.not a0. */
    static const uint16_t zcb[] = {0x1101, 0xec06, 0xe822, 0x9d4d, 0x9d75};
    f = normal_frame();
    f.refuse_lookup = 1;
    f.stack[2] = SAVED_FP;
    f.stack[3] = CODE_END;
    memcpy(f.code, zcb, sizeof(zcb));
    f.regs[UNW_REG_IP] = CODE_START + sizeof(zcb);
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CODE_END);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 32);
    assert(reg_value(&cursor, UNW_RISCV_X8) == SAVED_FP);

    /* riscv-prologue-unknown-insn: LOAD with funct3 = 7 cancels the scan. */
    if (!pinned) {
        const uint32_t reserved_load = 0x00007503u;
        memcpy(f.code + 4, &reserved_load, sizeof(reserved_load));
        f.regs[UNW_REG_IP] = CODE_START + 8;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == 1);
        assert(reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    }

    /* get_proc_name is optional (unw_create_addr_space(3)). */
    unw_accessors_t accessors = *unw_get_accessors(as);
    accessors.get_proc_name = NULL;
    unw_addr_space_t unnamed = unw_create_addr_space(&accessors, 0);
    assert(unnamed != NULL);
    f.regs[UNW_REG_IP] = CODE_START + 4;
    assert(unw_init_remote(&cursor, unnamed, &f) == 0);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    assert(unw_step(&cursor) == 0);
    unw_destroy_addr_space(unnamed);

    /* Deviation fallback-stop-unwind: a stop from get_proc_name ends the
       walk instead of falling back to the live ra. */
    if (!pinned) {
        accessors.get_proc_name = stop_proc_name;
        unw_addr_space_t stopping = unw_create_addr_space(&accessors, 0);
        assert(stopping != NULL);
        assert(unw_init_remote(&cursor, stopping, &f) == 0);
        assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
        assert(reg_value(&cursor, UNW_REG_IP) == CODE_START + 4);
        unw_destroy_addr_space(stopping);
    }

    /* The same stop from the signal-trampoline probe, before any CFI lookup. */
    if (!pinned) {
        f = normal_frame();
        f.stop_at = STOPPED_PC;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
        assert(unw_is_signal_frame(&cursor) == -UNW_ESTOPUNWIND);
        assert(!f.last_lookup_ip && reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
        f.stop_at = 0;
        assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == CODE_END);
    }

    /* A short perf stack sample ending at a prologue-saved RA slot must match
       the DWARF saved-PC behavior: negative errors propagate without advancing SP
       or consuming RA (so retrying after a transient error succeeds), while status 1
       with a cleared word ends the walk cleanly. */
    f = normal_frame();
    f.refuse_lookup = 1;
    memcpy(f.code, compressed, sizeof(compressed));
    f.regs[UNW_REG_IP] = CODE_START + 4; /* after c.addi sp,-32; c.sdsp ra,24(sp) */
    f.regs[UNW_REG_SP] = STACK_ADDR + sizeof(f.stack) - 24;
    unw_save_loc_t loc;

    f.stack_error = -UNW_EINVAL;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == -UNW_EINVAL);
    if (!pinned) check_unmoved(&cursor, &f);

    f.stack_error = -UNW_EUNSPEC;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == -UNW_EUNSPEC);
    if (!pinned) check_unmoved(&cursor, &f);
    /* Retrying on the same cursor after the error switches to a clean stop does not double-advance SP. */
    f.stack_error = 1;
    if (!pinned) {
        assert(unw_step(&cursor) == 0);
        assert(reg_value(&cursor, UNW_REG_IP) == 0);
        assert(reg_value(&cursor, UNW_REG_SP) == f.regs[UNW_REG_SP] + 32);
    }

    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == 0);
    assert(reg_value(&cursor, UNW_REG_SP) == f.regs[UNW_REG_SP] + 32);
    assert(unw_get_save_loc(&cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR + sizeof(f.stack));
    assert(unw_get_save_loc(&cursor, UNW_RISCV_X1, &loc) == 0 && loc.type == UNW_SLT_NONE);
    assert(unw_step(&cursor) == 0);

    if (!pinned) {
        f.stack_error = 1;
        f.stack_error_value = 0x1234;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_EUNSPEC);

        f.stack_error_value = 0;
        f.stack_keep_value = 1;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_EUNSPEC);

        f.stack_keep_value = 0;
        f.stack_error = 2;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == -UNW_ENOMEM);
    }

    /* A short read during prologue instruction fetch must abort scanning rather
       than decoding zeroed bytes, leaving the one-shot live-RA fallback intact. */
    f = normal_frame();
    f.refuse_lookup = 1;
    f.code_short_read = 1;
    f.regs[UNW_REG_IP] = CODE_START + 4;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == INCOMING_RA);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
}

static void check_signal_return_column(unw_addr_space_t as, int pinned)
{
    struct fixture f = {
        .regs = {
            [UNW_RISCV_PC] = STOPPED_PC,
            [UNW_RISCV_X1] = INCOMING_RA,
            [UNW_RISCV_X2] = STACK_ADDR,
        },
        .stack = {INCOMING_RA + 8, CODE_END},
        .cfi = signal_eh_frame,
        .cfi_size = sizeof(signal_eh_frame),
        .fde_offset = 24,
    };
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CODE_END);
    assert(reg_value(&cursor, UNW_RISCV_X1) == INCOMING_RA + 8);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);

    unw_save_loc_t loc;
    assert(unw_get_save_loc(&cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR + 8);
    assert(unw_get_save_loc(&cursor, UNW_RISCV_X1, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR);

    /* A signal continuation uses its exact PC, which is outside the FDE. */
    unw_proc_info_t pi;
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(f.last_lookup_ip == CODE_END);
    assert(pi.start_ip == CODE_END && pi.end_ip == CODE_END + 1);

    if (pinned) return;
    /* A perf short read (rc == 1, cleared word) at a signal CFI saved PC slot must
       end the walk cleanly without synthesizing a PC = 0 frame or recovering RA. */
    f.regs[UNW_RISCV_X2] = STACK_ADDR + sizeof(f.stack) - 8;
    f.stack_error = 1;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
}

static void check_zicfiss_stop(unw_addr_space_t as, int pinned)
{
    /* Mirrors perf-backtrace-test-progs src/riscv64/zicfiss.S:
       CFA = sp + 16, DW_CFA_expression ra: DW_OP_bregx 4113 (ssp, CSR 0x011 + 4096), 0. */
    static const unsigned char zicfiss_eh_frame[] = {
        0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
        1, 0x78, 1, 1, 0x1b,  0x0c, 2, 16,
        0x18, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xcf, 0xff, 0xff,
        0, 1, 0, 0,  0,  0x10, 0x01, 0x04, 0x92, 0x91, 0x20, 0x00,  0, 0, 0, 0,
        0, 0, 0, 0,  0, 0, 0, 0,
    };
    struct fixture f = {
        .regs = {
            [UNW_RISCV_PC] = STOPPED_PC,
            [UNW_RISCV_X1] = INCOMING_RA,
            [UNW_RISCV_X2] = STACK_ADDR,
            [UNW_RISCV_X8] = 0,
        },
        .stack = {0, CODE_END},
        .cfi = zicfiss_eh_frame,
        .cfi_size = sizeof(zicfiss_eh_frame),
        .fde_offset = 20,
    };
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    /* expression-unknown-register: libunwind maps column 4113 to X0 (hardwired
       0), turning DWARF_MEM_LOC(0) into DWARF_NULL_LOC (end-of-stack IP = 0). */
    int rc = unw_step(&cursor);
    assert(rc == (pinned ? 0 : -UNW_EBADREG));
    assert(reg_value(&cursor, UNW_REG_IP) == (pinned ? 0 : STOPPED_PC));
    assert(reg_value(&cursor, UNW_REG_SP) == (pinned ? STACK_ADDR + 16 : STACK_ADDR));

    if (!pinned) {
        /* When the accessor supplies Zicfiss ssp (column 4113), recover ra from the shadow stack. */
        f.stack[2] = CODE_END;
        f.ssp = STACK_ADDR + 16;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == 1);
        assert(reg_value(&cursor, UNW_REG_IP) == CODE_END);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);

        /* Re-entering the same Zicfiss FDE without an ssp update rule must not reuse
           the captured ssp and loop forever. */
        f.stack[2] = STOPPED_PC;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == 1);
        assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);
        assert(unw_step(&cursor) == -UNW_EBADREG);
        assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);
    }
}

struct captured_state {
    void *data;
    int rows;
    int callback_error;
};

static int save_reg_state(void *token, void *data, size_t size, unw_word_t start, unw_word_t end)
{
    struct captured_state *state = token;
    ++state->rows;
    if (state->callback_error)
        return state->callback_error;
    if (start <= STOPPED_PC && STOPPED_PC < end) {
        assert(start == STOPPED_PC && end == CODE_END);
        assert(state->data == NULL && size != 0);
        state->data = malloc(size);
        assert(state->data != NULL);
        memcpy(state->data, data, size);
    }
    return 0;
}

static int resume_frame(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    (void)cursor;
    ++f->resume_calls;
    assert(f->regs[UNW_REG_IP] == CODE_START);
    assert(f->regs[UNW_REG_SP] == STACK_ADDR + 32);
    assert(f->regs[UNW_RISCV_X8] == SAVED_FP);
    assert(f->regs[UNW_RISCV_X11] == 0xb080);
    assert(f->fpreg == 3.125);
    return -UNW_ESTOPUNWIND;
}

static void check_reg_state_and_resume(unw_addr_space_t as, int pinned)
{
    struct fixture f = normal_frame();
    unw_cursor_t cursor;
    assert(unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
    assert(unw_init_remote(&cursor, as, &f) == 0);

    struct captured_state aborted = {.callback_error = -UNW_ESTOPUNWIND};
    assert(unw_reg_states_iterate(&cursor, save_reg_state, &aborted) == -UNW_ESTOPUNWIND);
    assert(aborted.rows == 1);
    struct captured_state saved = {0};
    assert(unw_reg_states_iterate(&cursor, save_reg_state, &saved) == 0);
    assert(saved.rows == 2 && saved.data != NULL);

    /* A copied state remains usable after the CFI lookup becomes unavailable. */
    f.refuse_lookup = 1;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    struct captured_state missing = {0};
    assert(unw_reg_states_iterate(&cursor, save_reg_state, &missing) == -UNW_ENOINFO);
    assert(missing.rows == 0);
    assert(unw_apply_reg_state(&cursor, saved.data) == 1);
    free(saved.data);
    assert(reg_value(&cursor, UNW_REG_IP) == CODE_END);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 32);
    unw_fpreg_t fpreg;
    assert(unw_get_fpreg(&cursor, UNW_RISCV_F8, &fpreg) == 0 && fpreg == 3.125);

    assert(unw_set_reg(&cursor, UNW_REG_SP, STACK_ADDR) == -UNW_EREADONLYREG);
    assert(unw_set_reg(&cursor, UNW_RISCV_X11, 0) == -UNW_EBADREG);
    assert(unw_set_reg(&cursor, UNW_REG_IP, CODE_START) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == CODE_START);
    assert(f.regs[UNW_REG_IP] == STOPPED_PC && f.stack[1] == CODE_END);
    if (!pinned) {
        /* remote-resume-errors: the saved s0 is unreadable. */
        f.stop_at = STACK_ADDR;
        assert(unw_resume(&cursor) == -UNW_ESTOPUNWIND && f.resume_calls == 0);
        assert(f.regs[UNW_REG_IP] == STOPPED_PC && f.regs[UNW_REG_SP] == STACK_ADDR);
        f.stop_at = 0;
    }
    assert(unw_resume(&cursor) == -UNW_ESTOPUNWIND);
    assert(f.resume_calls == 1);
}

static void check_metadata(unw_addr_space_t as, int pinned)
{
    struct fixture f = normal_frame();
    unw_cursor_t cursor;
    unw_proc_info_t pi;
    const size_t name_len = 32;
    char *name = test_alloc(name_len);
    unw_word_t offset;

    assert(strcmp(unw_regname(UNW_RISCV_F8), "f8") == 0);
    assert(strcmp(unw_regname(UNW_RISCV_PC + 1), "???") == 0);
    assert(strcmp(unw_strerror(UNW_EBADREG), "invalid error code") == 0);
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_get_proc_info_by_ip(as, STOPPED_PC, &pi, &f) == 0);
    assert(pi.start_ip == CODE_START && pi.end_ip == CODE_END);
    assert(unw_get_proc_info_by_ip(as, CODE_END, &pi, &f) == -UNW_ENOINFO);

    assert(unw_get_proc_name(&cursor, name, name_len, &offset) == 0);
    assert(strcmp(name, "workload") == 0 && offset == STOPPED_PC - CODE_START);
    char *one = test_alloc(1);
    assert(unw_get_proc_name_by_ip(as, CODE_START, one, 1, &offset, &f) == -UNW_ENOMEM);
    free(one);
    assert(unw_get_elf_filename(&cursor, name, name_len, &offset) == 0);
    assert(strcmp(name, "/guest/workload") == 0 && offset == STOPPED_PC - CODE_START);
    assert(unw_get_elf_filename_by_ip(as, CODE_END, name, name_len, &offset, &f) ==
           -UNW_ENOINFO);

    f.stack[1] = CODE_END - 4;
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CODE_END - 4);
    assert(unw_get_proc_name(&cursor, name, name_len, &offset) == 0);
    assert(offset == CODE_END - 4 - CODE_START);
    assert(unw_get_elf_filename(&cursor, name, name_len, &offset) == 0);
    assert(offset == CODE_END - 4 - CODE_START);

    /* A caller whose return PC equals CODE_END resolves at CODE_END - 1
       and adjusts the offset back to CODE_END on success only. */
    if (!pinned) {
        f = normal_frame();
        f.stack[1] = CODE_END;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == CODE_END);
        assert(unw_get_proc_name(&cursor, name, name_len, &offset) == 0);
        assert(strcmp(name, "workload") == 0 && offset == CODE_END - CODE_START);
        assert(unw_get_elf_filename(&cursor, name, name_len, &offset) == 0);
        assert(strcmp(name, "/guest/workload") == 0 && offset == CODE_END - CODE_START);
        char *short_buf = test_alloc(4);
        offset = 99;
        assert(unw_get_proc_name(&cursor, short_buf, 4, &offset) == -UNW_ENOMEM);
        assert(offset == CODE_END - 1 - CODE_START);
        offset = 99;
        assert(unw_get_elf_filename(&cursor, short_buf, 4, &offset) == -UNW_ENOMEM);
        assert(offset == CODE_END - 1 - CODE_START);
        free(short_buf);
    }
    f.regs[UNW_RISCV_PC] = CODE_START;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_get_proc_name(&cursor, name, name_len, &offset) == 0 && offset == 0);
    assert(unw_get_elf_filename(&cursor, name, name_len, &offset) == 0 && offset == 0);
    free(name);

    /* A missing RV64 procedure covers one byte at the exact cursor PC.
       The public unw_word_t end address wraps at the top of the address space. */
    f.regs[UNW_REG_IP] = UINT64_MAX;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(pi.start_ip == UINT64_MAX && pi.end_ip == 0);
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && strcmp(argv[1], "--pinned") == 0;
    unw_accessors_t accessors = {
        .find_proc_info = find_proc_info,
        .put_unwind_info = put_unwind_info,
        .get_dyn_info_list_addr = get_dyn_info_list_addr,
        .access_mem = access_mem,
        .access_reg = access_reg,
        .access_fpreg = access_fpreg,
        .resume = resume_frame,
        .get_proc_name = get_proc_name,
        .get_elf_filename = get_elf_filename,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as != NULL);
    assert(unw_get_accessors(as)->access_mem == access_mem);
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);

    if (!pinned) {
#ifdef PTRACE_VECTOR
        tracee = _UPT_create(1);
        assert(tracee);
        check_vector_header();
#endif
        check_vector_cfa(as);
#ifdef PTRACE_VECTOR
        _UPT_destroy(tracee);
#endif
        unw_flush_cache(as, 0, 0);
    }
    check_remote_dynamic(pinned, 0, 1, 0); /* remote-dyn-cursor-proc-info */
    if (!pinned) {
        check_remote_access(UNW_RISCV_X8);
        check_remote_resume(UNW_RISCV_PC);
    }
    check_unwind(as, pinned);
    if (!pinned) {
        /* RISC-V psABI, Floating-Point Register Convention, DWARF 5 §6.4.2.3. After the advance
           replace the final two rules with DW_CFA_register ra,fs0. */
        struct fixture f = normal_frame();
        unsigned char frame[sizeof(eh_frame)];
        memcpy(frame, eh_frame, sizeof(frame));
        memcpy(frame + 42, (unsigned char[]){0x09, 1, 40, 0}, 4);
        f.cfi = frame;
        f.regs[UNW_RISCV_PC] = CODE_START;
        f.stack[1] = STOPPED_PC + 4;
        unw_word_t saved = CODE_END;
        memcpy(&f.fpreg, &saved, sizeof(saved));
        unw_cursor_t c;
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_step(&c) == 1 && reg_value(&c, UNW_REG_IP) == STOPPED_PC + 4);
        assert(unw_step(&c) == 1 && reg_value(&c, UNW_REG_IP) == saved);
        unw_flush_cache(as, 0, 0);
    }
    unw_flush_cache(as, 0, 0);
    check_signal_return_column(as, pinned);
    unw_flush_cache(as, 0, 0);
    check_zicfiss_stop(as, pinned);
    unw_flush_cache(as, 0, 0);
    check_reg_state_and_resume(as, pinned);
    check_metadata(as, pinned);
    if (!pinned) {
        /* null-call-recovery: initial PC 0 recovers ra once and stops at 0. */
        struct fixture nf = normal_frame();
        nf.regs[UNW_RISCV_PC] = 0;
        nf.regs[UNW_RISCV_X1] = CODE_END;
        unw_cursor_t nc;
        assert(unw_init_remote(&nc, as, &nf) == 0);
        assert(unw_step(&nc) == 1 && reg_value(&nc, UNW_REG_IP) == CODE_END);
        assert(reg_value(&nc, UNW_REG_SP) == STACK_ADDR);
        nf.regs[UNW_RISCV_X1] = 0;
        assert(unw_init_remote(&nc, as, &nf) == 0);
        assert(unw_step(&nc) == 0 && unw_step(&nc) == 0);

        /* step-into-unmapped-code: find_proc_info returning perf's -EINVAL (-22)
           ends the walk cleanly without falling back to prologue/RA recovery. */
        struct fixture uf = normal_frame();
        uf.refuse_lookup = -22;
        assert(unw_init_remote(&nc, as, &uf) == 0);
        assert(unw_step(&nc) == 0);
        assert(reg_value(&nc, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(&nc, UNW_REG_SP) == STACK_ADDR);
    }
    check_prologue(as, pinned);
    unw_destroy_addr_space(as);
    puts("PASS: RV64 C ABI remote unwind");
    return 0;
}
