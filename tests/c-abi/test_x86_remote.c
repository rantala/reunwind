/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Remote i386 unwinding through the generic libunwind-x86.so.11 accessor API,
   run on the hosted x86-64 backend and natively under QEMU. `--pinned` adapts
   the deviation checks below to the reference library.

   - Cursor initialization, table search and range lookup reject a
     foreign address space (`foreign-addr-space`).
   - A registered DYNAMIC procedure is reported by IP and for a cursor
     (test_remote_dynamic.h, `remote-dyn-cursor-proc-info`).
   - Only a zero accessor status is a success, and a rejected EIP write
     prevents resume (test_remote_access.h).
   - CFI rules compare ESP and EIP register saves, same-value rules, stack
     slots and computed CFAs, and repeated writes through the saved register.
   - Cursor copies taken before and after a step that undefines EAX, EDX and
     EBX keep overrides private through repeated writes until resume.
     Unavailable ordinary registers reject both writes. A rejected ESP write
     leaves the stack intact (`x86-readonly-esp`); the pin writes it at the
     computed caller SP.
   - Initial register probes check save locations for all registers above EIP
     except the synthetic CFA, and the word accessors for flags, trap number,
     selectors and floating-point controls. A foreign cursor may be only
     four-byte aligned, even on x86-64.
   - EIP is written twice on an initial register frame and on a stepped
     memory frame; its save location stays writable. A rejected write leaves
     the cached EIP and save location unchanged (`x86-rejected-ip-write`).
     `--pinned` restores the pin's IP cache after that write and still checks
     the stack slot and save location.
   - Legacy and realtime signal frames exercise EFLAGS (`x86-signal-eflags`),
     segment selectors, x87 and SSE data and control registers, including
     exact locations, partial writes (`x86-signal-fpreg-width`), providers
     exposing only 64-bit XMM halves, XMM rejection for a legacy FP save
     without FXSR, integer-accessor rejection of FP register numbers and
     installation before remote resume. EBX saved in the interrupted ESP is
     written through to the sigcontext slot. A provider with only the first
     60 bytes of the sigcontext can resume when its callbacks report the
     optional banks as unavailable. `--pinned` expects EFLAGS to be
     unavailable and skips the later signal-frame checks.
   - A CFI frame spilling EBX/ESI/EDI followed by an EBP-only step preserves
     those save locations through unw_resume (`x86-ebp-resume`).
   - `x86-simd-cfi`: saved XMM0, half-width writes and MXCSR are restored
     through the resume callback. A rejected MXCSR write leaves XMM0
     uninstalled, a provider exposing only the two halves restores the full
     register, MXCSR can be in EDX, and a DW_CFA_expression at 0xfffffff8
     holds one half but not the complete XMM save.
   - CFI rules: EFLAGS, GS and ST1 spilled by a frame are read, written
     and resumed at their own widths, undefined ones are unavailable, and
     EFLAGS in EDX is reported and written there. `--pinned` skips them for
     `x86-selector-width` and `x86-signal-fpreg-width`.
   - Writes to EIP, ESP and EBX are rejected independently and the resume
     callback only runs after successful installation
     (`x86-resume-write-error`).
   - Direct searches and remote steps use separate GOT and index addresses.
   - ELF32 range lookup rejects a 64-bit FDE count that would truncate to one.
   - A valid EBP chain permits fallback only when CFI is absent. Lookup errors
     and failed saved-PC reads leave the cursor unchanged
     (`x86-saved-pc-error`); `--pinned` expects the pin's EBP retry on NoInfo
     and its ESP advance on EINVAL. The same holds for an FDE that lookup
     found but access_mem then refuses (`x86-fde-read-error`).
   - At EIP 0 the walk takes the caller from the top of the stack if a call
     instruction ends there (`null-call-recovery`), and else follows EBP.
   - At adjacent symbol boundaries, name and filename callbacks distinguish
     interrupted instructions from ordinary returns. A complete name reports
     the saved PC offset, one-byte buffers retain the provider's offset as on
     the pin, and zero-length requests leave the output untouched
     (`empty-name-buffer`).
   - Remote cursor metadata: register names, unw_strerror, accessors, PLT and
     signal-frame queries, procedure info, names and filenames by cursor and
     by IP, register-state iteration and application, and resume.
   - The 32-bit dynamic list layout is checked against the pin
     (`remote-dyn-list-layout`); the pinned walker misses the JIT table.
   - On a 64-bit host, raw `.eh_frame` and indexed `.eh_frame_hdr` range
     lookups agree with and without unwind information. Both `sdata4` and
     `sdata8` entries wrap at 32 bits, truncating either index by one byte
     fails, and raw and indexed ranges reject a last byte above UINT32_MAX.
     An indexed data-relative FDE checks that the header address does not
     substitute for the GOT, and a raw CIE whose length begins with the index
     version byte still uses the raw lookup. A host `.debug_frame` section
     below and above 4 GiB recovers the same caller.

   `--pinned` skips the `x86-simd-cfi`,
   `x86-ebp-resume`, `x86-resume-write-error` and `empty-name-buffer` cases. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind-x86.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "test_alloc.h"
#include "test_remote_access.h"
#include "test_remote_dynamic.h"

/* libunwind-x86.h and libunwind-dynamic.h use target words and host pointers. */
_Static_assert(sizeof(unw_word_t) == 4, "i386 word size");
_Static_assert(sizeof(unw_cursor_t) == 508 && _Alignof(unw_cursor_t) == 4, "cursor ABI");
_Static_assert(sizeof(unw_fpreg_t) == 16 && _Alignof(unw_fpreg_t) == 1, "FP ABI");
_Static_assert(offsetof(unw_proc_info_t, unwind_info) == 32, "procedure info ABI");
#if UINTPTR_MAX == UINT32_MAX
_Static_assert(sizeof(unw_proc_info_t) == 40, "native procedure info ABI");
_Static_assert(sizeof(unw_dyn_info_t) == 48 && offsetof(unw_dyn_info_t, u) == 28, "native table ABI");
_Static_assert(sizeof(unw_accessors_t) == 44, "native callback ABI");
#else
_Static_assert(sizeof(unw_proc_info_t) == 48, "foreign procedure info ABI");
_Static_assert(sizeof(unw_dyn_info_t) == 64 && offsetof(unw_dyn_info_t, u) == 40, "foreign table ABI");
_Static_assert(sizeof(unw_accessors_t) == 88, "foreign callback ABI");
#endif
_Static_assert(sizeof(unw_save_loc_t) == 12, "save-location ABI");

extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                             unw_proc_info_t *, int, void *);

#define CODE  0x80001000U
#define END   (CODE + 0x100U)
#define CFI   0x80004000U
#define TABLE (CFI + 0x100U)
#define HEADER 0x1000U
#define WIDE_HEADER 0x2000U
#define LARGE_COUNT_HEADER 0x3000U

/* LSB Core 5.0 §10.6.2: version 1, target-sized absolute pointer,
   udata4 count and datarel | sdata4 entries. Negative offsets wrap
   at the i386 address width. The FDE follows the 20-byte CIE. */
static const uint32_t eh_header[] = {
    0x3b030001, CFI, 1, CODE - HEADER, CFI + 20 - HEADER,
};
/* LSB Core 5.0 §10.5–10.6.2: datarel | sdata8, two entries.
   The high words of -1 make the offsets negative. Only the second
   entry indexes the FDE, after wrapping at the target address width. */
static const uint32_t wide_header[] = {
    0x3c030001, CFI, 2,
    CODE - 0x100 - WIDE_HEADER, UINT32_MAX, CFI - WIDE_HEADER, UINT32_MAX,
    CODE - WIDE_HEADER, UINT32_MAX, CFI + 20 - WIDE_HEADER, UINT32_MAX,
};

/* LSB Core 5.0 §10.6.2. udata8 count 2^32 + 1 and one valid pair. */
static const uint32_t large_count_header[] = {
    0x3b040001, CFI, 1, 1, CODE - LARGE_COUNT_HEADER, CFI + 20 - LARGE_COUNT_HEADER,
};

#define STACK 0x80008000U
#define LIST  0x80009000U
#define NODE  0x8000a000U

/* DWARF 5 §6.4 and LSB Core 5.0 §10.5: CFA=ESP+4, EIP saved at CFA-4.
   FDE initial_location uses signed 32-bit PC-relative encoding. */
static const unsigned char eh_frame[] = {
    16, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0,
    1, 0x7c, 8, 1, 0x1b, 0x0c, 4, 4,
    16, 0, 0, 0, 24, 0, 0, 0, 0xe4, 0xcf, 0xff, 0xff,
    0, 1, 0, 0, 0, 0x88, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
};

/* DWARF 5 §6.4.1 and i386 psABI §2.4.2. The CIE defines CFA = ESP + 4
   and saves EIP at CFA - 4. The FDE refers to section offset zero and
   covers [0x1000, 0x1100) before relocation. */
static const unsigned char debug_frame[] = {
    16, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 1, 0x7c,
    8, 0x0c, 4, 4, 0x88, 1, 0, 0,
    12, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 1, 0, 0,
};

/* DWARF 5 §6.4.1: a padded CIE whose length starts with the same
   byte as an LSB version-one index. The FDE starts after the length. */
enum { PADDED_FDE = 4 + 0x101, PADDED_SIZE = PADDED_FDE + 20 + 4 + 3 };

struct fixture {
    unw_word_t regs[UNW_X86_LDT + 1];
    unsigned char signal[1024];
    unw_word_t gpr_limit;
    unw_fpreg_t st1;
    unw_word_t stack[8];
    unw_fpreg_t fp;
    unw_fpreg_t xmm0_lo;
    unw_fpreg_t xmm0_hi;
    unw_word_t last_ip, got;
    int adjacent;
    int no_cfi;
    int lookup_error;
    int saved_pc_error;
    int fde_error; /* access_mem refuses .eh_frame once lookup has succeeded */
    int fde_found;
    int resumed;
    int reject_reg;
    int deny_writes;
    int xmm_halves;
    unw_word_t *debug;
    int jit;
    const unsigned char *padded_frame;
    int stop_dyn_list;
    int stop_ebp_reg;
    unw_word_t stop_mem_addr;
};

static int mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (addr >= LIST && addr - LIST <= sizeof(f->signal) - 4 && !f->jit) {
        assert(!(addr % 4));
        if (f->gpr_limit && addr + 4 > f->gpr_limit)
            return -UNW_EINVAL;
        unsigned char *slot = f->signal + (addr - LIST);
        if (write)
            memcpy(slot, value, 4);
        else
            memcpy(value, slot, 4);
        return 0;
    }
    if (!write && f->stop_mem_addr && addr == f->stop_mem_addr)
        return -UNW_ESTOPUNWIND;
    if (!write && f->fde_found && addr >= CFI && addr - CFI < sizeof(eh_frame))
        return f->fde_error;
    if (!write && addr == STACK && f->saved_pc_error)
        return f->saved_pc_error;
    if (write) {
        if (f->deny_writes || addr < STACK || addr > STACK + sizeof(f->stack) - sizeof(*value))
            return -UNW_EREADONLYREG;
        memcpy((char *)f->stack + addr - STACK, value, sizeof(*value));
        return 0;
    }
    /* LSB Core 5.0 §10.6.2: offsets from CFI, one pair of target words. */
    const int32_t search_table[] = {-0x3000, 20};
    /* libunwind-dynamic.h, i386 target layout including 32-bit pointers.
       The first descriptor is unrelated, the second covers CODE. */
    const uint32_t head[] = {1, 2, NODE};
    const uint32_t nodes[] = {
        NODE + 48, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0,
        0, NODE, CODE, END, 0, UNW_INFO_FORMAT_REMOTE_TABLE, 0, 0, CFI, 2, TABLE, 0,
    };
    if (f->jit && addr >= LIST && addr - LIST <= sizeof(head) - sizeof(*value)) {
        memcpy(value, (const char *)head + (addr - LIST), sizeof(*value));
        return 0;
    }
    if (f->jit && addr >= NODE && addr - NODE <= sizeof(nodes) - sizeof(*value)) {
        memcpy(value, (const char *)nodes + (addr - NODE), sizeof(*value));
        return 0;
    }
    if (addr >= HEADER && addr <= HEADER + sizeof(eh_header) - sizeof(*value))
        memcpy(value, (const char *)eh_header + (addr - HEADER), sizeof(*value));
    else if (addr >= WIDE_HEADER && addr <= WIDE_HEADER + sizeof(wide_header) - sizeof(*value))
        memcpy(value, (const char *)wide_header + (addr - WIDE_HEADER), sizeof(*value));
    else if (addr >= LARGE_COUNT_HEADER && addr - LARGE_COUNT_HEADER <= sizeof(large_count_header) - sizeof(*value))
        memcpy(value, (const char *)large_count_header + (addr - LARGE_COUNT_HEADER), sizeof(*value));
    else if (f->padded_frame && addr >= CFI && addr - CFI <= PADDED_SIZE - sizeof(*value))
        memcpy(value, f->padded_frame + (addr - CFI), sizeof(*value));
    else if (addr >= CFI && addr <= CFI + sizeof(eh_frame) - sizeof(*value))
        memcpy(value, eh_frame + addr - CFI, sizeof(*value));
    else if (addr >= TABLE && addr <= TABLE + sizeof(search_table) - sizeof(*value))
        memcpy(value, (const char *)search_table + addr - TABLE, sizeof(*value));
    else if (addr >= STACK && addr <= STACK + sizeof(f->stack) - sizeof(*value))
        memcpy(value, (const char *)f->stack + addr - STACK, sizeof(*value));
    else if (addr == CODE + 0x38)
        *value = 0xe8909090; /* CALL rel32, which ends at CODE + 0x40. */
    else if (addr >= CODE && addr < END + 4)
        *value = 0x90909090; /* Intel SDM Vol. 2, x86 NOP. */
    else
        return -UNW_EINVAL;
    return 0;
}

static int reg(unw_addr_space_t as, unw_regnum_t number, unw_word_t *value, int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (number < 0 || number > UNW_X86_LDT || (f->gpr_limit && number > UNW_REG_IP))
        return -UNW_EBADREG;
    if (!write && f->stop_ebp_reg && number == UNW_X86_EBP)
        return -UNW_ESTOPUNWIND;
    if (write && f->reject_reg == number + 1)
        return -UNW_EREADONLYREG;
    if (write)
        f->regs[number] = *value;
    else
        *value = f->regs[number];
    return 0;
}

static int fpreg(unw_addr_space_t as, unw_regnum_t number, unw_fpreg_t *value, int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (f->gpr_limit)
        return -UNW_EBADREG;
    if (number == UNW_X86_ST1) {
        if (write)
            f->st1 = *value;
        else
            *value = f->st1;
        return 0;
    }
    if (f->xmm_halves) {
        unw_fpreg_t *slot = NULL;
        if (number == UNW_X86_XMM0_lo)
            slot = &f->xmm0_lo;
        else if (number == UNW_X86_XMM0_hi)
            slot = &f->xmm0_hi;
        else
            return -UNW_EBADREG;
        if (write)
            *slot = *value;
        else
            *value = *slot;
        return 0;
    }
    if (number != UNW_X86_XMM0)
        return -UNW_EBADREG;
    if (write)
        f->fp = *value;
    else
        *value = f->fp;
    return 0;
}

static int find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    struct fixture *f = arg;
    f->last_ip = ip;
    if (f->lookup_error)
        return f->lookup_error;
    if (f->no_cfi)
        return -UNW_ENOINFO;
    unw_dyn_info_t di = {
        .start_ip = CODE, .end_ip = END, .gp = f->got, .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .u.rti = {.segbase = CFI, .table_len = 2, .table_data = TABLE},
    };
    if (f->debug) {
        di.format = UNW_INFO_FORMAT_TABLE;
        di.u.ti.segbase = CODE - 0x1000;
        di.u.ti.table_len = sizeof(debug_frame);
        di.u.ti.table_data = f->debug;
    }
    int rc = UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
    f->fde_found = rc == 0 && f->fde_error;
    return rc;
}

static void put(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as;
    (void)pi;
    (void)arg;
}

static int dynamic_list(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
    (void)as;
    const struct fixture *f = arg;
    if (f->stop_dyn_list)
        return -UNW_ESTOPUNWIND;
    if (f->jit) {
        *addr = LIST;
        return 0;
    }
    return -UNW_ENOINFO;
}

static unw_word_t value(unw_cursor_t *cursor, unw_regnum_t number)
{
    unw_word_t result;
    assert(unw_get_reg(cursor, number, &result) == 0);
    return result;
}

static int describe(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                    unw_word_t *offset, void *arg)
{
    const char name[] = "fixture";
    (void)as;
    struct fixture *f = arg;
    f->last_ip = ip;
    if (len == 1 && f->adjacent) {
        *offset = ip == END ? 0 : ip - CODE;
        *buf = 0;
        return -UNW_ENOMEM;
    }
    if (ip == END && f->adjacent && len >= sizeof("next")) {
        memcpy(buf, "next", sizeof("next"));
        *offset = 0;
        return 0;
    }
    if (ip < CODE || ip >= END)
        return -UNW_ENOINFO;
    if (len < sizeof(name))
        return -UNW_ENOMEM;
    memcpy(buf, name, sizeof(name));
    *offset = ip - CODE;
    return 0;
}

static void check_name(unw_cursor_t *c, struct fixture *f, int exact, int pinned)
{
    char name[16];
    unw_word_t offset;
    f->adjacent = 1;
    for (int file = 0; file < 2; ++file) {
        f->last_ip = 0;
        int rc = file ? unw_get_elf_filename(c, name, sizeof(name), &offset)
                      : unw_get_proc_name(c, name, sizeof(name), &offset);
        assert(rc == 0 && f->last_ip == (exact ? END : END - 1));
        assert(!strcmp(name, exact ? "next" : "fixture"));
        assert(offset == (exact ? 0 : END - CODE));
        offset = 123;
        rc = file ? unw_get_elf_filename(c, name, 1, &offset)
                  : unw_get_proc_name(c, name, 1, &offset);
        assert(rc == -UNW_ENOMEM && name[0] == 0);
        assert(offset == (exact ? 0 : END - 1 - CODE));
        if (!pinned) {
            /* empty-name-buffer: no lookup and no output writes. */
            f->last_ip = 0;
            offset = 123;
            name[0] = 'x';
            rc = file ? unw_get_elf_filename(c, name, 0, &offset)
                      : unw_get_proc_name(c, name, 0, &offset);
            assert(rc == -UNW_ENOMEM && !f->last_ip && offset == 123 && name[0] == 'x');
        }
    }
    f->adjacent = 0;
    if (exact)
        return;
    /* This truncation reports no offset. */
    offset = 123;
    assert(unw_get_proc_name(c, name, 2, &offset) == -UNW_ENOMEM && offset == 123);
    assert(unw_get_elf_filename(c, name, 2, &offset) == -UNW_ENOMEM && offset == 123);
}

static int resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    assert(f->regs[UNW_REG_IP] == value(cursor, UNW_REG_IP));
    assert(f->regs[UNW_REG_SP] == value(cursor, UNW_REG_SP));
    ++f->resumed;
    return -UNW_ESTOPUNWIND;
}

#if UINTPTR_MAX > UINT32_MAX
/* The foreign backend accepts a raw host section. The pinned native
   table helper expects a private index instead. */
static void check_debug_frame(unw_addr_space_t as, unw_cursor_t *cursor, unw_word_t *section)
{
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK},
        .stack = {END},
        .debug = section,
    };
    memcpy(f.debug, debug_frame, sizeof(debug_frame));
    unw_flush_cache(as, 0, 0);
    unw_proc_info_t pi = {0};
    assert(unw_get_proc_info_by_ip(as, CODE + 8, &pi, &f) == 0);
    assert(pi.start_ip == CODE && pi.end_ip == END && !pi.unwind_info);
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1);
    assert(value(cursor, UNW_REG_IP) == END);
    assert(value(cursor, UNW_REG_SP) == STACK + 4);
    /* DWARF 5 §6.4.1. Extend the FDE length past the section boundary. */
    section[5] += 4;
    assert(unw_get_proc_info_by_ip(as, CODE + 8, &pi, &f) == -UNW_ENOINFO);
}
#endif

struct register_state {
    void *bytes;
    unw_word_t first;
};

static int save_state(void *token, void *data, size_t len, unw_word_t first, unw_word_t limit)
{
    struct register_state *state = token;
    assert(!state->bytes && limit == END && len > 0);
    state->bytes = malloc(len);
    assert(state->bytes);
    memcpy(state->bytes, data, len);
    state->first = first;
    return -UNW_ESTOPUNWIND;
}

static void check_got(unw_addr_space_t as, unw_cursor_t *cursor)
{
    /* LSB Core 5.0 §§10.5.1, 10.6.2. The pair is relative to CFI
       and the signed datarel PC in the FDE is relative to the GOT. */
    unsigned char frame[PADDED_SIZE] = {0};
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK},
        .stack = {END}, .got = 0x80007000U, .padded_frame = frame,
    };
    memcpy(frame, eh_frame, sizeof(eh_frame));
    frame[16] = 0x3b;
    uint32_t offset = CODE - f.got;
    memcpy(frame + 28, &offset, sizeof(offset));
    memcpy(frame + (TABLE - CFI), (uint32_t[]){CODE - CFI, 20}, 8);
    unw_flush_cache(as, 0, 0);
    for (int need = 0; need <= 1; ++need) {
        unw_proc_info_t pi = {0};
        assert(find(as, CODE + 8, &pi, need, &f) == 0);
        assert(pi.start_ip == CODE && pi.end_ip == END && pi.gp == f.got);
    }
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == END);
    assert(value(cursor, UNW_REG_SP) == STACK + 4);
    unw_flush_cache(as, 0, 0);
}

static void check_metadata_and_resume(unw_addr_space_t as, unw_cursor_t *cursor, struct fixture *f)
{
    assert(strcmp(unw_regname(UNW_X86_CFA), "cfi") == 0);
    assert(strcmp(unw_strerror(UNW_EBADREG), "invalid error code") == 0);
    assert(unw_get_accessors(as)->access_mem == mem);
    assert(unw_is_plt_entry(cursor) == 0 && unw_is_signal_frame(cursor) == 0);
    unw_proc_info_t pi;
    assert(unw_get_proc_info(cursor, &pi) == 0);
    assert(pi.start_ip == CODE && pi.end_ip == END);
    assert(unw_get_proc_info_by_ip(as, CODE + 8, &pi, f) == 0);
    const size_t name_len = 16;
    char *name = test_alloc(name_len);
    unw_word_t offset;
    assert(unw_get_proc_name(cursor, name, name_len, &offset) == 0);
    assert(strcmp(name, "fixture") == 0 && offset == 8);
    char *one = test_alloc(1);
    assert(unw_get_proc_name_by_ip(as, CODE, one, 1, &offset, f) == -UNW_ENOMEM);
    free(one);
    assert(unw_get_elf_filename(cursor, name, name_len, &offset) == 0);
    assert(strcmp(name, "fixture") == 0 && offset == 8);
    assert(unw_get_elf_filename_by_ip(as, END, name, name_len, &offset, f) == -UNW_ENOINFO);
    free(name);

    struct register_state state = {0};
    assert(unw_reg_states_iterate(cursor, save_state, &state) == -UNW_ESTOPUNWIND);
    assert(state.bytes && state.first == CODE);
    assert(unw_apply_reg_state(cursor, state.bytes) == 1);
    free(state.bytes);
    assert(value(cursor, UNW_REG_IP) == END);
    f->deny_writes = 1;
    assert(unw_set_reg(cursor, UNW_REG_IP, CODE + 16) == -UNW_EREADONLYREG);
    assert(f->stack[0] == END);
    f->deny_writes = 0;
    assert(unw_set_reg(cursor, UNW_REG_IP, CODE + 16) == 0);
    assert(f->stack[0] == CODE + 16);
    assert(unw_resume(cursor) == -UNW_ESTOPUNWIND);
    assert(f->resumed == 1);
}

static void saved_at(unw_cursor_t *cursor, int regno, unw_word_t addr)
{
    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, regno, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == addr);
}

/* Extend the LSB §10.6 FDE with up to nine bytes of DWARF rules.
   The fixture's padded mapping also covers its search table. */
static void extend_frame(unsigned char *frame, const unsigned char *rules, size_t size)
{
    assert(size <= 9);
    memcpy(frame, eh_frame, sizeof(eh_frame));
    memcpy(frame + (TABLE - CFI), (int32_t[]){-0x3000, 20}, 8);
    frame[20] = 24;
    memcpy(frame + 39, rules, size);
}

static void saved_in(unw_cursor_t *c, int regno, int source)
{
    unw_save_loc_t loc;
    assert(unw_get_save_loc(c, regno, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == source);
}

static void check_extra_registers(unw_cursor_t *c, struct fixture *f)
{
    /* libunwind-x86.h x86_regnum_t: public columns beyond EIP. */
    for (int n = UNW_X86_EFLAGS; n <= UNW_X86_XMM7; ++n) {
        if (n == UNW_X86_CFA)
            continue;
        saved_in(c, n, n);
        if (!unw_is_fpreg(n)) {
            f->regs[n] = 100 + n;
            assert(value(c, n) == (unsigned)(100 + n));
            assert(unw_set_reg(c, n, 200 + n) == 0);
            assert(f->regs[n] == (unsigned)(200 + n));
        }
    }
    f->reject_reg = UNW_X86_EFLAGS + 1;
    assert(unw_set_reg(c, UNW_X86_EFLAGS, 42) == -UNW_EREADONLYREG);
    f->reject_reg = 0;
}

static void check_locations(unw_addr_space_t as)
{
    /* DWARF 5 §6.4.2.3, i386 psABI §2.4.2: register, same_value
       and offset rules. The default EIP rule saves it at CFA-4. */
    const unsigned char rules[][3] = {
        {9,4,6}, {8,4,0}, {0x84,0,0}, {9,3,4}, {9,3,8}, {8,8,0},
    };
    for (size_t i = 0; i < sizeof(rules) / sizeof(*rules); ++i) {
        unsigned char frame[PADDED_SIZE] = {0};
        extend_frame(frame, rules[i], sizeof(rules[i]));
        struct fixture f = {
            .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK, [UNW_X86_ESI] = STACK + 12},
            .stack = {END, STACK + 8}, .padded_frame = frame,
        };
        unw_cursor_t c;
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_step(&c) == 1);
        if (i == 0) {
            saved_in(&c, UNW_REG_SP, UNW_X86_ESI);
            assert(value(&c, UNW_REG_SP) == STACK + 12);
        } else if (i == 1) {
            saved_in(&c, UNW_REG_SP, UNW_REG_SP);
            assert(value(&c, UNW_REG_SP) == STACK);
        } else if (i == 2) {
            saved_at(&c, UNW_REG_SP, STACK + 4);
            assert(value(&c, UNW_REG_SP) == STACK + 8);
        } else {
            int dest = i == 5 ? UNW_REG_IP : UNW_X86_EBX;
            int src = i == 3 ? UNW_REG_SP : UNW_REG_IP;
            saved_at(&c, UNW_REG_SP, STACK + 4);
            saved_in(&c, dest, src);
            assert(unw_set_reg(&c, dest, 41) == 0);
            assert(unw_set_reg(&c, dest, 42) == 0 && f.regs[src] == 42);
        }
    }
    unw_flush_cache(as, 0, 0);
}

static void check_signal(unw_addr_space_t as, int realtime, int pinned)
{
    /* Linux arch/x86/entry/vdso/vdso32/sigreturn.S, asm/sigframe.h,
       and UAPI asm/sigcontext.h (sigcontext_32 and _fpstate_32). */
    static const unsigned char code[][8] = {
        {0x58, 0xb8, 119, 0, 0, 0, 0xcd, 0x80},
        {0xb8, 173, 0, 0, 0, 0xcd, 0x80},
    };
    struct fixture f = {.regs = {[UNW_REG_IP] = LIST, [UNW_REG_SP] = LIST + 16}};
    memcpy(f.signal, code[realtime], 8);
    unsigned char *sc = f.signal + 16 + (realtime ? 160 : 4);
    unsigned char *fp = f.signal + 512;
    if (realtime) {
        memcpy(f.signal + 20, &(uint32_t){LIST + 28}, 4); /* pinfo */
        memcpy(f.signal + 24, &(uint32_t){LIST + 156}, 4); /* puc */
    }
    memcpy(sc + 28, &(uint32_t){STACK}, 4);
    memcpy(sc + 56, &(uint32_t){CODE + 8}, 4);
    memcpy(sc + 76, &(uint32_t){LIST + 512}, 4);
    const int offsets[] = {0, 4, 8, 12, 72, 60};
    for (int i = 0; i < 6; ++i)
        sc[offsets[i]] = 10 + i;
    memset(fp + 28, 0x77, 80);
    memset(fp + 272, 0x88, 16);
    memset(&f.fp, 0x55, sizeof(f.fp));
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, &f) == 0);
    assert(unw_step(&c) == 1 && value(&c, UNW_REG_IP) == CODE + 8);
    assert(unw_set_reg(&c, UNW_REG_IP, END) == 0);
    check_name(&c, &f, 1, pinned);
    assert(unw_set_reg(&c, UNW_REG_IP, CODE + 8) == 0);
    for (int i = 0; i < 6; ++i) {
        int n = UNW_X86_GS + i;
        saved_at(&c, n, LIST + (sc - f.signal) + offsets[i]);
        assert(value(&c, n) == (unsigned)(10 + i));
        assert(unw_set_reg(&c, n, 20 + i) == 0);
        assert(sc[offsets[i]] == 20 + i && f.regs[n] == 0);
    }
    /* x86-signal-eflags: the pin omits saved flags. Exercise a frame
       with no floating-point state before testing the full bank. */
    memcpy(sc + 64, &(uint32_t){0x202}, 4);
    memset(sc + 76, 0, 4);
    if (pinned) {
        unw_word_t flags;
        assert(unw_get_reg(&c, UNW_X86_EFLAGS, &flags) == -UNW_EBADREG);
        assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
        assert(f.regs[UNW_X86_EFLAGS] == 0);
        return;
    }
    saved_at(&c, UNW_X86_EFLAGS, LIST + (sc - f.signal) + 64);
    assert(value(&c, UNW_X86_EFLAGS) == 0x202);
    assert(unw_set_reg(&c, UNW_X86_EFLAGS, 0x203) == 0);
    assert(f.regs[UNW_X86_EFLAGS] == 0);
    f.reject_reg = UNW_X86_EFLAGS + 1;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && !f.resumed);
    f.reject_reg = 0;
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(f.regs[UNW_X86_EFLAGS] == 0x203);
    assert(f.fp.val128.b[0] == 0x55);
    f.resumed = 0;
    memcpy(sc + 76, &(uint32_t){LIST + 512}, 4);
    /* Linux _fpstate_32 orders ipoff before cssel. */
    static const int controls[] = {
        UNW_X86_FCW, UNW_X86_FSW, UNW_X86_FTW, UNW_X86_FIP,
        UNW_X86_FCS, UNW_X86_FEA, UNW_X86_FDS, UNW_X86_MXCSR
    };
    for (unsigned i = 0; i < sizeof(controls) / sizeof(*controls); ++i) {
        assert(unw_set_reg(&c, controls[i], 100 + i) == 0);
        assert(!memcmp(fp + (controls[i] == UNW_X86_MXCSR ? 136 : 4 * i),
                       &(uint32_t){100 + i}, 4));
        assert(!f.regs[controls[i]]);
    }
    /* x86-signal-fpreg-width: test the full and partial saved widths. */
    saved_at(&c, UNW_X86_ST1, LIST + 512 + 38);
    saved_at(&c, UNW_X86_XMM0, LIST + 512 + 272);
    saved_at(&c, UNW_X86_XMM0_hi, LIST + 512 + 280);
    unw_fpreg_t out, input;
    memset(&input, 0xaa, sizeof(input));
    assert(unw_get_fpreg(&c, UNW_X86_ST1, &out) == 0 && !memcmp(&out, fp + 38, 10));
    assert(unw_set_fpreg(&c, UNW_X86_ST1, input) == 0 && !memcmp(&input, fp + 38, 10));
    assert(fp[37] == 0x77 && fp[48] == 0x77 && f.st1.val80.b[0] == 0);
    assert(unw_get_fpreg(&c, UNW_X86_XMM0, &out) == 0 && !memcmp(&out, fp + 272, 16));
    assert(unw_set_fpreg(&c, UNW_X86_XMM0_hi, input) == 0);
    assert(fp[279] == 0x88 && fp[280] == 0xaa && fp[288] == 0);
    assert(f.fp.val128.b[0] == 0x55 && f.fp.val128.b[15] == 0x55);
    fp[110] = 0xff; /* legacy FP save without FXSR */
    assert(unw_get_fpreg(&c, UNW_X86_XMM0, &out) == -UNW_EBADREG);
    fp[110] = 0;
    /* DWARF 5 §6.4.2.3: the next row saves EBX in the interrupted
       ESP. A write through EBX must go to the sigcontext's ESP slot. */
    unsigned char frame[PADDED_SIZE] = {0};
    extend_frame(frame, (unsigned char[]){9,3,4}, 3);
    f.padded_frame = frame;
    f.stack[0] = END;
    unw_flush_cache(as, 0, 0);
    unw_cursor_t caller = c;
    assert(unw_step(&caller) == 1);
    saved_at(&caller, UNW_X86_EBX, LIST + (sc - f.signal) + 28);
    assert(unw_set_reg(&caller, UNW_X86_EBX, STACK + 4) == 0);
    assert(!memcmp(sc + 28, &(uint32_t){STACK + 4}, 4));
    assert(unw_set_reg(&caller, UNW_X86_EBX, STACK) == 0);
    unw_flush_cache(as, 0, 0);
    f.reject_reg = UNW_X86_MXCSR + 1;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && !f.resumed);
    f.reject_reg = UNW_X86_GS + 1;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && !f.resumed);
    f.reject_reg = 0;
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(!memcmp(&f.st1, fp + 38, 10) && !memcmp(&f.fp, fp + 272, 16));
    for (unsigned i = 0; i < sizeof(controls) / sizeof(*controls); ++i)
        assert(f.regs[controls[i]] == 100 + i);
    for (int i = 0; i < 6; ++i)
        assert(f.regs[UNW_X86_GS + i] == (unsigned)(20 + i));

    /* A provider exposing only 64-bit XMM halves (XMM0_lo..XMM7_hi)
       still restores the full 128-bit XMM state from FXSR. */
    f.xmm_halves = 1;
    f.resumed = 0;
    memset(&f.xmm0_lo, 0, sizeof(f.xmm0_lo));
    memset(&f.xmm0_hi, 0, sizeof(f.xmm0_hi));
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(!memcmp(&f.xmm0_lo, fp + 272, 8) && !memcmp(&f.xmm0_hi, fp + 280, 8));
    f.xmm_halves = 0;

    /* Integer register accessors reject FP register numbers. */
    unw_word_t ignored = 0;
    assert(unw_get_reg(&c, UNW_X86_ST0, &ignored) == -UNW_EBADREG);
    assert(unw_get_reg(&c, UNW_X86_XMM0, &ignored) == -UNW_EBADREG);
    assert(unw_get_reg(&c, UNW_X86_XMM0_lo, &ignored) == -UNW_EBADREG);
    assert(unw_set_reg(&c, UNW_X86_XMM0, 0) == -UNW_EBADREG);

    /* An integer-only provider has the sigcontext prefix through EIP.
       Its access_fpreg stub reports BadReg for every register. */
    f.gpr_limit = LIST + (sc - f.signal) + 60;
    f.resumed = 0;
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
}

static void check_ebp_preserves_spilled_callee_saved(unw_addr_space_t as, int pinned)
{
    if (pinned)
        return;
    /* x86-ebp-resume: a remote CFI step spills EBX/ESI/EDI, then an EBP-only
       step preserves their save locations so unw_resume restores them.
       CFA = ESP + 16 (0x0c, 4, 16); EIP at CFA-4 (0x88, 1);
       EBX at CFA-8 (0x83, 2); ESI at CFA-12 (0x86, 3); EDI at CFA-16 (0x87, 4). */
    unsigned char frame[PADDED_SIZE] = {0};
    extend_frame(frame, (unsigned char[]){0x0c, 4, 16, 0x83, 2, 0x86, 3, 0x87, 4}, 9);
    struct fixture f = {
        .regs = {
            [UNW_REG_IP] = CODE + 8,
            [UNW_REG_SP] = STACK,
            [UNW_X86_EBP] = STACK + 16,
            [UNW_X86_EBX] = 0xaaaa0001,
            [UNW_X86_ESI] = 0xaaaa0002,
            [UNW_X86_EDI] = 0xaaaa0003,
        },
        .stack = {
            0x55556666, /* EDI at CFA - 16 */
            0x33334444, /* ESI at CFA - 12 */
            0x11112222, /* EBX at CFA - 8 */
            END + 8,    /* EIP at CFA - 4 (outside [CODE, END) -> no CFI) */
            0,          /* EBP frame record: saved EBP */
            END + 0x20, /* EBP frame record: caller EIP */
        },
        .padded_frame = frame,
    };
    unw_cursor_t c;
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &f) == 0);
    assert(unw_step(&c) == 1 && value(&c, UNW_REG_IP) == END + 8);
    saved_at(&c, UNW_X86_EBX, STACK + 8);
    saved_at(&c, UNW_X86_ESI, STACK + 4);
    saved_at(&c, UNW_X86_EDI, STACK);
    assert(unw_step(&c) == 1 && value(&c, UNW_REG_IP) == END + 0x20);
    saved_at(&c, UNW_X86_EBX, STACK + 8);
    saved_at(&c, UNW_X86_ESI, STACK + 4);
    saved_at(&c, UNW_X86_EDI, STACK);
    assert(value(&c, UNW_X86_EBX) == 0x11112222);
    assert(value(&c, UNW_X86_ESI) == 0x33334444);
    assert(value(&c, UNW_X86_EDI) == 0x55556666);
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed == 1);
    assert(f.regs[UNW_X86_EBX] == 0x11112222);
    assert(f.regs[UNW_X86_ESI] == 0x33334444);
    assert(f.regs[UNW_X86_EDI] == 0x55556666);
    assert(f.regs[UNW_REG_IP] == END + 0x20);
    unw_flush_cache(as, 0, 0);
}

/* x86-simd-cfi: DWARF 5 §6.4.2, CFA=ESP+24. XMM0 is at
   CFA-24, MXCSR at CFA-8 and the return address at CFA-4. */
static void check_simd_cfi(unw_addr_space_t as)
{
    unsigned char frame[PADDED_SIZE] = {0};
    extend_frame(frame, (unsigned char[]){0x0e,24, 0x95,6, 0xa7,2}, 6);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK},
        .stack = {1,2,3,4,0x1f80,END}, .padded_frame = frame,
    };
    unw_cursor_t c;
    unw_flush_cache(as, 0, 0);
    assert(!unw_init_remote(&c, as, &f) && unw_step(&c) == 1);
    saved_at(&c, UNW_X86_XMM0, STACK);
    saved_at(&c, UNW_X86_XMM0_hi, STACK+8);
    saved_at(&c, UNW_X86_MXCSR, STACK+16);
    unw_fpreg_t fp;
    assert(unw_get_fpreg(&c, UNW_X86_XMM1, &fp) == -UNW_EBADREG);
    assert(!unw_get_fpreg(&c, UNW_X86_XMM0, &fp) && !memcmp(&fp, f.stack, 16));
    memset(&fp, 0x55, sizeof(fp));
    assert(!unw_set_fpreg(&c, UNW_X86_XMM0_hi, fp));
    assert(f.stack[1] == 2 && f.stack[2] == 0x55555555 && f.stack[3] == 0x55555555);
    assert(value(&c, UNW_X86_MXCSR) == 0x1f80);
    assert(!unw_set_reg(&c, UNW_X86_MXCSR, 0x3f80) && f.stack[4] == 0x3f80);
    assert(!f.regs[UNW_X86_MXCSR]);
    f.reject_reg = UNW_X86_MXCSR + 1;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && !f.resumed);
    assert(!memcmp(&f.fp, &(unw_fpreg_t){0}, sizeof(f.fp)) && f.regs[UNW_REG_SP] == STACK);
    f.reject_reg = 0;
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(!memcmp(&f.fp, f.stack, 16) && f.regs[UNW_X86_MXCSR] == 0x3f80);
    f.xmm_halves = 1;
    f.resumed = 0;
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(!memcmp(&f.xmm0_lo, f.stack, 8) && !memcmp(&f.xmm0_hi, f.stack + 2, 8));
    unw_flush_cache(as, 0, 0);

    /* DWARF 5 §§2.6.1.1.2 and 6.4.2.3: MXCSR in EDX by DW_CFA_register, then by
       DW_CFA_expression with DW_OP_reg2. */
    for (int i = 0; i < 2; ++i) {
        extend_frame(frame, i ? (unsigned char[]){0x10,39,1,0x52} : (unsigned char[]){9,39,2,0}, 4);
        f = (struct fixture){
            .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK, [UNW_X86_EDX] = 0x3f80,
                     [UNW_X86_MXCSR] = 0x1f80},
            .stack = {END}, .padded_frame = frame,
        };
        assert(!unw_init_remote(&c, as, &f) && unw_step(&c) == 1);
        saved_in(&c, UNW_X86_MXCSR, UNW_X86_EDX);
        assert(value(&c, UNW_X86_MXCSR) == 0x3f80);
        assert(!unw_set_reg(&c, UNW_X86_MXCSR, 0x5f80) && f.regs[UNW_X86_EDX] == 0x5f80);
        assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
        assert(f.regs[UNW_X86_MXCSR] == 0x5f80);
        unw_flush_cache(as, 0, 0);
    }

    /* DWARF 5 §§2.5.1.1 and 6.4.2.3. A DW_CFA_expression at
       0xfffffff8 can hold one half, but not the complete XMM save. */
    extend_frame(frame, (unsigned char[]){0x10,21,5,0x0c,0xf8,0xff,0xff,0xff}, 8);
    f = (struct fixture){
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK},
        .stack = {END}, .padded_frame = frame,
    };
    assert(!unw_init_remote(&c, as, &f) && unw_step(&c) == 1);
    assert(unw_get_fpreg(&c, UNW_X86_XMM0_lo, &fp) == -UNW_EBADREG);
    assert(unw_resume(&c) == -UNW_EBADREG && !f.resumed);
    unw_flush_cache(as, 0, 0);
}

/* DWARF 5 §6.4.2.3 and i386 psABI §2.4.2, Table 2.14.
   CFA=ESP+24 with ST1 at CFA-24, GS at CFA-12, EFLAGS at CFA-8 and the
   return address at CFA-4. */
static void check_other_cfi(unw_addr_space_t as)
{
    unsigned char frame[PADDED_SIZE] = {0};
    extend_frame(frame, (unsigned char[]){0x0e,24, 0x8c,6, 0xad,3, 0x89,2}, 8);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK, [UNW_X86_EFLAGS] = 0x202,
                 [UNW_X86_GS] = 0x63, [UNW_X86_FS] = 0x7b},
        .stack = {1, 2, 0xaaaa4003, 0xbbbb0033, 0x203, END}, .padded_frame = frame,
    };
    unw_cursor_t c;
    unw_fpreg_t fp;
    unw_flush_cache(as, 0, 0);
    assert(!unw_init_remote(&c, as, &f) && value(&c, UNW_X86_EFLAGS) == 0x202);
    assert(unw_step(&c) == 1);
    saved_at(&c, UNW_X86_ST1, STACK);
    saved_at(&c, UNW_X86_GS, STACK + 12);
    saved_at(&c, UNW_X86_EFLAGS, STACK + 16);
    saved_in(&c, UNW_X86_FS, UNW_X86_FS);
    assert(value(&c, UNW_X86_EFLAGS) == 0x203 && value(&c, UNW_X86_GS) == 0x33);
    assert(value(&c, UNW_X86_FS) == 0x7b);
    /* Intel SDM Vol. 2, FSTP m80fp: ten bytes, so the padding above them stays. */
    assert(!unw_get_fpreg(&c, UNW_X86_ST1, &fp) && !memcmp(&fp, f.stack, 10));
    /* libunwind-x86.h: only the ten-byte union member needs a value. */
    unw_fpreg_t st;
    memset(&st.val80, 0x55, sizeof(st.val80));
    assert(!unw_set_fpreg(&c, UNW_X86_ST1, st));
    assert(f.stack[0] == 0x55555555 && f.stack[2] == 0xaaaa5555);
    assert(!unw_set_reg(&c, UNW_X86_GS, 0x2b) && f.stack[3] == 0xbbbb002b);
    assert(!unw_set_reg(&c, UNW_X86_EFLAGS, 0x246) && f.stack[4] == 0x246);
    assert(f.regs[UNW_X86_EFLAGS] == 0x202 && f.regs[UNW_X86_GS] == 0x63);
    f.reject_reg = UNW_X86_EFLAGS + 1;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && !f.resumed);
    f.reject_reg = 0;
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(f.regs[UNW_X86_EFLAGS] == 0x246 && f.regs[UNW_X86_GS] == 0x2b);
    assert(!memcmp(&f.st1, f.stack, 10) && f.regs[UNW_X86_FS] == 0x7b);

    /* DW_CFA_undefined for ST1 and GS, and DW_CFA_register for EFLAGS in EDX. */
    extend_frame(frame, (unsigned char[]){7,12, 7,45, 9,9,2}, 7);
    f = (struct fixture){
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK, [UNW_X86_EDX] = 0x203,
                 [UNW_X86_EFLAGS] = 0x202, [UNW_X86_GS] = 0x63},
        .stack = {END}, .padded_frame = frame,
    };
    unw_flush_cache(as, 0, 0);
    assert(!unw_init_remote(&c, as, &f) && unw_step(&c) == 1);
    unw_save_loc_t loc;
    unw_word_t word;
    assert(!unw_get_save_loc(&c, UNW_X86_GS, &loc) && loc.type == UNW_SLT_NONE);
    assert(!unw_get_save_loc(&c, UNW_X86_ST1, &loc) && loc.type == UNW_SLT_NONE);
    assert(unw_get_reg(&c, UNW_X86_GS, &word) == -UNW_EBADREG);
    assert(unw_set_reg(&c, UNW_X86_GS, 0) == -UNW_EBADREG);
    assert(unw_get_fpreg(&c, UNW_X86_ST1, &fp) == -UNW_EBADREG);
    saved_in(&c, UNW_X86_EFLAGS, UNW_X86_EDX);
    assert(value(&c, UNW_X86_EFLAGS) == 0x203);
    assert(!unw_set_reg(&c, UNW_X86_EFLAGS, 0x247) && f.regs[UNW_X86_EDX] == 0x247);
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(f.regs[UNW_X86_EFLAGS] == 0x247 && f.regs[UNW_X86_GS] == 0x63);
    unw_flush_cache(as, 0, 0);
}

static void check_exception_args(unw_addr_space_t as, int pinned)
{
    /* DWARF 5 §6.4.2.3, i386 psABI §2.4.2: after the saved EIP
       rule, DW_CFA_undefined for EAX, EDX and EBX. */
    unsigned char frame[PADDED_SIZE] = {0};
    extend_frame(frame, (unsigned char[]){7,0, 7,2, 7,3}, 6);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK, [UNW_X86_EAX] = 5},
        .stack = {END}, .padded_frame = frame,
    };
    unw_cursor_t c;
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &f) == 0);
    unw_cursor_t original = c;
    assert(unw_set_reg(&c, UNW_X86_EAX, 10) == 0);
    assert(value(&original, UNW_X86_EAX) == 5);
    assert(unw_step(&c) == 1 && value(&c, UNW_X86_EAX) == 10);
    unw_cursor_t copy = c;
    for (int i = 0; i < 2; ++i) {
        assert(unw_set_reg(&c, UNW_X86_EAX, 11 + i) == 0);
        assert(unw_set_reg(&c, UNW_X86_EDX, 21 + i) == 0);
        assert(unw_set_reg(&c, UNW_X86_EBX, 42) == -UNW_EBADREG);
    }
    assert(value(&copy, UNW_X86_EAX) == 10);
    assert(f.regs[UNW_X86_EAX] == 5 && f.regs[UNW_X86_EDX] == 0);
    /* x86-readonly-esp: the pin writes at the computed caller SP. */
    assert(unw_set_reg(&copy, UNW_REG_SP, 123) == (pinned ? 0 : -UNW_EREADONLYREG));
    assert(f.stack[1] == (pinned ? 123U : 0U));
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && f.resumed);
    assert(f.regs[UNW_X86_EAX] == 12 && f.regs[UNW_X86_EDX] == 22);
    unw_flush_cache(as, 0, 0);
}

int main(int argc, char **argv)
{
    int pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    unw_accessors_t accessors = {
        .access_mem = mem, .access_reg = reg, .access_fpreg = fpreg,
        .find_proc_info = find, .put_unwind_info = put, .get_dyn_info_list_addr = dynamic_list,
        .get_proc_name = describe, .get_elf_filename = describe, .resume = resume,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);

    check_locations(as);
    if (!pinned) {
        check_simd_cfi(as);
        check_other_cfi(as);
    }
    check_remote_dynamic(pinned, 0, 1, 0); /* remote-dyn-cursor-proc-info */
    if (!pinned) {
        check_remote_access(UNW_X86_EBX);
        check_remote_resume(UNW_X86_EIP);
    }
    check_exception_args(as, pinned);
    check_signal(as, 0, pinned);
    check_signal(as, 1, pinned);
    check_ebp_preserves_spilled_callee_saved(as, pinned);

    /* A foreign cursor can be aligned to four bytes even on x86-64. */
    _Alignas(8) struct { uint32_t padding; unw_cursor_t cursor; } storage;
    unw_cursor_t *cursor = &storage.cursor;
    assert((uintptr_t)cursor % 8 == 4);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK,
                 [UNW_X86_ECX] = 0xcafe, [UNW_X86_EDX] = 0xfeed},
        .stack = {END, 0},
    };
    if (!pinned) {
        check_got(as, cursor);
        /* foreign-addr-space: the public callbacks work, but the
           private bytes after unw_accessors_t belong to another ABI. */
        struct { unw_accessors_t acc; unsigned char opaque[64]; } foreign = {.acc = accessors};
        unw_addr_space_t other = (unw_addr_space_t)&foreign;
        assert(unw_init_remote(cursor, other, &f) == -UNW_EINVAL);
        unw_proc_info_t pi;
        unw_dyn_info_t di = {.start_ip = CODE, .end_ip = END,
                             .format = UNW_INFO_FORMAT_REMOTE_TABLE,
                             .u.rti = {.segbase = CFI, .table_len = 2, .table_data = TABLE}};
        assert(UNW_OBJ(dwarf_search_unwind_table)(other, CODE + 8, &di, &pi, 1, &f)
               == -UNW_EINVAL);
        assert(unw_get_proc_info_in_range(CODE, END, HEADER, sizeof(eh_header),
                                          0, 0, other, CODE + 8, &pi, 1, &f) == -UNW_EINVAL);
    }
    assert(unw_init_remote(cursor, as, &f) == 0);
    check_extra_registers(cursor, &f);
    assert(value(cursor, UNW_X86_ECX) == 0xcafe);
    assert(value(cursor, UNW_X86_EDX) == 0xfeed);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_REG_IP);
    /* Writing EIP twice must keep its register save location writable. */
    assert(unw_set_reg(cursor, UNW_REG_IP, CODE + 12) == 0);
    assert(value(cursor, UNW_REG_IP) == CODE + 12 && f.regs[UNW_REG_IP] == CODE + 12);
    assert(unw_set_reg(cursor, UNW_REG_IP, CODE + 8) == 0);
    assert(value(cursor, UNW_REG_IP) == CODE + 8 && f.regs[UNW_REG_IP] == CODE + 8);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_REG_IP);

    unw_fpreg_t fp, input = {.val128 = {{0x12, 0x34, 0x56, 0x78, 0x99, 0x98, 0x97, 0x96,
                                      0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88}}};
    assert(unw_set_fpreg(cursor, UNW_X86_XMM0, input) == 0);
    assert(memcmp(&f.fp, &input, sizeof(input)) == 0);
    assert(unw_get_fpreg(cursor, UNW_X86_XMM0, &fp) == 0);
    assert(memcmp(&fp, &input, sizeof(input)) == 0);

    assert(unw_step(cursor) == 1);
    assert(f.last_ip == CODE + 8);
    check_name(cursor, &f, 0, pinned);
    assert(value(cursor, UNW_REG_IP) == END);
    assert(value(cursor, UNW_REG_SP) == STACK + 4);
    assert(value(cursor, UNW_X86_ECX) == 0xcafe);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK);
    /* Writing EIP twice on a stepped frame updates the saved return address both times. */
    assert(unw_set_reg(cursor, UNW_REG_IP, END + 4) == 0);
    assert(value(cursor, UNW_REG_IP) == END + 4 && f.stack[0] == END + 4);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK);
    assert(unw_set_reg(cursor, UNW_REG_IP, END) == 0);
    assert(value(cursor, UNW_REG_IP) == END && f.stack[0] == END);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK);
    /* A rejected memory write leaves both the cached EIP and its save slot intact.
       x86-rejected-ip-write: the pin updates its IP cache before the write. */
    f.deny_writes = 1;
    assert(unw_set_reg(cursor, UNW_REG_IP, END + 8) == -UNW_EREADONLYREG);
    f.deny_writes = 0;
    assert(f.stack[0] == END);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK);
    if (pinned) {
        assert(unw_set_reg(cursor, UNW_REG_IP, END) == 0);
    } else {
        assert(value(cursor, UNW_REG_IP) == END);
    }
    assert(unw_step(cursor) == 0);
    assert(f.last_ip == END - 1);
    assert(value(cursor, UNW_REG_IP) == 0);

    unw_flush_cache(as, 0, 0);
    f.no_cfi = 1;
    f.regs[UNW_X86_EBP] = STACK + 4;
    f.stack[1] = 0;
    f.stack[2] = CODE + 16;
    /* The plausible EBP chain below is usable only with missing CFI. */
    const int errors[] = {-UNW_EBADFRAME, -UNW_EBADVERSION, -UNW_ENOMEM, -UNW_EINVAL, -UNW_ENOINFO};
    for (size_t i = 0; i < sizeof(errors) / sizeof(*errors); ++i) {
        struct fixture attempt = f;
        attempt.no_cfi = 0;
        if (errors[i] == -UNW_ENOINFO || errors[i] == -UNW_EINVAL)
            attempt.saved_pc_error = errors[i];
        else
            attempt.lookup_error = errors[i];
        assert(unw_init_remote(cursor, as, &attempt) == 0);
        /* x86-saved-pc-error: the pin retries EBP on a NoInfo read. */
        if (pinned && errors[i] == -UNW_ENOINFO) {
            assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 16);
            continue;
        }
        assert(unw_step(cursor) == errors[i]);
        assert(value(cursor, UNW_REG_IP) == CODE + 8);
        assert(value(cursor, UNW_REG_SP) == STACK + (pinned && errors[i] == -UNW_EINVAL ? 4 : 0));
    }
    /* x86-fde-read-error: the FDE exists, so a failure to read it is no reason to
       follow EBP. The pin does for NoInfo. */
    for (size_t i = 0; i < sizeof(errors) / sizeof(*errors); ++i) {
        struct fixture attempt = f;
        attempt.no_cfi = 0;
        attempt.fde_error = errors[i];
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(cursor, as, &attempt) == 0);
        if (pinned && errors[i] == -UNW_ENOINFO) {
            assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 16);
            continue;
        }
        assert(unw_step(cursor) == errors[i] && attempt.fde_found);
        assert(value(cursor, UNW_REG_IP) == CODE + 8 && value(cursor, UNW_REG_SP) == STACK);
        /* The unchanged cursor can step once the bytes are readable. */
        attempt.fde_error = attempt.fde_found = 0;
        if (!pinned) assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == END);
    }
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1);
    assert(value(cursor, UNW_REG_IP) == CODE + 16);
    assert(value(cursor, UNW_REG_SP) == STACK + 12);
    unw_word_t caller_ecx;
    assert(unw_get_reg(cursor, UNW_X86_ECX, &caller_ecx) == -UNW_EBADREG);

    unw_flush_cache(as, 0, 0);
    f.no_cfi = 0;
    f.regs[UNW_REG_SP] = STACK;
    assert(unw_init_remote(cursor, as, &f) == 0);
    if (!pinned) {
        /* x86-resume-write-error. Never continue with a partially installed frame. */
        const int rejected[] = {UNW_REG_IP, UNW_REG_SP, UNW_X86_EBX};
        for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
            struct fixture attempt = f;
            attempt.reject_reg = rejected[i] + 1;
            assert(unw_init_remote(cursor, as, &attempt) == 0);
            assert(unw_step(cursor) == 1);
            assert(unw_resume(cursor) == -UNW_EREADONLYREG && !attempt.resumed);
        }
        assert(unw_init_remote(cursor, as, &f) == 0);
    }
    check_metadata_and_resume(as, cursor, &f);

#if UINTPTR_MAX > UINT32_MAX
    unw_proc_info_t raw, indexed;
    assert(unw_get_proc_info_in_range(CODE, END, CFI, sizeof(eh_frame), 0, 0,
                                      as, CODE + 8, &raw, 1, &f) == 0);
    assert(raw.start_ip == CODE && raw.end_ip == END);
    assert((uintptr_t)raw.unwind_info == CFI + 20);
    const struct { unw_word_t addr, len; } indexes[] = {
        {HEADER, sizeof(eh_header)}, {WIDE_HEADER, sizeof(wide_header)},
    };
    for (size_t i = 0; i < sizeof(indexes) / sizeof(indexes[0]); ++i) {
        const unw_word_t addr = indexes[i].addr, len = indexes[i].len;
        for (int need = 1; need >= 0; --need) {
            assert(unw_get_proc_info_in_range(CODE, END, addr, len, 0, 0,
                                              as, CODE + 8, &indexed, need, &f) == 0);
            assert(indexed.start_ip == raw.start_ip && indexed.end_ip == raw.end_ip);
            assert(indexed.unwind_info == (need ? raw.unwind_info : NULL));
        }
        /* A partial pair is ignored, and only the last one names the FDE. */
        assert(unw_get_proc_info_in_range(CODE, END, addr, len - 1, 0, 0,
                                          as, CODE + 8, &indexed, 0, &f) == -UNW_ENOINFO);
    }

    /* The complete pair is used even though the count declares 2^32 more. */
    assert(unw_get_proc_info_in_range(CODE, END, LARGE_COUNT_HEADER, sizeof(large_count_header),
                                      0, 0, as, CODE + 8, &indexed, 1, &f) == 0);
    assert(indexed.start_ip == raw.start_ip && indexed.unwind_info == raw.unwind_info);

    /* The last byte may be UINT32_MAX. A readable prefix cannot make
       a longer range valid, for either an index or a raw section. */
    const unw_word_t limit = UINT32_MAX - HEADER + 1;
    assert(unw_get_proc_info_in_range(CODE, END, HEADER, limit, 0, 0,
                                      as, CODE + 8, &indexed, 1, &f) == 0);
    assert(unw_get_proc_info_in_range(CODE, END, HEADER, limit + 1, 0, 0,
                                      as, CODE + 8, &indexed, 1, &f) == -UNW_EBADFRAME);
    assert(unw_get_proc_info_in_range(CODE, END, CFI, UINT32_MAX, 0, 0,
                                      as, CODE + 8, &raw, 1, &f) == -UNW_EBADFRAME);

    /* LSB Core 5.0 §§10.5–10.6. The index is relative to HEADER. The
       CIE's R field selects datarel | sdata4 for the FDE, with no GOT
       supplied to the range API. A header-relative FDE would miss CODE. */
    unsigned char padded[PADDED_SIZE] = {0};
    memcpy(padded, eh_frame, sizeof(eh_frame));
    padded[16] = 0x3b;
    uint32_t initial_pc = CODE;
    memcpy(padded + 28, &initial_pc, sizeof(initial_pc));
    f.padded_frame = padded;
    assert(unw_get_proc_info_in_range(CODE, END, HEADER, sizeof(eh_header), 0, 0,
                                      as, CODE + 8, &indexed, 1, &f) == 0);
    assert(indexed.start_ip == CODE && indexed.end_ip == END && indexed.gp == 0);
    initial_pc -= HEADER;
    memcpy(padded + 28, &initial_pc, sizeof(initial_pc));
    assert(unw_get_proc_info_in_range(CODE, END, HEADER, sizeof(eh_header), 0, 0,
                                      as, CODE + 8, &indexed, 1, &f) == -UNW_ENOINFO);

    /* A version byte alone must not select the indexed lookup. Move
       the FDE and update its CIE pointer and PC-relative initial PC. */
    memset(padded, 0, sizeof(padded));
    memcpy(padded, eh_frame, 20);
    memcpy(padded + PADDED_FDE, eh_frame + 20, 20);
    const uint32_t length = PADDED_FDE - 4, back = PADDED_FDE + 4;
    const uint32_t relative = CODE - (CFI + PADDED_FDE + 8);
    memcpy(padded, &length, 4);
    memcpy(padded + PADDED_FDE + 4, &back, 4);
    memcpy(padded + PADDED_FDE + 8, &relative, 4);
    assert(unw_get_proc_info_in_range(CODE, END, CFI, sizeof(padded), 0, 0,
                                      as, CODE + 8, &raw, 1, &f) == 0);
    assert(raw.start_ip == CODE && raw.end_ip == END);
    assert((uintptr_t)raw.unwind_info == CFI + PADDED_FDE);
    f.padded_frame = NULL;

    unw_word_t section[sizeof(debug_frame) / sizeof(unw_word_t)];
    /* Ordinary mmap can also return a low address under Valgrind. */
    unw_word_t *low = mmap(NULL, sizeof(debug_frame), PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    assert(low != MAP_FAILED && (uintptr_t)low <= UINT32_MAX);
    assert((uintptr_t)section > UINT32_MAX);
    check_debug_frame(as, cursor, low);
    assert(munmap(low, sizeof(debug_frame)) == 0);
    check_debug_frame(as, cursor, section);
#endif

    /* fallback-stop-unwind: signal instruction probes, EBP/saved-RA reads,
       and dynamic-list stops propagate -UNW_ESTOPUNWIND without advancing. */
    if (!pinned) {
        unw_flush_cache(as, 0, 0);
        struct fixture sf = {
            .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK, [UNW_X86_EBP] = STACK},
            .stack = {STACK + 16, END},
            .no_cfi = 1,
            .stop_mem_addr = CODE + 8,
        };
        assert(unw_init_remote(cursor, as, &sf) == 0);
        assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
        assert(value(cursor, UNW_REG_IP) == CODE + 8 && value(cursor, UNW_REG_SP) == STACK);
        sf.stop_mem_addr = 0;
        sf.stop_ebp_reg = 1;
        assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
        assert(value(cursor, UNW_REG_IP) == CODE + 8 && value(cursor, UNW_REG_SP) == STACK);
        sf.stop_ebp_reg = 0;
        const unw_word_t stops[] = {STACK, STACK + 4};
        for (size_t i = 0; i < sizeof(stops) / sizeof(stops[0]); ++i) {
            sf.stop_mem_addr = stops[i];
            assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
            assert(value(cursor, UNW_REG_IP) == CODE + 8 && value(cursor, UNW_REG_SP) == STACK);
        }
        sf.stop_mem_addr = 0;
        assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == END);

        /* Dynamic list address, header, and entry stops. */
        sf = (struct fixture){
            .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK},
            .stack = {END}, .no_cfi = 1, .jit = 1, .stop_dyn_list = 1,
        };
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(cursor, as, &sf) == 0);
        assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
        assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
        assert(value(cursor, UNW_REG_IP) == CODE + 8 && value(cursor, UNW_REG_SP) == STACK);
        sf.stop_dyn_list = 0;
        const unw_word_t jit_stops[] = {LIST, NODE};
        for (size_t i = 0; i < sizeof(jit_stops) / sizeof(jit_stops[0]); ++i) {
            sf.stop_mem_addr = jit_stops[i];
            assert(unw_init_remote(cursor, as, &sf) == 0);
            assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
            assert(value(cursor, UNW_REG_IP) == CODE + 8 && value(cursor, UNW_REG_SP) == STACK);
            sf.stop_mem_addr = 0;
            assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == END);
        }
    }

    /* EIP 0 with two valid EBP records and no return address at ESP, plus no-FP stop. */
    {
        unw_flush_cache(as, 0, 0);
        struct fixture nf = {
            .regs = {[UNW_REG_IP] = 0, [UNW_REG_SP] = STACK, [UNW_X86_EBP] = STACK},
            .stack = {STACK + 8, CODE + 0x10, 0, CODE + 0x20},
            .no_cfi = 1,
        };
        assert(unw_init_remote(cursor, as, &nf) == 0);
        assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 0x10);
        assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 0x20);
        assert(unw_step(cursor) == 0);
        if (!pinned) {
            /* x86-frame-pointer-below-sp: no frame pointer stops cleanly. */
            nf.regs[UNW_X86_EBP] = 0;
            assert(unw_init_remote(cursor, as, &nf) == 0);
            assert(unw_step(cursor) == 0 && unw_step(cursor) == 0);
            nf.regs[UNW_REG_SP] = STACK + 16;
            nf.regs[UNW_X86_EBP] = STACK;
            assert(unw_init_remote(cursor, as, &nf) == 0);
            assert(unw_step(cursor) == 0 && unw_step(cursor) == 0);

            /* null-call-recovery: the caller is at the top of the stack, and
               its EBP still leads on. */
            struct fixture nc = {
                .regs = {[UNW_REG_SP] = STACK, [UNW_X86_EBP] = STACK + 8, [UNW_X86_ECX] = 77},
                .stack = {CODE + 0x40, 0, 0, CODE + 0x20},
                .no_cfi = 1,
            };
            const unw_word_t stops[] = {STACK, CODE + 0x38};
            for (size_t i = 0; i < 2; ++i) {
                nc.stop_mem_addr = stops[i];
                assert(unw_init_remote(cursor, as, &nc) == 0);
                assert(unw_step(cursor) == -UNW_ESTOPUNWIND && value(cursor, UNW_REG_IP) == 0);
            }
            nc.stop_mem_addr = 0;
            assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 0x40);
            assert(value(cursor, UNW_REG_SP) == STACK + 4 && value(cursor, UNW_X86_ECX) == 77);
            assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 0x20);
            assert(unw_step(cursor) == 0);
            nc.regs[UNW_X86_EBP] = 0;
            assert(unw_init_remote(cursor, as, &nc) == 0);
            assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == CODE + 0x40);
            assert(unw_step(cursor) == 0);
        }
    }

    unw_flush_cache(as, 0, 0);
    f = (struct fixture){
        .regs = {[UNW_REG_IP] = CODE + 8, [UNW_REG_SP] = STACK},
        .stack = {END}, .no_cfi = 1, .jit = 1,
    };
    assert(unw_init_remote(cursor, as, &f) == 0);
    /* remote-dyn-list-layout: the pinned i386 walker follows generation
       as an address and stops before reaching the registered table. */
    if (pinned)
        assert(unw_step(cursor) == 0 && value(cursor, UNW_REG_IP) == 0);
    else
        assert(unw_step(cursor) == 1 && value(cursor, UNW_REG_IP) == END);

    unw_destroy_addr_space(as);
    puts("PASS: i386 C ABI remote unwind");
    return 0;
}
