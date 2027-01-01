/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Remote-callback fixture for the generic AArch64 namespace: the hosted remote
   backend on x86-64 and the native libunwind-aarch64.so.11 under QEMU. A
   synthetic target supplies registers, memory, a remote .eh_frame_hdr table,
   a Linux rt_sigframe and an instruction PAC mask.

   Ordinary and explicitly undefined signing-state rules (`aarch64-pac-ret-pc`).
   Fallback without CFI (`aarch64-frameless-leaf`, `aarch64-fallback-pac`):
   - A sampled leaf with zero X29 recovers the live X30 once, preserves SP and
     stops when the caller has no frame record.
   - A leaf that allocates 32 bytes is sampled at each instruction. The walk
     must recover the caller SP, then use the caller's CFI to find its saved
     return address. When code reads fail, the step still succeeds and
     retains the sampled SP.
   - Leaf and frame-record paths check the next FDE lookup with and without a
     target instruction mask.
   - An overlapping record (`aarch64-frame-record-validity`) and a misaligned
     DWARF return (`aarch64-return-pc`) fail without changing IP or SP.

   A registered DYNAMIC procedure is reported by IP and for a cursor
   (test_remote_dynamic.h, `remote-dyn-cursor-proc-info`).

   Registers:
   - SP and PSTATE values and save locations at capture, after an ordinary
     DWARF step (also with a PAC-signed return) and in the interrupted signal
     context. UNW_REG_IP (X30) follows the unwind; UNW_AARCH64_PC keeps the
     sample. Writes to either update only that register; SP writes fail.
   - A VG save at CFA - 16 replaces the sampled vector length, and
     unw_get_save_loc reports the stack address (`aarch64-saved-vg`).
   - DW_OP_AARCH64_operation / DW_SUB_OP_AARCH64_sign is rejected with
     -UNW_EBADVERSION on remote targets without privileged PAC keys
     (`aarch64-dw-op-operation`).
   - ELR_mode is rejected as an LR source even when Linux PSTATE is available
     (`aarch64-elr-mode`).
   - X30 and X19 saved in V0 and V1 are recovered, and an X19 edit through V1
     keeps its upper lane (`aarch64-simd-sources`). A client without
     V0 or X19 ends the walk (`step-without-fp-registers`,
     `step-without-sampled-register`).
   - On x86-64 a valid V0 write passes through the shared x86-64 long double
     trampoline, and all ten payload bytes are compared.

   Vectors (`aarch64-fpreg-width`, `aarch64-z-alias`):
   - Live V8 is distinguished from an eight-byte DWARF spill and a 16-byte
     Linux FPSIMD slot (including a sample truncated immediately after the
     528-byte FPSIMD record). D8-D15 edits leave the adjacent words intact, and
     an undersized FPSIMD record is rejected.
   - All V8-V15 aliases of Z spills support read, write and resume, including
     bytes beyond the host's long double payload.

   Signal frames (`aarch64-signal-read`, `aarch64-sigreturn-svc`):
   - The classifier reports failures reading the first and second trampoline
     instructions independently. Accessor stops, and an unreadable second
     instruction after a matching MOV, abort the step.
   - A sample at the SVC instruction is not a signal frame in the C ABI. A
     rejected write to the saved PC leaves the cursor unchanged.

   Metadata, iteration and resume:
   - Both remote name APIs pass the requested IP at an adjacent symbol
     boundary and after a signal. Both preserve the accessor's offset on
     truncation and leave it untouched when the accessor fails before
     writing it.
   - Each instruction of a standard PLT entry is classified as PLT.
   - A state from unw_reg_states_iterate recovers the caller through
     unw_apply_reg_state after a failed lookup. A terminal return still
     installs the computed SP.
   - Remote resume checks SP, X29, X30 and PC before the callback and rejects
     each failed write, including V8 after a signal step
     (`aarch64-resume-write-error`).
   - Big-endian address spaces are rejected (`aarch64-target-order`).

   --pinned (native only) skips the allocating-leaf, PAC, bad-return, resume,
   vector and SIMD-source checks. It expects the pin to stop at zero X29, lose
   the VG save, return -UNW_EINVAL for DW_OP_AARCH64_operation and unreadable
   trampoline code, take PSTATE as the ELR_mode return address and accept
   big-endian address spaces. */

#define _GNU_SOURCE
#include <assert.h>
#include <endian.h>
#include <libunwind-aarch64.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_alloc.h"
#include "test_remote_dynamic.h"
#include "test_resume_zero_ip.h"

/* libunwind-aarch64.h and the GNU/Linux AArch64 ABI baseline also describe
   the layouts used by an x86-64 process with the AArch64 backend. */
_Static_assert(sizeof(unw_cursor_t) == 2000, "AArch64 cursor size");
_Static_assert(_Alignof(unw_cursor_t) == 8, "AArch64 cursor alignment");
_Static_assert(sizeof(unw_proc_info_t) == 72, "AArch64 procedure info size");
_Static_assert(sizeof(unw_save_loc_t) == 24, "AArch64 save location size");
_Static_assert(sizeof(unw_dyn_info_t) == 80, "AArch64 dynamic info size");
_Static_assert(sizeof(unw_fpreg_t) == 16, "AArch64 long double size");
_Static_assert(_Alignof(unw_fpreg_t) == 16, "AArch64 long double alignment");
_Static_assert(sizeof(unw_accessors_t) == 88, "AArch64 accessor table size");
_Static_assert(offsetof(unw_accessors_t, ptrauth_insn_mask) == 80, "PAC accessor offset");

/* libunwind's remote table extension, also declared by Linux perf. */
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t,
                                             unw_dyn_info_t *, unw_proc_info_t *,
                                             int, void *);

enum {
    CODE_START = 0x1000,
    CODE_END = 0x1100,
    STOPPED_PC = 0x1020,
    INCOMING_LR = 0x1934,
    CALLER_PC = 0x2004,
    CFI_ADDR = 0x4000,
    TABLE_ADDR = 0x4100,
    STACK_ADDR = 0x8000,
    CALLER_FP = 0x9000,
    SCRATCH = 0x7171,
    FDE_NOP_OFFSET = 41,
    TRAMPOLINE_ADDR = 0x5000,
    PLT_ADDR = 0x5200,
    LEAF_ADDR = 0x5400,
    SIGNAL_FRAME_ADDR = 0x6000,
    INTERRUPTED_SP = 0x8010,
    INTERRUPTED_PC = 0x1024,
};

/* Synthetic instruction mask as supplied by Linux NT_ARM_PAC_MASK. */
static const unw_word_t pac_mask = UINT64_C(0x007f000000000000);

/* DWARF 5 §6.4.1 and §6.4.2, with .eh_frame encoding per LSB Core 5.0 §10.5.
   The zR CIE selects pcrel/sdata4 FDE addresses (0x1b), defines CFA = SP + 16,
   and uses x30 as its return column (AADWARF64 §4.3). The FDE describes
   [0x1000, 0x1100), saves x29 at CFA - 16 and x30 at CFA - 8. */
static const unsigned char eh_frame[] = {
    0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
    1, 0x78, 30, 1, 0x1b,  0x0c, 31, 16,
    0x14, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xcf, 0xff, 0xff,
    0, 1, 0, 0,  0,  0x9d, 2,  0x9e, 1,  0, 0, 0,
    0, 0, 0, 0,  0, 0, 0, 0,
};

/* The .eh_frame_hdr search table has one data-relative pair, as passed by
   perf for UNW_INFO_FORMAT_REMOTE_TABLE. Both offsets use CFI_ADDR as base. */
static const int32_t search_table[] = {CODE_START - CFI_ADDR, 0x14};

#ifdef __FreeBSD__
/* struct sigframe in <machine/frame.h>, and the code that the handler returns to in
   sys/arm64/arm64/sigtramp.S. */
enum {
    SIGNAL_GPRS = 96, SIGNAL_VECTORS = SIGNAL_GPRS + 34 * 8,
    SIGNAL_FLAGS = SIGNAL_VECTORS + 528, SIGNAL_RECORDS = SIGNAL_FLAGS + 8,
};
static const uint32_t trampoline[] = {
    0x910003e0, 0x91014000, 0xd2803428, 0xd4000001, 0xd503201f, 0x910003e0,
};
#else
enum { SIGNAL_GPRS = 312, SIGNAL_VECTORS = 592 + 16 };
/* Linux arm64 vDSO sigreturn.S: mov x8, #__NR_rt_sigreturn; svc #0. Place another MOV at the
   end of a word. The SVC after it is unreadable. */
static const uint32_t trampoline[] = {
    0xd2801168, 0xd4000001, 0xd503201f, 0xd503201f, 0xd503201f, 0xd2801168,
};
#endif

/* Linux arm64 rt_sigframe starts with siginfo followed by the kernel ucontext
   (arch/arm64/kernel/signal.c and arch/arm64/include/uapi/asm/sigcontext.h).
   The reserved context area begins with a zero terminator. */
static const unw_word_t signal_frame[] = {
    [(SIGNAL_GPRS + UNW_AARCH64_X29 * 8) / 8] = CALLER_FP,
    [(SIGNAL_GPRS + UNW_AARCH64_X30 * 8) / 8] = CALLER_PC,
    [(SIGNAL_GPRS + UNW_AARCH64_SP * 8) / 8] = INTERRUPTED_SP,
    [(SIGNAL_GPRS + UNW_AARCH64_PC * 8) / 8] = INTERRUPTED_PC,
    [(SIGNAL_GPRS + UNW_AARCH64_PSTATE * 8) / 8] = 0x60000000,
#ifdef __FreeBSD__
    [SIGNAL_RECORDS / 8] = 0,
#else
    [592 / 8] = 0,
#endif
};

struct fixture {
    unw_word_t regs[UNW_AARCH64_PSTATE + 1];
    unw_word_t stack[2];
    unsigned char frame_data[sizeof(eh_frame)];
    unw_fpreg_t fpreg[32];
    int missing_reg; /* unless 0, access_reg has no such register */
    int fpreg_result; /* unless 0, access_fpreg returns it */
    /* Linux arm64 UAPI asm/sigcontext.h: FPSIMD header, vregs, terminator. */
    unw_word_t fpsimd[2 + 32 * 2 + 2];
    unw_word_t spill[3];
    unw_word_t metadata_ip;
    int reject_write;
    unsigned writes, resumed;
    bool refuse_lookup;
    bool fail_before_offset;
    bool unreadable_leaf;
    bool stop_code_read;
    bool stop_leaf_read;
    bool stop_proc_name;
    bool stop_dyn_list;
    bool zero_signal_pc;
    bool truncate_after_fpsimd;
    unw_word_t stop_mem_addr;
};

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *fixture = arg;
    (void)as;
    if (!write && fixture->stop_mem_addr && addr == fixture->stop_mem_addr)
        return -UNW_ESTOPUNWIND;
    unw_word_t *slot = NULL;
    if (addr >= STACK_ADDR - 24 && addr < STACK_ADDR)
        slot = &fixture->spill[(addr - (STACK_ADDR - 24)) / 8];
#ifdef __FreeBSD__
    if (addr >= SIGNAL_FRAME_ADDR + SIGNAL_VECTORS &&
        addr < SIGNAL_FRAME_ADDR + SIGNAL_VECTORS + 32 * 16)
        slot = &fixture->fpsimd[2 + (addr - (SIGNAL_FRAME_ADDR + SIGNAL_VECTORS)) / 8];
    if (addr == SIGNAL_FRAME_ADDR + SIGNAL_FLAGS && !write) {
        *value = fixture->fpsimd[0] != 0; /* _MC_FP_VALID */
        return 0;
    }
#else
    if (fixture->truncate_after_fpsimd && addr >= SIGNAL_FRAME_ADDR + 592 + 528)
        return -UNW_EINVAL;
    if (addr >= SIGNAL_FRAME_ADDR + 592 &&
        addr <= SIGNAL_FRAME_ADDR + 592 + sizeof(fixture->fpsimd) - 8)
        slot = &fixture->fpsimd[(addr - (SIGNAL_FRAME_ADDR + 592)) / 8];
#endif
    if (slot) {
        assert(addr % 8 == 0);
        if (write)
            *slot = *value;
        else
            *value = *slot;
        return 0;
    }
    if (write)
        return -UNW_EREADONLYREG;

    /* AArch64 fixtures and this test's GNU/Linux hosts are little-endian. */
    if (addr >= CFI_ADDR && addr <= CFI_ADDR + sizeof(eh_frame) - sizeof(*value))
        memcpy(value, fixture->frame_data + (addr - CFI_ADDR), sizeof(*value));
    else if (addr == TABLE_ADDR)
        memcpy(value, search_table, sizeof(*value));
    else if (addr == STACK_ADDR || addr == STACK_ADDR + sizeof(*value))
        *value = fixture->stack[(addr - STACK_ADDR) / sizeof(*value)];
    else if ((addr >= CODE_START && addr < CODE_END) ||
             (addr >= CALLER_PC - sizeof(*value) && addr <= CALLER_PC + sizeof(*value)))
        /* Two A64 NOPs (Arm A64 ISA: HINT #0). */
        *value = UINT64_C(0xd503201fd503201f);
    else if (addr == LEAF_ADDR || addr == LEAF_ADDR + 8) {
        /* Arm ARM A64: sub sp,sp,#32; nop; add sp,sp,#32; ret. */
        const uint32_t leaf[] = {0xd10083ff, 0xd503201f, 0x910083ff, 0xd65f03c0};
        if (fixture->stop_leaf_read)
            return -UNW_ESTOPUNWIND;
        if (fixture->unreadable_leaf)
            return -UNW_EINVAL;
        memcpy(value, (const char *)leaf + (addr - LEAF_ADDR), sizeof(*value));
    }
    else if (fixture->stop_code_read &&
             (addr == TRAMPOLINE_ADDR + 32 || addr == TRAMPOLINE_ADDR + 24))
        return -UNW_ESTOPUNWIND;
    else if (addr >= TRAMPOLINE_ADDR &&
             addr <= TRAMPOLINE_ADDR + sizeof(trampoline) - sizeof(*value))
        memcpy(value, (const char *)trampoline + (addr - TRAMPOLINE_ADDR), sizeof(*value));
    else if (addr >= PLT_ADDR && addr < PLT_ADDR + 16) {
        /* Arm SysV ABI standard PLT entry: ADRP/LDR followed by ADD/BR. */
        const uint32_t plt[] = {0x90000010, 0xf9400211, 0x91000210, 0xd61f0220, 0xd503201f};
        memcpy(value, (const char *)plt + (addr - PLT_ADDR), sizeof(*value));
    }
    else if (fixture->zero_signal_pc && (addr == CALLER_FP || addr == CALLER_FP + 8))
        *value = addr == CALLER_FP ? 0 : CALLER_PC + 0x100;
    else if (addr >= SIGNAL_FRAME_ADDR &&
             addr <= SIGNAL_FRAME_ADDR + sizeof(signal_frame) - sizeof(*value)) {
        if (fixture->zero_signal_pc && addr == SIGNAL_FRAME_ADDR + SIGNAL_GPRS + UNW_AARCH64_PC * 8)
            *value = 0;
        else
            memcpy(value, (const char *)signal_frame + (addr - SIGNAL_FRAME_ADDR), sizeof(*value));
    }
    else
        return -UNW_EINVAL;
    return 0;
}

static int access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *fixture = arg;
    (void)as;
    if (reg == UNW_AARCH64_VG && !write) {
        *value = 4;
        return 0;
    }
    if (reg < 0 || reg > UNW_AARCH64_PSTATE)
        return -UNW_EBADREG;
    if (fixture->missing_reg && reg == fixture->missing_reg)
        return -22; /* perf's -EINVAL */
    if (write) {
        if (fixture->reject_write && reg == fixture->reject_write)
            return -UNW_EREADONLYREG;
        ++fixture->writes;
        fixture->regs[reg] = *value;
    } else
        *value = fixture->regs[reg];
    return 0;
}

static int access_fpreg(unw_addr_space_t as, unw_regnum_t reg, unw_fpreg_t *value,
                       int write, void *arg)
{
    struct fixture *fixture = arg;
    (void)as;
    if (fixture->fpreg_result)
        return fixture->fpreg_result;
    if (reg < UNW_AARCH64_V0 || reg > UNW_AARCH64_V31)
        return -UNW_EBADREG;
    if (write && fixture->reject_write == reg)
        return -UNW_EREADONLYREG;
    if (write)
        memcpy(&fixture->fpreg[reg - UNW_AARCH64_V0], value, sizeof(*value));
    else
        memcpy(value, &fixture->fpreg[reg - UNW_AARCH64_V0], sizeof(*value));
    return 0;
}

static int find_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                          int need_unwind_info, void *arg)
{
    const struct fixture *fixture = arg;
    unw_dyn_info_t di = {
        .start_ip = CODE_START,
        .end_ip = CODE_END,
        .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .u.rti = {.segbase = CFI_ADDR, .table_len = 1, .table_data = TABLE_ADDR},
    };
    if (fixture->refuse_lookup || ip < CODE_START || ip >= CODE_END)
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
    const struct fixture *fixture = arg;
    (void)as;
    (void)addr;
    if (fixture->stop_dyn_list)
        return -UNW_ESTOPUNWIND;
    return -UNW_ENOINFO;
}

static unw_word_t ptrauth_insn_mask(unw_addr_space_t as, void *arg)
{
    (void)as;
    (void)arg;
    return pac_mask;
}

static unw_word_t reg_value(unw_cursor_t *cursor, unw_regnum_t reg)
{
    unw_word_t value = 0;
    assert(unw_get_reg(cursor, reg, &value) == 0);
    return value;
}

static int resume_target(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    assert(f->writes >= 4);
    assert(f->regs[UNW_AARCH64_SP] == STACK_ADDR + 16);
    assert(f->regs[UNW_AARCH64_X29] == CALLER_FP);
    assert(f->regs[UNW_AARCH64_X30] == CALLER_PC);
    assert(f->regs[UNW_AARCH64_PC] == reg_value(cursor, UNW_REG_IP));
    if (f->fpsimd[0]) {
        /* PC and X30 are distinct across a signal frame. */
        assert(f->regs[UNW_AARCH64_PC] == INTERRUPTED_PC);
        assert(memcmp(&f->fpreg[8], &f->fpsimd[2 + 8 * 2], 16) == 0);
    } else {
        assert(f->regs[UNW_AARCH64_PC] == CALLER_PC);
    }
    ++f->resumed;
    return 0;
}

static void check_resume(unw_addr_space_t as)
{
    /* aarch64-resume-write-error: every rejected installation must stop
       before the callback can continue the thread (unw_resume(3)). */
    const int reject[] = {0, UNW_AARCH64_SP, UNW_AARCH64_X29,
                          UNW_AARCH64_X30, UNW_AARCH64_PC};
    for (unsigned i = 0; i < sizeof(reject) / sizeof(*reject); ++i) {
        struct fixture f = {
            .regs = {[UNW_AARCH64_PC] = STOPPED_PC, [UNW_AARCH64_SP] = STACK_ADDR,
                     [UNW_AARCH64_X29] = STACK_ADDR, [UNW_AARCH64_X30] = INCOMING_LR},
            .stack = {CALLER_FP, CALLER_PC},
            .reject_write = reject[i],
        };
        memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, as, &f) == 0);
        assert(unw_step(&cursor) == 1);
        assert(unw_resume(&cursor) == (reject[i] ? -UNW_EREADONLYREG : 0));
        assert(f.resumed == !reject[i]);
    }

    /* misaligned-ip: remote resume rejects a misaligned PC before writing registers. */
    struct fixture bad = {
        .regs = {[UNW_AARCH64_PC] = STOPPED_PC, [UNW_AARCH64_SP] = STACK_ADDR,
                 [UNW_AARCH64_X29] = STACK_ADDR, [UNW_AARCH64_X30] = INCOMING_LR},
    };
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &bad) == 0);
    assert(unw_set_reg(&cursor, UNW_REG_IP, CODE_START + 2) == 0);
    assert(unw_resume(&cursor) == -UNW_EINVALIDIP);
    assert(!bad.resumed);
}

static int get_metadata(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                        unw_word_t *offset, void *arg)
{
    (void)as;
    struct fixture *f = arg;
    f->metadata_ip = ip;
    if (f->stop_proc_name)
        return -UNW_ESTOPUNWIND;
    if (f->fail_before_offset)
        return -UNW_ENOMEM;
    const char *name;
    unw_word_t start;
    if (ip >= LEAF_ADDR && ip < LEAF_ADDR + 16) {
        name = "leaf";
        start = LEAF_ADDR;
    } else if (ip >= CODE_START && ip < CODE_END) {
        name = "sample";
        start = CODE_START;
    } else if (ip >= CALLER_PC - 16 && ip < CALLER_PC) {
        name = "caller";
        start = CALLER_PC - 16;
    } else if (ip >= CALLER_PC && ip < CALLER_PC + 16) {
        name = "next";
        start = CALLER_PC;
    } else {
        return -UNW_ENOINFO;
    }
    if (offset)
        *offset = ip - start;
    if (len <= strlen(name)) {
        if (len)
            buf[0] = 0;
        return -UNW_ENOMEM;
    }
    strcpy(buf, name);
    return 0;
}

static void check_leaf_without_frame_record(unw_addr_space_t as, bool pinned)
{
    struct fixture fixture = {
        .regs = {
            [UNW_AARCH64_PC] = STOPPED_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            [UNW_AARCH64_X29] = 0,
            [UNW_AARCH64_X30] = CALLER_PC,
        },
        .refuse_lookup = true,
    };
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    /* aarch64-frameless-leaf: the pinned fallback stops at a zero X29. */
    if (pinned) {
        assert(unw_step(&cursor) == 0);
        return;
    }
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    assert(unw_step(&cursor) == 0);
}

static void check_bad_returns(unw_addr_space_t as)
{
    struct fixture f = {
        .regs = {[UNW_AARCH64_PC] = STOPPED_PC, [UNW_AARCH64_SP] = STACK_ADDR,
                 [UNW_AARCH64_X29] = STACK_ADDR + 4, [UNW_AARCH64_X30] = CALLER_PC},
        .stack = {CALLER_FP, 0x1235},
    };
    unw_cursor_t c;
    /* aarch64-return-pc: reject a misaligned DWARF return before committing CFA. */
    memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &f) == 0);
    assert(unw_step(&c) == -UNW_EINVALIDIP);
    assert(reg_value(&c, UNW_REG_IP) == STOPPED_PC);
    assert(reg_value(&c, UNW_REG_SP) == STACK_ADDR);

    /* aarch64-frame-record-validity: after a frameless leaf, the record
       [0x8004,0x8014) overlaps its aligned predecessor at 0x8010. */
    unw_flush_cache(as, 0, 0);
    f.refuse_lookup = true;
    unw_word_t prev = STACK_ADDR + 16;
    memcpy((unsigned char *)f.stack + 4, &prev, sizeof(prev));
    assert(unw_init_remote(&c, as, &f) == 0);
    assert(unw_step(&c) == 1);
    assert(unw_step(&c) == -UNW_EBADFRAME);
    assert(reg_value(&c, UNW_REG_IP) == CALLER_PC);
    assert(reg_value(&c, UNW_REG_SP) == STACK_ADDR);
    assert(reg_value(&c, UNW_AARCH64_X29) == STACK_ADDR + 4);
}

static void check_allocating_leaf(unw_addr_space_t as)
{
    /* aarch64-frameless-leaf: X29 is zero. Only the caller has CFI.
       Its saved LR at CFA - 8 is readable only with the recovered SP. */
    struct fixture fixture = {
        .regs = {[UNW_AARCH64_X30] = STOPPED_PC},
        .stack = {CALLER_FP, CALLER_PC},
    };
    memcpy(fixture.frame_data, eh_frame, sizeof(eh_frame));
    unw_cursor_t cursor;
    for (unsigned i = 0; i < 4; ++i) {
        fixture.regs[UNW_AARCH64_PC] = LEAF_ADDR + i * 4;
        fixture.regs[UNW_AARCH64_SP] = STACK_ADDR - ((i == 1 || i == 2) ? 32 : 0);
        assert(unw_init_remote(&cursor, as, &fixture) == 0);
        assert(unw_step(&cursor) == 1);
        assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
        assert(unw_step(&cursor) == 1);
        assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);
    }
    fixture.unreadable_leaf = true;
    fixture.regs[UNW_AARCH64_PC] = LEAF_ADDR + 4;
    fixture.regs[UNW_AARCH64_SP] = STACK_ADDR - 32;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR - 32);
}

static void check_signed_fallback(unw_accessors_t accessors, bool masked)
{
    /* aarch64-fallback-pac: try a leaf with and without a known start,
       then a frame record after an ordinary return. */
    if (!masked)
        accessors.ptrauth_insn_mask = NULL;
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    for (unsigned mode = 0; mode < 3; ++mode) {
        struct fixture f = {
            .regs = {[UNW_AARCH64_PC] = mode ? LEAF_ADDR : PLT_ADDR,
                     [UNW_AARCH64_SP] = STACK_ADDR, [UNW_AARCH64_X29] = STACK_ADDR,
                     [UNW_AARCH64_X30] = mode == 2 ? CALLER_PC : STOPPED_PC | pac_mask},
            .stack = {CALLER_FP, STOPPED_PC | pac_mask},
        };
        memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
        unw_cursor_t c;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_step(&c) == 1);
        if (mode == 2) {
            assert(reg_value(&c, UNW_REG_IP) == CALLER_PC);
            assert(unw_step(&c) == 1);
        }
        assert(reg_value(&c, UNW_REG_IP) == (masked ? STOPPED_PC : STOPPED_PC | pac_mask));
        unw_proc_info_t pi;
        assert(unw_get_proc_info(&c, &pi) == (masked ? 0 : -UNW_ENOINFO));
        if (masked)
            assert(pi.start_ip == CODE_START && pi.end_ip == CODE_END);
    }
    unw_destroy_addr_space(as);
}

static void check_names(unw_cursor_t *c, struct fixture *f, int caller)
{
    /* DWARF 5 §6.4.4: a return PC can equal the next function's entry. */
    const unw_word_t expected = caller ? CALLER_PC - 1 : INTERRUPTED_PC;
    const unw_word_t delta = caller ? 16 : INTERRUPTED_PC - CODE_START;
    const char *symbol = caller ? "caller" : "sample";
    for (int file = 0; file < 2; ++file) {
        int (*lookup)(unw_cursor_t *, char *, size_t, unw_word_t *) =
            file ? unw_get_elf_filename : unw_get_proc_name;
        size_t len = 16;
        char *name = test_alloc(len);
        f->metadata_ip = 0;
        unw_word_t offset = 0;
        assert(lookup(c, name, len, &offset) == 0);
        assert(f->metadata_ip == expected && !strcmp(name, symbol) && offset == delta);
        f->metadata_ip = 0;
        assert(lookup(c, name, 1, &offset) == -UNW_ENOMEM);
        assert(f->metadata_ip == expected && offset == delta - caller);
        /* An early failure, e.g. a truncated map path, supplies no offset. */
        f->fail_before_offset = true;
        offset = 0xfeed;
        assert(lookup(c, name, len, &offset) == -UNW_ENOMEM);
        assert(offset == 0xfeed);
        f->fail_before_offset = false;
        assert(lookup(c, name, len, NULL) == 0 && !strcmp(name, symbol));
        free(name);
    }
}

static void check_unwind(unw_addr_space_t as, unsigned sign_op)
{
    struct fixture fixture = {
        .regs = {
            [UNW_AARCH64_PC] = STOPPED_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            [UNW_AARCH64_X29] = STACK_ADDR,
            [UNW_AARCH64_X30] = INCOMING_LR,
            [UNW_AARCH64_X9] = SCRATCH,
            [UNW_AARCH64_PSTATE] = 0x40000000,
        },
        .stack = {CALLER_FP, CALLER_PC},
    };
    memcpy(fixture.frame_data, eh_frame, sizeof(eh_frame));
    if (sign_op == 3) {
        /* DWARF 5 §6.4.2.3, DW_CFA_undefined on AADWARF64 column 34. */
        const unsigned char rule[] = {0x07, 34};
        memcpy(fixture.frame_data + FDE_NOP_OFFSET, rule, sizeof(rule));
        fixture.stack[1] |= pac_mask;
    } else if (sign_op == 2) {
        /* AADWARF64 §4.4, DW_CFA_val_expression RA_SIGN_STATE, DW_OP_lit1.
           Grow the FDE into the padding following its three NOPs. */
        const unsigned char rule[] = {0x16, 34, 1, 0x31};
        fixture.frame_data[20] += 4;
        memcpy(fixture.frame_data + FDE_NOP_OFFSET, rule, sizeof(rule));
        fixture.stack[1] |= pac_mask;
    } else if (sign_op) {
        /* AADWARF64 §4.6.1: replace the first FDE padding NOP with
           DW_CFA_AARCH64_negate_ra_state. */
        fixture.frame_data[FDE_NOP_OFFSET] = 0x2d;
        fixture.stack[1] |= pac_mask;
    }

    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
    assert(reg_value(&cursor, UNW_AARCH64_PC) == STOPPED_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);

    unw_save_loc_t loc;
    assert(unw_get_save_loc(&cursor, UNW_REG_SP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_AARCH64_SP);
    assert(reg_value(&cursor, UNW_AARCH64_PSTATE) == 0x40000000);
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_PSTATE, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_AARCH64_PSTATE);

    unw_proc_info_t pi;
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(pi.start_ip == CODE_START && pi.end_ip == CODE_END);
    if (sign_op == 3) {
        assert(unw_step(&cursor) == -UNW_EBADFRAME);
        assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
        return;
    }
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
    check_names(&cursor, &fixture, 1);
    /* UNW_REG_IP (X30) follows the unwind. DWARF PC (32) retains its sample. */
    assert(reg_value(&cursor, UNW_AARCH64_PC) == STOPPED_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);
    assert(reg_value(&cursor, UNW_AARCH64_X29) == CALLER_FP);
    assert(reg_value(&cursor, UNW_AARCH64_X9) == SCRATCH);
    assert(reg_value(&cursor, UNW_AARCH64_VG) == 4);
    assert(unw_is_signal_frame(&cursor) == 0);

    assert(unw_get_save_loc(&cursor, UNW_REG_SP, &loc) == 0 && loc.type == UNW_SLT_NONE);
    assert(reg_value(&cursor, UNW_AARCH64_PSTATE) == 0x40000000);
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_PSTATE, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_AARCH64_PSTATE);
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_X29, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR);
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_X30, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR + 8);
}

static void check_saved_vg(unw_addr_space_t as, bool pinned)
{
    struct fixture fixture = {
        .regs = {
            [UNW_AARCH64_PC] = STOPPED_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            [UNW_AARCH64_X29] = STACK_ADDR,
        },
        .stack = {8, CALLER_PC},
    };
    memcpy(fixture.frame_data, eh_frame, sizeof(eh_frame));
    /* DWARF 5 §6.4.2.3 and AADWARF64 §4.1: replace the X29 offset rule
       with DW_CFA_offset VG, retaining the CFA - 16 operand. */
    fixture.frame_data[FDE_NOP_OFFSET - 4] = 0x80 | UNW_AARCH64_VG;
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    assert(reg_value(&cursor, UNW_AARCH64_VG) == 4);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
    /* aarch64-saved-vg: the pinned remote cursor loses the saved slot. */
    assert(reg_value(&cursor, UNW_AARCH64_VG) == (pinned ? 1 : 8));
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_VG, &loc) == 0);
    if (pinned) {
        assert(loc.type == UNW_SLT_NONE);
        return;
    }
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR);
}

static void check_aarch64_sign_op(unw_addr_space_t as, bool pinned)
{
    /* DWARF 5 §6.4.2.3 + AADWARF64 §4.5: DW_CFA_val_expression x19 with
       DW_OP_breg20 0, DW_OP_breg21 0, DW_OP_AARCH64_operation, sign, IA. */
    static const unsigned char sign_eh_frame[sizeof(eh_frame)] = {
        0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
        1, 0x78, 30, 1, 0x1b,  0x0c, 31, 16,
        0x18, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xcf, 0xff, 0xff,
        0, 1, 0, 0,  0,
        0x16, 19, 7, 0x84, 0, 0x85, 0, 0xea, 0, 0,  0,
        0, 0, 0, 0,
    };
    struct fixture fixture = {
        .regs = {
            [UNW_AARCH64_PC] = STOPPED_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            /* libunwind stops before dwarf_step when X29 is zero. */
            [UNW_AARCH64_X29] = STACK_ADDR,
            [UNW_AARCH64_X20] = STACK_ADDR,
            [UNW_AARCH64_X21] = CALLER_PC,
            [UNW_AARCH64_X30] = INCOMING_LR,
        },
        .stack = {CALLER_FP, CALLER_PC},
    };
    memcpy(fixture.frame_data, sign_eh_frame, sizeof(sign_eh_frame));
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    /* aarch64-dw-op-operation: remote hosts lack privileged PAC keys;
       libunwind rejects unknown opcode 0xea with -UNW_EINVAL. */
    assert(unw_step(&cursor) == (pinned ? -UNW_EINVAL : -UNW_EBADVERSION));
    assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
}

static void check_signal_errors(unw_addr_space_t as, bool pinned)
{
    /* aarch64-signal-read: missing MOV, then MOV with a missing SVC. */
    const unw_word_t pcs[] = {TRAMPOLINE_ADDR + 32, TRAMPOLINE_ADDR + 20};
    for (unsigned i = 0; i < sizeof(pcs) / sizeof(*pcs); ++i) {
        struct fixture f = {.regs = {[UNW_AARCH64_PC] = pcs[i], [UNW_AARCH64_SP] = STACK_ADDR}};
        unw_cursor_t c;
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_is_signal_frame(&c) == (pinned ? -UNW_EINVAL : -UNW_ENOINFO));
        assert(reg_value(&c, UNW_REG_IP) == pcs[i]);
        if (pinned)
            continue;
        f.regs[UNW_AARCH64_X30] = CALLER_PC;
        if (i == 1) {
            /* The MOV matched. An unreadable SVC must not trigger LR fallback. */
            assert(unw_step(&c) == -UNW_ENOINFO);
            assert(reg_value(&c, UNW_REG_IP) == pcs[i]);
        }
        f.stop_code_read = true;
        assert(unw_is_signal_frame(&c) == -UNW_ESTOPUNWIND);
        assert(unw_step(&c) == -UNW_ESTOPUNWIND);
        assert(reg_value(&c, UNW_REG_IP) == pcs[i]);
        assert(reg_value(&c, UNW_REG_SP) == STACK_ADDR);
    }
}

static void check_signal(unw_addr_space_t as)
{
    struct fixture fixture = {.regs = {
        [UNW_AARCH64_PC] = TRAMPOLINE_ADDR,
        [UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR,
        [UNW_AARCH64_X29] = SIGNAL_FRAME_ADDR,
    }};
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    assert(unw_is_signal_frame(&cursor) == 1);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == INTERRUPTED_PC);
    assert(reg_value(&cursor, UNW_AARCH64_PC) == INTERRUPTED_PC);
    check_names(&cursor, &fixture, 0);
    assert(reg_value(&cursor, UNW_REG_SP) == INTERRUPTED_SP);
    assert(reg_value(&cursor, UNW_AARCH64_X29) == CALLER_FP);
    assert(unw_is_signal_frame(&cursor) == 0);

    unw_save_loc_t loc;
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_PC, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == SIGNAL_FRAME_ADDR + SIGNAL_GPRS + UNW_AARCH64_PC * 8);
    assert(unw_get_save_loc(&cursor, UNW_REG_SP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == SIGNAL_FRAME_ADDR + SIGNAL_GPRS + UNW_AARCH64_SP * 8);
    assert(reg_value(&cursor, UNW_AARCH64_PSTATE) == 0x60000000);
    assert(unw_get_save_loc(&cursor, UNW_AARCH64_PSTATE, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == SIGNAL_FRAME_ADDR + SIGNAL_GPRS + UNW_AARCH64_PSTATE * 8);
    assert(unw_set_reg(&cursor, UNW_AARCH64_PC, CALLER_PC) == -UNW_EREADONLYREG);
    assert(reg_value(&cursor, UNW_AARCH64_PC) == INTERRUPTED_PC);

    /* aarch64-sigreturn-svc applies only to the standalone Rust cursor. */
    fixture.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR + 4;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
#ifdef __FreeBSD__
    assert(unw_is_signal_frame(&cursor) == 1);
#else
    assert(unw_is_signal_frame(&cursor) == 0);
#endif
}

static int save_state(void *token, void *state, size_t size, unw_word_t start, unw_word_t end)
{
    void **saved = token;
    if (start <= STOPPED_PC && STOPPED_PC < end) {
        assert(!*saved && size);
        *saved = malloc(size);
        assert(*saved);
        memcpy(*saved, state, size);
    }
    return 0;
}

static void check_apply_state(unw_addr_space_t as)
{
    struct fixture fixture = {
        .regs = {
            [UNW_AARCH64_PC] = STOPPED_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            [UNW_AARCH64_X29] = STACK_ADDR,
        },
        .stack = {CALLER_FP, CALLER_PC},
    };
    memcpy(fixture.frame_data, eh_frame, sizeof(eh_frame));
    unw_cursor_t cursor;
    void *saved = NULL;
    assert(unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    assert(unw_reg_states_iterate(&cursor, save_state, &saved) == 0);
    assert(saved);
    fixture.refuse_lookup = true;
    unw_proc_info_t pi = {.start_ip = 42};
    assert(unw_get_proc_info(&cursor, &pi) == -UNW_ENOINFO);
    assert(pi.start_ip == 42);
    assert(unw_apply_reg_state(&cursor, saved) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);

    /* A terminal return still installs the computed SP. */
    fixture.stack[1] = 0;
    fixture.refuse_lookup = false;
    for (int apply = 0; apply < 2; ++apply) {
        unw_save_loc_t loc;
        assert(unw_init_remote(&cursor, as, &fixture) == 0);
        assert((apply ? unw_apply_reg_state(&cursor, saved) : unw_step(&cursor)) == 0);
        assert(reg_value(&cursor, UNW_REG_IP) == 0);
        assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 16);
        assert(unw_get_save_loc(&cursor, UNW_REG_SP, &loc) == 0 && loc.type == UNW_SLT_NONE);
    }
    free(saved);
}

static void check_fpreg_abi(unw_addr_space_t as)
{
    struct fixture fixture = {.regs = {
        [UNW_AARCH64_PC] = STOPPED_PC,
        [UNW_AARCH64_SP] = STACK_ADDR,
    }};
    unw_cursor_t cursor;
    unw_fpreg_t value;
    assert(unw_init_remote(&cursor, as, &fixture) == 0);
    /* On x86-64 the hosted backend uses the same stack trampoline as
       the native x86-64 namespace. V0 supplies a valid FP destination.
       AMD64 psABI §§3.1.2 and 3.2.3 specify ten payload bytes. */
    const unw_fpreg_t expected = 0x1.123456789abcdef1p+10L;
    assert(unw_set_fpreg(&cursor, UNW_AARCH64_V0, expected) == 0);
    assert(fixture.fpreg[0] == expected);
#ifdef __x86_64__
    assert(memcmp(&fixture.fpreg[0], &expected, 10) == 0);
#endif
    assert(unw_get_fpreg(&cursor, UNW_AARCH64_V0, &value) == 0);
    assert(value == expected);
}

static void check_elr_source(unw_addr_space_t as, bool pinned)
{
    struct fixture f = {
        .regs = {[UNW_AARCH64_PC] = TRAMPOLINE_ADDR, [UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR},
    };
    /* AADWARF64 §4.1: DW_CFA_register X30,ELR_mode cannot use PSTATE. */
    const unsigned char rule[] = {0x09, 30, 33};
    memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
    memcpy(f.frame_data + FDE_NOP_OFFSET, rule, sizeof(rule));
    unw_cursor_t c;
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(reg_value(&c, UNW_AARCH64_PSTATE) == 0x60000000);
    /* aarch64-elr-mode: the reference mistakes PSTATE for a return address. */
    assert(unw_step(&c) == (pinned ? 1 : -UNW_EBADREG));
    assert(reg_value(&c, UNW_REG_IP) == (pinned ? 0x60000000 : INTERRUPTED_PC));
    if (!pinned)
        assert(reg_value(&c, UNW_AARCH64_PSTATE) == 0x60000000);
    unw_flush_cache(as, 0, 0);
}

static void check_simd_sources(unw_addr_space_t as)
{
    struct fixture f = {
        .regs = {[UNW_AARCH64_PC] = STOPPED_PC, [UNW_AARCH64_SP] = STACK_ADDR},
    };
    /* DWARF 5 §6.4.2.3: DW_CFA_register X30,V0 and X19,V1. */
    const unsigned char rules[] = {0x09, 30, 64, 0x09, 19, 65, 0};
    unw_word_t v0[] = {CALLER_PC, 0xabc}, v1[] = {0x1919, 0xdef};
    memcpy(f.fpreg, v0, sizeof(v0));
    memcpy(f.fpreg + 1, v1, sizeof(v1));
    memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
    memcpy(f.frame_data + FDE_NOP_OFFSET - 4, rules, sizeof(rules));
    unw_cursor_t c;
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(reg_value(&c, UNW_REG_IP) == CALLER_PC);
    assert(reg_value(&c, UNW_AARCH64_X19) == 0x1919);
    assert(unw_set_reg(&c, UNW_AARCH64_X19, 0x1234) == 0);
    v1[0] = 0x1234;
    assert(memcmp(f.fpreg + 1, v1, sizeof(v1)) == 0);
    unw_flush_cache(as, 0, 0);
}

static void check_missing_registers(unw_addr_space_t as, bool pinned)
{
    /* The caller's X30 is in a register that the client does not have, as in a
       perf recording. The walk ends there, without an error. */
    static const struct {
        unsigned char column;
        int pinned_result;
    } sources[] = {
        /* step-without-fp-registers, V0. The reference never asks for it
           (aarch64-simd-sources). */
        {64, -UNW_EBADREG},
        /* step-without-sampled-register, X19 */
        {19, -22},
    };
    for (size_t i = 0; i < sizeof(sources) / sizeof(*sources); ++i) {
        struct fixture f = {
            .regs = {[UNW_AARCH64_PC] = STOPPED_PC, [UNW_AARCH64_SP] = STACK_ADDR,
                     [UNW_AARCH64_X29] = STACK_ADDR},
            .fpreg_result = -UNW_EINVAL,
            .missing_reg = UNW_AARCH64_X19,
        };
        const unsigned char rule[] = {0x09, 30, sources[i].column, 0};
        memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
        memcpy(f.frame_data + FDE_NOP_OFFSET - 4, rule, sizeof(rule));
        unw_cursor_t c;
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(&c, as, &f) == 0);
        assert(unw_step(&c) == (pinned ? sources[i].pinned_result : 0));
        assert(reg_value(&c, UNW_REG_IP) == STOPPED_PC);
        if (!pinned) {
            /* A non-advancing step leaves SP as the initial sampled register. */
            unw_save_loc_t loc;
            assert(unw_get_save_loc(&c, UNW_REG_SP, &loc) == 0);
            assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_AARCH64_SP);
        }
    }
    unw_flush_cache(as, 0, 0);
}

/* Exact even with Memcheck's binary64 emulation of x87 arithmetic. */
static const unw_fpreg_t vector_edit = 0x1.123456789abcdp+10L;
#ifdef __x86_64__
/* AMD64 psABI §3.1.2: the by-value input carries ten payload bytes. */
enum { VECTOR_PAYLOAD = 10 };
#else
enum { VECTOR_PAYLOAD = sizeof(unw_fpreg_t) };
#endif

static void check_vector_spills(unw_addr_space_t as, bool z_save)
{
    /* aarch64-fpreg-width and aarch64-z-alias: AADWARF64 §4.1 Note 7
       gives Vn the low 128 bits of Zn. An ordinary D spill saves 64. */
    const unw_word_t high = UINT64_C(0xaabbccddeeff1234);
    struct fixture f = {
        .stack = {CALLER_FP, CALLER_PC},
        .spill = {0x111},
    };
    unw_cursor_t c;
    unw_save_loc_t loc;
    unw_fpreg_t v;
    unw_word_t words[2];
    memcpy(f.frame_data, eh_frame, sizeof(eh_frame));
    for (int i = 8; i <= 15; ++i) {
        int reg = UNW_AARCH64_V0 + i;
        f.fpreg[i] = 12.5L;
        f.spill[1] = 0x222;
        f.spill[2] = high;
        /* DWARF 5 §6.4.2.3: DW_CFA_offset_extended Vn or Zn, CFA - 32.
           AADWARF64 §4.1 assigns Z0..Z31 to columns 96..127. */
        const unsigned char rule[] = {0x05, z_save ? 96 + i : reg, 4};
        memcpy(f.frame_data + FDE_NOP_OFFSET, rule, sizeof(rule));
        unw_flush_cache(as, 0, 0);
        f.regs[UNW_AARCH64_PC] = STOPPED_PC;
        f.regs[UNW_AARCH64_SP] = STACK_ADDR;
        assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
        assert(unw_get_save_loc(&c, reg, &loc) == 0);
        assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK_ADDR - 16);
        assert(unw_get_fpreg(&c, reg, &v) == 0);
        memcpy(words, &v, sizeof(words));
        assert(words[0] == 0x222 && words[1] == (z_save ? high : 0));
        assert(unw_set_fpreg(&c, reg, vector_edit) == 0);
        words[1] = high;
        memcpy(words, &vector_edit, z_save ? VECTOR_PAYLOAD : 8);
        assert(memcmp(&f.spill[1], words, sizeof(words)) == 0);
        assert(f.spill[0] == 0x111 && f.stack[0] == CALLER_FP && f.fpreg[i] == 12.5L);
        assert(unw_resume(&c) == 0);
        assert(memcmp(&f.fpreg[i], words, z_save ? sizeof(words) : 8) == 0);
    }
    unw_flush_cache(as, 0, 0);
}

static void check_signal_vectors(unw_addr_space_t as)
{
    struct fixture f = {0};
    unw_cursor_t c;
    unw_fpreg_t v;
    f.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR;
    f.regs[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR;
    f.fpreg[8] = 12.5L;
    /* Linux arm64 UAPI asm/sigcontext.h: FPSIMD_MAGIC, size, V8. */
    f.fpsimd[0] = (UINT64_C(528) << 32) | 0x46508001;
    unw_word_t *slot = &f.fpsimd[2 + 8 * 2];
    slot[-1] = slot[2] = 0x777;
    slot[0] = 0x888;
    slot[1] = 0x999;
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(unw_get_fpreg(&c, UNW_AARCH64_V8, &v) == 0);
    assert(memcmp(&v, slot, 16) == 0);
    assert(unw_set_fpreg(&c, UNW_AARCH64_V8, vector_edit) == 0);
    assert(memcmp(slot, &vector_edit, VECTOR_PAYLOAD) == 0);
    assert(slot[-1] == 0x777 && slot[2] == 0x777 && f.fpreg[8] == 12.5L);
    f.reject_write = UNW_AARCH64_V8;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && !f.resumed);
    f.reject_write = 0;
    assert(unw_resume(&c) == 0 && f.resumed == 1);

    f.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR;
    f.regs[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR;
#ifdef __FreeBSD__
    f.fpsimd[0] = 0;
#else
    f.fpsimd[0] = (UINT64_C(16) << 32) | 0x46508001;
#endif
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(unw_get_fpreg(&c, UNW_AARCH64_V8, &v) == -UNW_EBADREG);

#ifndef __FreeBSD__
    /* Zero magic with nonzero size terminates the scan before a later SVE record. */
    unw_word_t vg = 0;
    memset(f.fpsimd, 0, sizeof(f.fpsimd));
    f.fpsimd[0] = UINT64_C(16) << 32;
    f.fpsimd[2] = (UINT64_C(16) << 32) | 0x53564501;
    f.fpsimd[3] = 32;
    f.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR;
    f.regs[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR;
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_AARCH64_VG, &vg) == -UNW_EBADREG);

    /* Valid SVE header reports VG; reserved flags are rejected. */
    memset(f.fpsimd, 0, sizeof(f.fpsimd));
    f.fpsimd[0] = (UINT64_C(16) << 32) | 0x53564501;
    f.fpsimd[1] = 32;
    f.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR;
    f.regs[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR;
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_AARCH64_VG, &vg) == 0 && vg == 4);

    f.fpsimd[1] = (UINT64_C(0x100) << 16) | 32;
    f.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR;
    f.regs[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR;
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_AARCH64_VG, &vg) == -UNW_EBADREG);

    /* A perf sample truncated right after a complete 528-byte FPSIMD record still recovers V8. */
    memset(f.fpsimd, 0, sizeof(f.fpsimd));
    f.fpsimd[0] = (UINT64_C(528) << 32) | 0x46508001;
    f.fpsimd[2 + 8 * 2] = 0x1122334455667788ULL;
    f.fpsimd[2 + 8 * 2 + 1] = 0x99aabbccddeeff00ULL;
    f.truncate_after_fpsimd = true;
    f.regs[UNW_AARCH64_PC] = TRAMPOLINE_ADDR;
    f.regs[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR;
    assert(unw_init_remote(&c, as, &f) == 0 && unw_step(&c) == 1);
    assert(unw_get_fpreg(&c, UNW_AARCH64_V8, &v) == 0);
    assert(memcmp(&v, &f.fpsimd[2 + 8 * 2], 16) == 0);
#endif
}

static void check_plt_and_register_writes(unw_addr_space_t as)
{
    struct fixture fixture = {.regs = {
        [UNW_AARCH64_PC] = PLT_ADDR,
        [UNW_AARCH64_SP] = STACK_ADDR,
    }};
    unw_cursor_t cursor;
    for (unsigned offset = 0; offset < 16; offset += 4) {
        fixture.regs[UNW_AARCH64_PC] = PLT_ADDR + offset;
        assert(unw_init_remote(&cursor, as, &fixture) == 0);
        assert(unw_is_plt_entry(&cursor) == 1);
    }
    assert(unw_set_reg(&cursor, UNW_REG_IP, STOPPED_PC) == 0);
    assert(fixture.regs[UNW_AARCH64_X30] == STOPPED_PC);
    assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
    assert(reg_value(&cursor, UNW_AARCH64_PC) == PLT_ADDR + 12);
    assert(unw_is_plt_entry(&cursor) == 0);
    assert(unw_set_reg(&cursor, UNW_AARCH64_PC, CALLER_PC) == 0);
    assert(fixture.regs[UNW_AARCH64_PC] == CALLER_PC);
    assert(reg_value(&cursor, UNW_REG_IP) == STOPPED_PC);
    assert(unw_set_reg(&cursor, UNW_REG_SP, STACK_ADDR + 16) == -UNW_EREADONLYREG);
}

/* fallback-stop-unwind: leaf code, get_proc_name, and signal vector reads
   must propagate -UNW_ESTOPUNWIND without advancing the cursor. */
static void check_accessor_stops(unw_addr_space_t as)
{
    unw_cursor_t cursor;
    struct fixture f = {
        .regs = {
            [UNW_AARCH64_X29] = 0,
            [UNW_AARCH64_X30] = CALLER_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            [UNW_AARCH64_PC] = LEAF_ADDR + 8,
        },
        .refuse_lookup = true,
        .stop_leaf_read = true,
    };
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
    assert(reg_value(&cursor, UNW_REG_IP) == LEAF_ADDR + 8);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    f.stop_leaf_read = false;
    f.stop_proc_name = true;
    assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
    assert(reg_value(&cursor, UNW_REG_IP) == LEAF_ADDR + 8);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    f.stop_proc_name = false;
    f.stop_dyn_list = true;
    char *stop_name = test_alloc(32);
    unw_word_t stop_off = 99;
    assert(unw_get_proc_name_by_ip(as, LEAF_ADDR + 8, stop_name, 32, &stop_off, &f) ==
           -UNW_ESTOPUNWIND);
    assert(stop_name[0] == '\0' && stop_off == 99);
    free(stop_name);
    assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
    assert(reg_value(&cursor, UNW_REG_IP) == LEAF_ADDR + 8);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    f.stop_dyn_list = false;
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR + 32);

    /* FPSIMD header, SVE header, and extra_context payload stops. */
    struct fixture sig = {
        .regs = {[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR, [UNW_AARCH64_PC] = TRAMPOLINE_ADDR},
        .fpsimd = {
            UINT64_C(0x46508001) | (UINT64_C(528) << 32),
            [66] = UINT64_C(0x53564501) | (UINT64_C(16) << 32),
            [67] = UINT64_C(32), /* VL=32, flags=0 */
        },
    };
    const unw_word_t stops[] = {
#ifdef __FreeBSD__
        SIGNAL_FRAME_ADDR + SIGNAL_FLAGS,
        SIGNAL_FRAME_ADDR + SIGNAL_RECORDS,
#else
        SIGNAL_FRAME_ADDR + 592,
        SIGNAL_FRAME_ADDR + 592 + 528,
#endif
    };
    for (size_t i = 0; i < sizeof(stops) / sizeof(stops[0]); ++i) {
        sig.stop_mem_addr = stops[i];
        assert(unw_init_remote(&cursor, as, &sig) == 0);
        assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
        assert(reg_value(&cursor, UNW_REG_IP) == TRAMPOLINE_ADDR);
        assert(reg_value(&cursor, UNW_REG_SP) == SIGNAL_FRAME_ADDR);
        sig.stop_mem_addr = 0;
        assert(unw_step(&cursor) == 1);
        assert(reg_value(&cursor, UNW_REG_IP) == INTERRUPTED_PC);
        assert(reg_value(&cursor, UNW_REG_SP) == INTERRUPTED_SP);
    }

#ifndef __FreeBSD__
    /* Also stop when reading an extra_context record after FPSIMD. */
    const unw_word_t extra_data = SIGNAL_FRAME_ADDR + 0x2000;
    struct fixture esig = {
        .regs = {[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR, [UNW_AARCH64_PC] = TRAMPOLINE_ADDR},
        .fpsimd = {
            UINT64_C(0x46508001) | (UINT64_C(528) << 32),
            [66] = UINT64_C(0x45585401) | (UINT64_C(32) << 32),
            [67] = extra_data,
        },
        .stop_mem_addr = SIGNAL_FRAME_ADDR + 592 + 528 + 8,
    };
    assert(unw_init_remote(&cursor, as, &esig) == 0);
    assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);
    assert(reg_value(&cursor, UNW_REG_IP) == TRAMPOLINE_ADDR);
    assert(reg_value(&cursor, UNW_REG_SP) == SIGNAL_FRAME_ADDR);
#endif
}

static void check_null_call(unw_addr_space_t as)
{
    unw_cursor_t cursor;
    struct fixture f = {
        .regs = {
            [UNW_AARCH64_X29] = 0,
            [UNW_AARCH64_X30] = CALLER_PC,
            [UNW_AARCH64_SP] = STACK_ADDR,
            [UNW_AARCH64_PC] = 0,
        },
        .refuse_lookup = true,
    };
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 1);
    assert(reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == STACK_ADDR);
    {
        /* After stepping out of PC == 0, SP is a recovered caller SP, not initial SP. */
        unw_save_loc_t loc;
        assert(unw_get_save_loc(&cursor, UNW_REG_SP, &loc) == 0);
        assert(loc.type == UNW_SLT_NONE);
    }
    assert(unw_step(&cursor) == 0);

    /* Terminal zero LR stops cleanly without looping. */
    f.regs[UNW_AARCH64_X30] = 0;
    assert(unw_init_remote(&cursor, as, &f) == 0);
    assert(unw_step(&cursor) == 0);
    assert(unw_step(&cursor) == 0);

    /* Signal trampoline restoring PC = 0 exposes the interrupted frame, then recovers LR. */
    struct fixture sf = {
        .regs = {[UNW_AARCH64_SP] = SIGNAL_FRAME_ADDR, [UNW_AARCH64_PC] = TRAMPOLINE_ADDR},
        .zero_signal_pc = true,
    };
    assert(unw_init_remote(&cursor, as, &sf) == 0);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == 0);
    assert(reg_value(&cursor, UNW_REG_SP) == INTERRUPTED_SP);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == CALLER_PC);
    assert(reg_value(&cursor, UNW_REG_SP) == INTERRUPTED_SP);
    assert(unw_step(&cursor) == 1 && reg_value(&cursor, UNW_REG_IP) == CALLER_PC + 0x100);
    assert(reg_value(&cursor, UNW_REG_SP) == 0);
    assert(unw_step(&cursor) == 0);
    assert(unw_step(&cursor) == 0);
}

int main(int argc, char **argv)
{
    unw_accessors_t accessors = {
        .find_proc_info = find_proc_info,
        .put_unwind_info = put_unwind_info,
        .get_dyn_info_list_addr = get_dyn_info_list_addr,
        .access_mem = access_mem,
        .access_reg = access_reg,
        .access_fpreg = access_fpreg,
        .resume = resume_target,
        .get_proc_name = get_metadata,
        .get_elf_filename = get_metadata,
        .ptrauth_insn_mask = ptrauth_insn_mask,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as != NULL);
    assert(unw_get_accessors(as)->access_mem == access_mem);
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);

    bool pinned = argc == 2 && !strcmp(argv[1], "--pinned");
    check_resume_zero_ip(pinned);
    if (!pinned) {
        check_bad_returns(as);
        check_signed_fallback(accessors, true);
        check_signed_fallback(accessors, false);
        check_accessor_stops(as);
        check_null_call(as);
    }
    /* remote-dyn-cursor-proc-info */
    check_remote_dynamic(pinned, -UNW_ENOINFO, 0, 0);
    check_leaf_without_frame_record(as, pinned);
    if (argc == 1)
        check_allocating_leaf(as);
    check_unwind(as, false);
    /* The synthetic target replaces unwind bytes at the same virtual address. */
    unw_flush_cache(as, 0, 0);
    check_unwind(as, true);
    if (!pinned) {
        unw_flush_cache(as, 0, 0);
        check_unwind(as, 2);
        unw_flush_cache(as, 0, 0);
        check_unwind(as, 3);
    }
    unw_flush_cache(as, 0, 0);
    check_saved_vg(as, pinned);
    unw_flush_cache(as, 0, 0);
    check_aarch64_sign_op(as, pinned);
    unw_flush_cache(as, 0, 0);
    if (!pinned)
        check_resume(as);
    check_signal_errors(as, pinned);
    check_signal(as);
    check_fpreg_abi(as);
    if (!pinned) {
        check_vector_spills(as, false);
        check_vector_spills(as, true);
        check_signal_vectors(as);
        check_simd_sources(as);
    }
    check_elr_source(as, pinned);
    check_missing_registers(as, pinned);
    check_plt_and_register_writes(as);
    check_apply_state(as);
    unw_destroy_addr_space(as);

    /* aarch64-target-order: unw_create_addr_space(3) makes support for
       explicit byte orders target dependent. */
    as = unw_create_addr_space(&accessors, __LITTLE_ENDIAN);
    assert(as != NULL);
    unw_destroy_addr_space(as);
    as = unw_create_addr_space(&accessors, __BIG_ENDIAN);
    assert((as != NULL) == pinned);
    if (as)
        unw_destroy_addr_space(as);
    puts("PASS: AArch64 C ABI remote unwind");
    return 0;
}
