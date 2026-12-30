/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Remote Arm C ABI fixture for the generic libunwind-arm.so.11, run on the hosted
   x86-64 backend (verify-remote.sh arm) and on native armhf under QEMU. Accessor
   callbacks serve synthetic EXIDX, .eh_frame, stack and Linux signal-frame images.

   Default run:
   - Cursor initialization rejects a foreign address space before calling
     the register accessors (`foreign-addr-space`).
   - Foreign and native type layouts, 32-bit callback words, a cursor with only
     four-byte alignment, and D0 through the provider's S0 accessor slot.
   - EXIDX and DWARF lookup through _Uarm_search_unwind_table and
     unw_get_proc_info_in_range. Missing and incomplete indices fall back to DWARF
     (`arm-invalid-exidx-fallback`), a descriptor gp with distinct data and index
     bases is kept (`arm-dwarf-got`), and procedure storage is released after use
     (`arm-metadata-storage`).
   - unw_set_reg(UNW_REG_IP) keeps R15 in sync while preserving its reported save
     location, both in the first frame and after a Linux signal-frame step.
   - Matching and mismatched Arm and Thumb compat restorers at both instructions
     (`arm-sigreturn-recognition`). unw_is_signal_frame returns the read error
     when the trampoline is unreadable.
   - At an adjacent EXIDX entry, Arm and Thumb returns, EXIDX-to-DWARF transitions,
     and procedure info before and after a failed stack read use the call site
     (`arm-exidx-return-ip`). A second implicit return must stop even when SP
     advances (`arm-consumed-lr`).
   - A terminal CANTUNWIND frame reached through LR is not reported twice
     (`arm-cantunwind-same-frame`). An LR fallback is looked up as a return
     address, so at an interior boundary it selects the final byte of the
     preceding EXIDX entry (`arm-exidx-last-byte`).
   - With UNW_ARM_METHOD_LR clear, EXIDX_CANTUNWIND and EHABI "Refuse to unwind"
     (0x80 0x00) end the walk (`arm-exidx-only-stop`). With it set, "Refuse to
     unwind" recovers the caller from LR.
   - -UNW_ESTOPUNWIND from find_proc_info propagates uncached under METHOD_EXIDX,
     METHOD_DWARF and METHOD_ALL, distinct from both EHABI refusals
     (`arm-estopunwind-lr-fallback`).

   --dwarf-step adds:
   - A failed saved-LR read or R7 stack-base read propagates the same stop with and
     without LR fallback, leaves the cursor unchanged and allows a successful retry.
   - A DWARF saved-LR read returning -UNW_ENOINFO fails identically on cold, warm
     and uncached walks. Lookup counts verify reuse under global and per-thread
     caching policies.
   - EXIDX takes precedence over a cached DWARF result after a method change.
   - After EHABI and signal steps, D8 reads and resume agree on the saved stack
     slot, and a rejected write leaves the live register alone. The signal case
     also covers D16 and D31 (`arm-upper-vfp`), zeroed host padding, a provider
     with only D0-D15 and a failed D31 write. Without access_fpreg, resume
     fails before writing a register (`remote-resume-errors`).
   - A return is distinguished from a sample at the same PC across a DWARF row
     boundary, also on a warm cache.
   - The resume callback sees the target PC, SP and R4, a failed PC write
     fails resume before the callback runs, and an unstepped Thumb stop at a
     halfword PC without bit 0 (`0x1002`) succeeds.
   - A DWARF-only FDE reaches the caller where pinned remote libunwind stops
     (`arm-remote-dwarf-step`), with get_proc_name and get_elf_filename offsets.
   - Registered (dynamic list) EXIDX entries are walked. A registered
     UNW_INFO_FORMAT_DYNAMIC procedure reports its range, GP, handler and
     flags with the DYNAMIC format both for a cursor and by IP
     (`remote-dyn-cursor-proc-info`, `remote-dyn-list-layout`).

   --method N checks the method word parsed from UNW_ARM_UNWIND_METHOD, and EXIDX
   lookup, before and after cursor initialization.

   --pinned runs the default checks against libunwind. It omits
   put_unwind_info and the Rust-only checks, expects the pin's behaviour for
   `arm-exidx-return-ip`, `arm-cantunwind-same-frame` and `arm-exidx-last-byte`,
   and skips the EXIDX-only stops (`arm-exidx-only-stop`), including LR recovery
   from "Refuse to unwind", and the EXIDX-only and METHOD_ALL callback stops,
   which follow the link register on the pin. */

#include <assert.h>
#include <libunwind-arm.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "test_alloc.h"
#include "test_resume_zero_ip.h"

/* libunwind-arm.h defines 32-bit target data, with pointers and long double
   laid out according to the host ABI (AMD64 psABI v1.0 §3.1.2). */
_Static_assert(sizeof(unw_word_t) == 4, "Arm unwind word");
_Static_assert(sizeof(unw_cursor_t) == 16384, "Arm cursor size");
_Static_assert(_Alignof(unw_cursor_t) == 4, "Arm cursor alignment");
_Static_assert(offsetof(unw_proc_info_t, unwind_info) == 32, "Arm unwind info");
_Static_assert(sizeof(unw_save_loc_t) == 12, "Arm save location");
#ifdef __arm__
_Static_assert(sizeof(unw_fpreg_t) == 8 && _Alignof(unw_fpreg_t) == 8, "Arm long double");
_Static_assert(sizeof(unw_proc_info_t) == 40, "native Arm procedure info");
_Static_assert(sizeof(unw_accessors_t) == 44, "native Arm accessors");
_Static_assert(sizeof(unw_dyn_info_t) == 48, "native Arm dynamic info");
_Static_assert(offsetof(unw_dyn_info_t, u) == 28, "native Arm dynamic info union");
#else
_Static_assert(sizeof(unw_fpreg_t) == 16 && _Alignof(unw_fpreg_t) == 16, "x86-64 long double");
_Static_assert(sizeof(unw_proc_info_t) == 48, "foreign Arm procedure info");
_Static_assert(sizeof(unw_accessors_t) == 88, "foreign Arm accessors");
_Static_assert(sizeof(unw_dyn_info_t) == 64, "foreign Arm dynamic info");
_Static_assert(offsetof(unw_dyn_info_t, u) == 40, "foreign Arm dynamic info union");
#endif

/* Foreign Arm table search extensions declared in libunwind's Arm ABI baseline. */
extern int UNW_OBJ(search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                       unw_proc_info_t *, int, void *);
/* Arm ABI method bits in libunwind's tdep-arm/libunwind_i.h. */
extern int UNW_OBJ(unwind_method);
enum { METHOD_DWARF = 1, METHOD_EXIDX = 4, METHOD_LR = 8 };

enum {
    CODE_START = 0x1000,
    CODE_END = 0x1200,
    STOPPED_PC = 0x1021,
    ROW_CHANGE_PC = 0x1031,
    SAVED_LR = 0x2005,
    INDEX = 0x3000,
    FRAME = 0x4000,
    HEADER = 0x4100,
    TRAMPOLINE = 0x5000,
    LIST = 0x6000,
    NODE = 0x6100,
    JIT_GP = 0x6800,
    JIT_HANDLER = 0x1171,
    SIGNAL_STACK = 0x8000,
    STACK = 0x9000,
    SAVED_R4 = 0x9876,
};

#define PREL31(target, place) ((uint32_t)((target) - (place)) & UINT32_C(0x7fffffff))

/* EHABI32 §6 and §10.3: pop r4 and LR (a8), finish (b0). */
static const unw_word_t exidx[] = {
    PREL31(CODE_START, INDEX), 0x80a8b0b0,
    PREL31(CODE_START + 0x100, INDEX + 8), 0x8001b0b0, /* vsp += 8, finish */
    PREL31(CODE_START + 0x180, INDEX + 16), 1, /* EXIDX_CANTUNWIND */
    PREL31(CODE_END, INDEX + 24), 1,
};

/* DWARF 5 §6.4 and LSB Core 5.0 §10.5–10.6. A zR CIE selects
   pcrel/sdata4 FDE initial addresses and defines CFA = SP + 8.
   The FDE describes [0x1000, 0x1100), saves r4 at CFA - 8 and LR at CFA - 4.
   DW_CFA_advance_loc and DW_CFA_def_cfa_offset change the CFA to SP + 12
   at 0x1030 (Thumb bit stripped, AAPCS32 §6.3). */
static const unsigned char eh_frame[] = {
    0x10, 0, 0, 0,  0, 0, 0, 0,  1, 'z', 'R', 0,
    1, 0x7c, 14, 1, 0x1b,  0x0c, 13, 8,
    0x14, 0, 0, 0,  0x18, 0, 0, 0,  0xe4, 0xcf, 0xff, 0xff,
    0, 1, 0, 0,  0,  0x84, 2,  0x8e, 1,  0x70, 0x0e, 12,
    0, 0, 0, 0,  0, 0, 0, 0,
};
static const unw_word_t eh_frame_hdr[] = {
    0x3b031b01, FRAME - (HEADER + 4), 1, CODE_START - HEADER, FRAME + 0x14 - HEADER,
};

struct fixture {
    unw_word_t regs[16];
    unw_word_t stack[5];
    const unw_word_t *restorer;
    unw_word_t fail_addr;
    int read_error;
    unw_fpreg_t fpreg;
    unw_word_t last_lookup;
    int dwarf_only, both_tables;
    int finds, need, releases;
    int deny_pc_write;
    int stop_unwind;
    unw_word_t recipe;
    int stop_r7;
    unw_word_t saved_d8;
    unw_fpreg_t live_fp[32];
    int upper_fp, deny_d31;
    int jit, jit_dynamic;
    int stop_dyn_list;
    unw_word_t expect_resume_ip;
};

#ifdef __FreeBSD__
/* A native library expects the frame of its own system. struct sigframe in <machine/frame.h>
   stores siginfo (64 bytes), the ucontext_t with the GPRs after the signal mask, and the
   mcontext_vfp_t that mc_vfp_ptr points to. */
enum { SIGNAL_GPRS = 64 + 16, VFP_RECORD = SIGNAL_GPRS + 17 * 4, VFP_REGISTERS = 64 + 264 };
#define VFP_HEADER 264, SIGNAL_STACK + VFP_REGISTERS
#else
/* The kernel signal frame stores siginfo (128 bytes) then the ucontext
   (arch/arm/kernel/signal.h). The first GPR is 32 bytes into the ucontext. */
/* Linux arch/arm/include/asm/ucontext.h, VFP_MAGIC and vfp_sigframe. */
enum { SIGNAL_GPRS = 128 + 32, VFP_RECORD = 128 + 232, VFP_REGISTERS = VFP_RECORD + 8 };
#define VFP_HEADER 0x56465001, 288
#endif
enum { SIGNAL_D8 = VFP_REGISTERS + 8 * 8 };
static const unw_word_t signal_frame[VFP_REGISTERS / 4 + 70] = {
    [SIGNAL_GPRS / 4 + UNW_ARM_R13] = STACK,
    [SIGNAL_GPRS / 4 + UNW_ARM_R14] = SAVED_LR,
    [SIGNAL_GPRS / 4 + UNW_ARM_R15] = CODE_START,
    [SIGNAL_GPRS / 4 + UNW_ARM_R15 + 1] = 0,
    [VFP_RECORD / 4] = VFP_HEADER,
    [SIGNAL_D8 / 4] = 0x89abcdef, 0x01234567,
    [(VFP_REGISTERS + 16 * 8) / 4] = 0x2468ace0, 0x12345678,
    [(VFP_REGISTERS + 31 * 8) / 4] = 0x13579bdf, 0xfedcba98,
};

#ifdef __FreeBSD__
/* sys/arm/arm/locore.S: mov r0, sp; add r0, r0, #64; ldr r7, [pc, #12]; swi #SYS_sigreturn. */
static const unw_word_t trampoline[] = {0xe1a0000d, 0xe2800040, 0xe59f700c, 0xef0001a1};
#else
/* Arm Linux EABI sigreturn_codes.S: mov r7, #__NR_rt_sigreturn; svc #0. */
static const unw_word_t trampoline[] = {0xe3a070ad, 0xef000000};
#endif

static int read_word(unw_word_t addr, unw_word_t *value, unw_word_t base,
                     const void *bytes, size_t size)
{
    if (addr < base || addr - base > size - sizeof(*value))
        return 0;
    memcpy(value, (const unsigned char *)bytes + (addr - base), sizeof(*value));
    return 1;
}

#define READ(addr, value, base, data) read_word(addr, value, base, data, sizeof(data))

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value,
                      int write, void *arg)
{
    const struct fixture *f = arg;
    (void)as;
    if (write)
        return -UNW_EREADONLYREG;
    if (f->read_error && addr == f->fail_addr)
        return f->read_error;
    /* Target layout of unw_dyn_info_list_t and unw_dyn_info_t from
       libunwind-dynamic.h. The EXIDX length is in bytes. */
    const uint32_t head[] = {0, 1, NODE};
    const uint32_t node[] = {0, 0, CODE_START, CODE_END, 0, UNW_INFO_FORMAT_ARM_EXIDX,
                             0, 0, 0, sizeof(exidx), INDEX, 0};
    /* unw_dyn_proc_info_t: name_ptr, handler, flags, pad0 and regions. */
    const uint32_t dyn_node[] = {0, 0, CODE_START, CODE_END, JIT_GP, UNW_INFO_FORMAT_DYNAMIC,
                                 0, 0, JIT_HANDLER, 2, 0, 0};
    if (f->jit && (READ(addr, value, LIST, head) ||
                   (f->jit_dynamic ? READ(addr, value, NODE, dyn_node)
                                   : READ(addr, value, NODE, node))))
        return 0;
    /* EHABI32 §10.3, pop D8 (d0), pop r4 and LR (a8), finish (b0). */
    if (f->saved_d8 == STACK && addr == INDEX + 4) {
        *value = 0x80d0a8b0;
        return 0;
    }
    if (f->recipe && addr == INDEX + 4) {
        *value = f->recipe;
        return 0;
    }
    if (READ(addr, value, INDEX, exidx) || READ(addr, value, FRAME, eh_frame) ||
        READ(addr, value, HEADER, eh_frame_hdr) || READ(addr, value, STACK, f->stack) ||
        read_word(addr, value, TRAMPOLINE, f->restorer ? f->restorer : trampoline,
                  sizeof(trampoline)) ||
        READ(addr, value, SIGNAL_STACK, signal_frame))
        return 0;
    /* Arm ARM BL T1: the last Thumb instruction calls a nonreturning
       function at 0x1180. The return address belongs to the next range. */
    if (addr == CODE_START + 0xfc) {
        *value = UINT32_C(0xf840f000);
        return 0;
    }
    if (addr >= CODE_START && addr < CODE_END) {
        /* Arm ARM A1 NOP encoding. These addresses do not hold a trampoline. */
        *value = UINT32_C(0xe320f000);
        return 0;
    }
    return -UNW_EINVAL;
}

static int access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value,
                      int write, void *arg)
{
    struct fixture *f = arg;
    (void)as;
    if (reg < UNW_ARM_R0 || reg > UNW_ARM_R15)
        return -UNW_EBADREG;
    if (!write && f->stop_r7 && reg == UNW_ARM_R7)
        return -UNW_ESTOPUNWIND;
    if (write && f->deny_pc_write && reg == UNW_REG_IP)
        return -UNW_EREADONLYREG;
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
    /* The foreign Arm callback ABI passes D0 using its internal VFP slot 64. */
    if (f->saved_d8) {
        unw_fpreg_t *slot;
        if (reg >= UNW_ARM_S0 && reg <= UNW_ARM_S15)
            slot = &f->live_fp[reg - UNW_ARM_S0];
        else if (f->upper_fp && reg >= UNW_ARM_D16 && reg <= UNW_ARM_D31)
            slot = &f->live_fp[reg - UNW_ARM_D0];
        else
            return -UNW_EBADREG;
        if (write && f->deny_d31 && reg == UNW_ARM_D31)
            return -UNW_EREADONLYREG;
        if (write)
            memcpy(slot, value, sizeof(*slot));
        else
            memcpy(value, slot, sizeof(*slot));
        return 0;
    }
    if (reg != UNW_ARM_S0)
        return -UNW_EBADREG;
    if (write)
        f->fpreg = *value;
    else
        *value = f->fpreg;
    return 0;
}

static int find_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                          int need, void *arg)
{
    struct fixture *f = arg;
    ++f->finds;
    f->need = need;
    f->last_lookup = ip;
    if (f->stop_unwind)
        return -UNW_ESTOPUNWIND;
    if (f->jit)
        return -UNW_ENOINFO;
    if (f->both_tables)
        return unw_get_proc_info_in_range(CODE_START, CODE_END, HEADER, sizeof(eh_frame_hdr),
                                          INDEX, sizeof(exidx), as, ip, pi, need, arg);
    if (f->dwarf_only)
        return unw_get_proc_info_in_range(CODE_START, CODE_END, HEADER, sizeof(eh_frame_hdr),
                                          0, 0, as, ip, pi, need, arg);
    return unw_get_proc_info_in_range(CODE_START, CODE_END, 0, 0, INDEX,
                                      sizeof(exidx), as, ip, pi, need, arg);
}

static void put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as;
    struct fixture *f = arg;
    ++f->releases;
    pi->unwind_info = NULL;
    pi->unwind_info_size = 0;
}

static int get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *addr, void *arg)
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

static unw_word_t reg_value(unw_cursor_t *cursor, unw_regnum_t reg)
{
    unw_word_t value = 0;
    assert(unw_get_reg(cursor, reg, &value) == 0);
    return value;
}

static int resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    const struct fixture *f = arg;
    (void)as;
    (void)cursor;
    if (f->saved_d8) {
        uint64_t bits;
        memcpy(&bits, &f->live_fp[8], sizeof(bits));
        assert(bits == UINT64_C(0x0123456789abcdef));
        assert(!f->deny_d31);
        if (f->upper_fp) {
            memcpy(&bits, &f->live_fp[16], sizeof(bits));
            assert(bits == UINT64_C(0x123456782468ace0));
            memcpy(&bits, &f->live_fp[31], sizeof(bits));
            assert(bits == UINT64_C(0xfedcba9813579bdf));
            for (size_t i = sizeof(bits); i < sizeof(unw_fpreg_t); ++i) {
                assert(((const unsigned char *)&f->live_fp[16])[i] == 0);
                assert(((const unsigned char *)&f->live_fp[31])[i] == 0);
            }
        }
        return 0;
    }
    assert(!f->deny_pc_write);
    assert(f->regs[UNW_REG_IP] == (f->expect_resume_ip ? f->expect_resume_ip : SAVED_LR));
    assert(f->regs[UNW_REG_SP] == (f->expect_resume_ip ? STACK : STACK + 8));
    assert(f->regs[UNW_ARM_R4] == SAVED_R4);
    return -UNW_ESTOPUNWIND;
}

/* arm-estopunwind-lr-fallback: an accessor stop is never a decoded refusal.
   EHABI32 §10.3: use the default pop {r4, lr} or set vsp from r7 first. */
static void check_exidx_read_stop(unw_addr_space_t as, unw_cursor_t *cursor)
{
    int saved = UNW_OBJ(unwind_method);
    for (int lr = 0; lr < 2; ++lr) {
        UNW_OBJ(unwind_method) = METHOD_EXIDX | (lr ? METHOD_LR : 0);
        for (int reg = 0; reg < 2; ++reg) {
            struct fixture f = {
                .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK,
                         [UNW_ARM_R7] = STACK, [UNW_ARM_R14] = CODE_END},
                .stack = {SAVED_R4, SAVED_LR},
                .recipe = reg ? 0x8097a8b0 : 0,
                .stop_r7 = reg,
                .fail_addr = STACK + 4,
                .read_error = reg ? 0 : -UNW_ESTOPUNWIND,
            };
            assert(unw_init_remote(cursor, as, &f) == 0);
            for (int i = 0; i < 2; ++i) {
                assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
                assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
                assert(reg_value(cursor, UNW_REG_SP) == STACK);
                assert(reg_value(cursor, UNW_ARM_R14) == CODE_END);
            }
            f.stop_r7 = f.read_error = 0;
            assert(unw_step(cursor) == 1);
            assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
            assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
        }
    }
    UNW_OBJ(unwind_method) = saved;
}

/* unw_set_caching_policy(3): the cache changes the number of lookups,
   never the result of reading the same saved return address. */
static void check_method_cache(unw_addr_space_t as, unw_cursor_t *cursor)
{
    int saved = UNW_OBJ(unwind_method);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK},
        .stack = {SAVED_R4, SAVED_LR},
        .both_tables = 1, .recipe = 1, /* EHABI32 §6 EXIDX_CANTUNWIND */
    };
    unw_flush_cache(as, 0, 0);
    UNW_OBJ(unwind_method) = METHOD_DWARF;
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1);
    assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
    UNW_OBJ(unwind_method) |= METHOD_EXIDX;
    for (int i = 0; i < 2; ++i) {
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == 0);
        assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
        unw_flush_cache(as, 0, 0);
    }
    UNW_OBJ(unwind_method) = saved;
}

static void check_saved_lr_error(unw_addr_space_t as, unw_cursor_t *cursor)
{
    const int policies[] = {UNW_CACHE_NONE, UNW_CACHE_GLOBAL, UNW_CACHE_PER_THREAD};
    int saved = UNW_OBJ(unwind_method);
    UNW_OBJ(unwind_method) = METHOD_DWARF | METHOD_LR;
    for (size_t i = 0; i < sizeof(policies) / sizeof(*policies); ++i) {
        struct fixture f = {
            .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK, [UNW_ARM_R14] = CODE_END},
            .stack = {SAVED_R4, SAVED_LR},
            .dwarf_only = 1,
            .fail_addr = STACK + 4,
            .read_error = -UNW_ENOINFO,
        };
        assert(unw_set_caching_policy(as, policies[i]) == 0);
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(cursor, as, &f) == 0);
        for (int attempt = 1; attempt <= 2; ++attempt) {
            assert(unw_step(cursor) == -UNW_ENOINFO);
            assert(f.finds == (policies[i] == UNW_CACHE_NONE ? attempt : 1));
            assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
            assert(reg_value(cursor, UNW_REG_SP) == STACK);
            assert(reg_value(cursor, UNW_ARM_R14) == CODE_END);
        }
        f.read_error = 0;
        assert(unw_step(cursor) == 1);
        assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
        assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
    }
    UNW_OBJ(unwind_method) = saved;
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);
    unw_flush_cache(as, 0, 0);
}

static void check_saved_d8(unw_addr_space_t as, unw_cursor_t *cursor, int signal)
{
    struct fixture f = {
        .regs = {[UNW_REG_IP] = signal ? TRAMPOLINE : STOPPED_PC,
                 [UNW_REG_SP] = signal ? SIGNAL_STACK : STACK},
        .stack = {0x89abcdef, 0x01234567, SAVED_R4, SAVED_LR},
        .saved_d8 = signal ? SIGNAL_STACK + SIGNAL_D8 : STACK,
        .live_fp = {[8] = 3.125L},
    };
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1);
    unw_fpreg_t value;
    uint64_t bits;
    assert(unw_get_fpreg(cursor, UNW_ARM_D8, &value) == 0);
    memcpy(&bits, &value, sizeof(bits));
    assert(bits == UINT64_C(0x0123456789abcdef));
    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, UNW_ARM_D8, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == f.saved_d8);
    assert(unw_set_fpreg(cursor, UNW_ARM_D8, 4.25L) == -UNW_EREADONLYREG);
    assert(f.live_fp[8] == 3.125L);
    assert(unw_resume(cursor) == 0); /* D0-D15 only */
    if (signal) {
        memset(&f.live_fp[16], 0xff, sizeof(f.live_fp[16]));
        memset(&f.live_fp[31], 0xff, sizeof(f.live_fp[31]));
        f.upper_fp = 1;
        f.deny_d31 = 1;
        assert(unw_resume(cursor) == -UNW_EREADONLYREG);
        f.deny_d31 = 0;
        assert(unw_resume(cursor) == 0);
    }
}

/* remote-resume-errors: a saved D8 cannot be installed without access_fpreg,
   so nothing is written and the thread does not continue. */
static void check_saved_d8_without_fpreg(unw_addr_space_t as, unw_cursor_t *cursor)
{
    unw_accessors_t accessors = *unw_get_accessors(as);
    accessors.access_fpreg = NULL;
    as = unw_create_addr_space(&accessors, 0);
    assert(as);
    struct fixture f = {
        .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK},
        .stack = {0x89abcdef, 0x01234567, SAVED_R4, SAVED_LR},
        .saved_d8 = STACK,
    };
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1);
    assert(unw_resume(cursor) == -UNW_EBADREG);
    assert(f.regs[UNW_REG_IP] == STOPPED_PC && f.regs[UNW_REG_SP] == STACK);
    unw_destroy_addr_space(as);
}

/* unw_is_signal_frame(3): an unreadable instruction is an error, not a zero. */
static void check_unreadable_trampoline(unw_addr_space_t as, unw_cursor_t *cursor)
{
    struct fixture f = {
        .regs = {[UNW_REG_IP] = TRAMPOLINE, [UNW_REG_SP] = SIGNAL_STACK},
        .fail_addr = TRAMPOLINE,
        .read_error = -UNW_EUNSPEC,
    };
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_is_signal_frame(cursor) < 0);
    /* A stop keeps its value, also from the second instruction. */
    f.read_error = -UNW_ESTOPUNWIND;
    assert(unw_is_signal_frame(cursor) == -UNW_ESTOPUNWIND);
    f.fail_addr = TRAMPOLINE + 4;
    assert(unw_is_signal_frame(cursor) == -UNW_ESTOPUNWIND);
    f.read_error = 0;
    assert(unw_is_signal_frame(cursor) > 0);
}

#ifndef __FreeBSD__
/* arm-sigreturn-recognition: Linux arch/arm64/kernel/sigreturn32.S.
   Reuse the ucontext following the 128-byte siginfo for both layouts. */
static void check_compat_restorers(unw_addr_space_t as, unw_cursor_t *cursor)
{
    const unsigned calls[] = {119, 173}; /* __NR_sigreturn, __NR_rt_sigreturn */
    for (unsigned rt = 0; rt < 2; ++rt) {
        for (unsigned thumb = 0; thumb < 2; ++thumb) {
            for (unsigned mismatch = 0; mismatch < 2; ++mismatch) {
                unsigned nr = calls[rt], svc = calls[rt ^ mismatch];
                const unw_word_t code[] = {
                    thumb ? 0xdf002700u | (svc << 16) | nr : 0xe3a07000u | nr,
                    thumb ? 0 : 0xef000000u | svc,
                };
                for (unsigned i = 0; i < 2; ++i) {
                    struct fixture f = {
                        .regs = {[UNW_REG_IP] = TRAMPOLINE + thumb + i * (thumb ? 2 : 4),
                                 [UNW_REG_SP] = SIGNAL_STACK + (rt ? 0 : 128)},
                        .restorer = code,
                    };
                    assert(unw_init_remote(cursor, as, &f) == 0);
                    assert(unw_is_signal_frame(cursor) == !mismatch);
                    if (mismatch)
                        continue;
                    assert(unw_step(cursor) == 1);
                    assert(reg_value(cursor, UNW_REG_IP) == CODE_START);
                    assert(reg_value(cursor, UNW_REG_SP) == STACK);
                }
            }
        }
    }
}
#endif

static void check_mixed_walk(unw_addr_space_t as, unw_cursor_t *cursor)
{
    struct fixture f = {
        .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK},
        .stack = {SAVED_R4, ROW_CHANGE_PC, SAVED_R4, SAVED_LR},
    };
    /* A return through EHABI selects the row before the CFA change. */
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == ROW_CHANGE_PC);
    f.dwarf_only = 1;
    assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == SAVED_LR);
    assert(reg_value(cursor, UNW_REG_SP) == STACK + 16);

    /* A sample at that same PC must use the new row, even on a warm cache. */
    f.regs[UNW_REG_IP] = ROW_CHANGE_PC;
    f.stack[2] = SAVED_LR;
    for (int i = 0; i < 2; ++i) {
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == 1);
        assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
        assert(reg_value(cursor, UNW_REG_SP) == STACK + 12);
        unw_flush_cache(as, 0, 0);
    }
}

static int get_metadata(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                        unw_word_t *offset, void *arg)
{
    (void)as;
    (void)arg;
    const int next = ip >= CODE_START + 0x100 && ip < CODE_END;
    const char *name = next ? "next" : "caller";
    const unw_word_t base = next ? CODE_START + 0x100 : CODE_START;
    *offset = ip - base;
    if (len < strlen(name) + 1)
        return -UNW_ENOMEM;
    memcpy(buf, name, strlen(name) + 1);
    return 0;
}

static void check_boundary_names(unw_addr_space_t as, unw_cursor_t *cursor, int pinned)
{
    const size_t name_len = 16;
    char *name = test_alloc(name_len);
    char *short_buf = test_alloc(3);
    unw_word_t off = 99;
    /* Interrupted/activation PCs stay exact at the start of the next symbol. */
    for (unw_word_t thumb = 0; thumb <= 1; ++thumb) {
        const unw_word_t pc = CODE_START + 0x100 + thumb;
        struct fixture f = {.regs = {[UNW_REG_IP] = pc, [UNW_REG_SP] = STACK}};
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_get_proc_name(cursor, name, name_len, &off) == 0);
        assert(strcmp(name, "next") == 0 && off == thumb);
        assert(unw_get_elf_filename(cursor, name, name_len, &off) == 0);
        assert(strcmp(name, "next") == 0 && off == thumb);
    }
    /* A Thumb caller return LR of 0x1101 ends "caller" just before "next" at 0x1100. */
    if (!pinned) {
        struct fixture f = {
            .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK},
            .stack = {SAVED_R4, CODE_START + 0x101},
        };
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == 0x1101);
        assert(unw_get_proc_name(cursor, name, name_len, &off) == 0);
        assert(strcmp(name, "caller") == 0 && off == 0x101);
        assert(unw_get_elf_filename(cursor, name, name_len, &off) == 0);
        assert(strcmp(name, "caller") == 0 && off == 0x101);
        assert(unw_get_proc_name(cursor, name, name_len, NULL) == 0);
        /* Truncation keeps the unadjusted call-site offset (docs/intended-behaviour.md). */
        off = 99;
        assert(unw_get_proc_name(cursor, short_buf, 3, &off) == -UNW_ENOMEM);
        assert(off == 0xff);
        off = 99;
        assert(unw_get_elf_filename(cursor, short_buf, 3, &off) == -UNW_ENOMEM);
        assert(off == 0xff);
    }
    free(short_buf);
    free(name);
}

static int noop_reg_state_cb(void *token, void *row, size_t size,
                             unw_word_t start, unw_word_t end)
{
    (void)token;
    (void)row;
    (void)size;
    (void)start;
    (void)end;
    return 0;
}

int main(int argc, char **argv)
{
    const int pinned = argc == 2 && strcmp(argv[1], "--pinned") == 0;
    if (argc < 3) /* --method also runs on the pin */
        check_resume_zero_ip(pinned);
    unw_accessors_t accessors = {
        .find_proc_info = find_proc_info,
        .get_dyn_info_list_addr = get_dyn_info_list_addr,
        .access_mem = access_mem,
        .access_reg = access_reg,
        .access_fpreg = access_fpreg,
        .resume = resume,
        .get_proc_name = get_metadata,
        .get_elf_filename = get_metadata,
    };
    if (!pinned)
        accessors.put_unwind_info = put_unwind_info;
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as != NULL);
    assert(unw_get_accessors(as)->find_proc_info == find_proc_info);
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);

    struct fixture f = {
        .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK, [UNW_ARM_R14] = 0x1705},
        .stack = {SAVED_R4, SAVED_LR},
    };
    /* C promises only target-word alignment for the foreign cursor. */
    _Alignas(8) struct {
        unw_word_t prefix;
        unw_cursor_t opaque;
    } storage;
    unw_cursor_t *cursor = &storage.opaque;
    assert((uintptr_t)cursor % 8 == 4);
    if (!pinned && argc != 3) {
        /* foreign-addr-space: the public callbacks work, but the
           private bytes after unw_accessors_t belong to another ABI. */
        struct { unw_accessors_t acc; unsigned char opaque[64]; } foreign = {.acc = accessors};
        unw_addr_space_t other = (unw_addr_space_t)&foreign;
        assert(unw_init_remote(cursor, other, &f) == -UNW_EINVAL);
    }
    if (argc == 3 && !strcmp(argv[1], "--method")) {
        int expected;
        assert(sscanf(argv[2], "%d", &expected) == 1);
        for (int init = 0; init < 2; ++init) {
            unw_proc_info_t pi;
            if (init)
                assert(unw_init_remote(cursor, as, &f) == 0);
            assert(UNW_OBJ(unwind_method) == expected);
            assert(find_proc_info(as, STOPPED_PC, &pi, 0, &f) ==
                   ((expected & METHOD_EXIDX) ? 0 : -UNW_ENOINFO));
        }
        unw_destroy_addr_space(as);
        return 0;
    }
    assert(unw_init_remote(cursor, as, &f) == 0);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_REG_IP);
    /* Overriding PC updates the cursor IP while preserving its reported save location. */
    assert(unw_set_reg(cursor, UNW_REG_IP, STOPPED_PC + 4) == 0);
    assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC + 4);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_REG_IP);
    assert(unw_set_reg(cursor, UNW_REG_IP, STOPPED_PC) == 0);
    assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);

    unw_fpreg_t fpreg = 0;
    assert(unw_set_fpreg(cursor, UNW_ARM_D0, 3.125L) == 0);
    assert(f.fpreg == 3.125L);
    assert(unw_get_fpreg(cursor, UNW_ARM_D0, &fpreg) == 0 && fpreg == 3.125L);

    unw_dyn_info_t di = {
        .start_ip = CODE_START, .end_ip = CODE_END, .format = UNW_INFO_FORMAT_ARM_EXIDX,
        .u.rti = {.table_data = INDEX, .table_len = sizeof(exidx)},
    };
    unw_proc_info_t pi = {0};
    assert(UNW_OBJ(search_unwind_table)(as, STOPPED_PC, &di, &pi, 1, &f) == 0);
    assert(pi.start_ip == CODE_START && pi.end_ip == CODE_START + 0xff);
    assert(pi.format == UNW_INFO_FORMAT_ARM_EXIDX && (uintptr_t)pi.unwind_info == INDEX);
    memset(&pi, 0, sizeof(pi));
    assert(unw_get_proc_info_in_range(CODE_START, CODE_END, HEADER, sizeof(eh_frame_hdr),
                                      0, 0, as, STOPPED_PC, &pi, 0, &f) == 0);
    assert(pi.start_ip == CODE_START && pi.end_ip == CODE_START + 0x100);
    assert(pi.unwind_info == NULL);

    if (!pinned) {
        /* arm-invalid-exidx-fallback: EHABI32 §6 requires complete pairs. */
        const unw_word_t invalid[][2] = {{0, 8}, {INDEX, 0}, {INDEX, 7}, {0xfffffffc, 8}};
        for (size_t i = 0; i < sizeof(invalid)/sizeof(*invalid); ++i) {
            assert(unw_get_proc_info_in_range(CODE_START, CODE_END, HEADER, sizeof(eh_frame_hdr),
                       invalid[i][0], invalid[i][1], as, STOPPED_PC, &pi, 1, &f) == 0);
            assert(pi.format == UNW_INFO_FORMAT_REMOTE_TABLE);
        }
        /* arm-dwarf-got: separate data and index bases. */
        unw_dyn_info_t dwarf = {
            .start_ip = CODE_START, .end_ip = CODE_END, .format = UNW_INFO_FORMAT_REMOTE_TABLE,
            .gp = 0x7400, .u.rti = {.segbase = HEADER, .table_data = HEADER + 12, .table_len = 2},
        };
        assert(UNW_OBJ(search_unwind_table)(as, STOPPED_PC, &dwarf, &pi, 1, &f) == 0);
        assert(pi.gp == dwarf.gp && (uintptr_t)pi.unwind_info == FRAME + 20);
    }
    assert(unw_get_proc_info(cursor, &pi) == 0 && pi.format == UNW_INFO_FORMAT_ARM_EXIDX);
    if (!pinned) {
        /* arm-metadata-storage: unw_create_addr_space(3) pairs put only with nonzero need. */
        assert(f.need == 0 && f.releases == 0);
        assert(!pi.unwind_info && !pi.unwind_info_size);
    }
    assert(unw_step(cursor) == 1);
    if (!pinned)
        assert(f.need && f.releases == 1);
    assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
    assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
    assert(reg_value(cursor, UNW_ARM_CFA) == STACK + 8);
    assert(reg_value(cursor, UNW_ARM_R4) == SAVED_R4);
    assert(unw_get_save_loc(cursor, UNW_ARM_R4, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK);
    assert(unw_step(cursor) == 0);

    f.regs[UNW_REG_IP] = TRAMPOLINE;
    f.regs[UNW_REG_SP] = SIGNAL_STACK;
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_is_signal_frame(cursor) > 0);
    assert(unw_step(cursor) == 1);
    assert(reg_value(cursor, UNW_REG_IP) == CODE_START);
    assert(reg_value(cursor, UNW_REG_SP) == STACK);
    assert(reg_value(cursor, UNW_ARM_R14) == SAVED_LR);
    assert(unw_set_reg(cursor, UNW_REG_IP, STOPPED_PC) == 0);
    assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == SIGNAL_STACK + SIGNAL_GPRS + UNW_ARM_R15 * 4);
    if (!pinned) {
#ifndef __FreeBSD__
        check_compat_restorers(as, cursor);
#endif
        check_unreadable_trampoline(as, cursor);
    }
    check_boundary_names(as, cursor, pinned);

    f.regs[UNW_REG_IP] = STOPPED_PC;
    f.regs[UNW_REG_SP] = STACK;
    if (pinned) {
        /* arm-exidx-return-ip: the pin selects the neighboring recipe
           and consumes the previous LR again (arm-consumed-lr). */
        f.stack[1] = CODE_START + 0x101;
        f.stack[2] = SAVED_R4;
        f.stack[3] = SAVED_LR;
        assert(unw_init_remote(cursor, as, &f) == 0 && unw_step(cursor) == 1);
        assert(unw_step(cursor) == 1 && f.last_lookup == CODE_START + 0x101);
        assert(reg_value(cursor, UNW_REG_IP) == CODE_START + 0x101);
    } else {
        for (int thumb = 0; thumb <= 1; ++thumb) {
            const unw_word_t ret = CODE_START + 0x100 + thumb;
            for (int dwarf = 0; dwarf <= 1; ++dwarf) {
                unw_flush_cache(as, 0, 0);
                f.dwarf_only = 0;
                f.stack[1] = ret;
                f.stack[2] = SAVED_R4;
                f.stack[3] = f.stack[4] = SAVED_LR;
                assert(unw_init_remote(cursor, as, &f) == 0);
                assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == ret);
                f.dwarf_only = dwarf;
                assert(unw_get_proc_info(cursor, &pi) == 0 && f.last_lookup == CODE_START + 0xff);
                f.fail_addr = STACK + (dwarf ? 16 : 12);
                f.read_error = -UNW_EINVAL;
                assert(unw_step(cursor) == -UNW_EINVAL);
                assert(reg_value(cursor, UNW_REG_IP) == ret && reg_value(cursor, UNW_REG_SP) == STACK + 8);
                assert(unw_get_proc_info(cursor, &pi) == 0 && f.last_lookup == CODE_START + 0xff);
                f.read_error = 0;
                assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == SAVED_LR);
                assert(reg_value(cursor, UNW_REG_SP) == STACK + (dwarf ? 20 : 16));
            }
        }
        /* arm-consumed-lr: the neighboring recipe adjusts SP but saves no LR. */
        f.dwarf_only = 0;
        f.stack[1] = CODE_START + 0x115;
        assert(unw_init_remote(cursor, as, &f) == 0 && unw_step(cursor) == 1);
        assert(unw_step(cursor) == 0 && reg_value(cursor, UNW_REG_SP) == STACK + 8);
        unw_flush_cache(as, 0, 0);
    }

    /* arm-cantunwind-same-frame: the saved LR was just used to reach
       the terminal frame. Reusing it leaves both the PC and SP unchanged.
       Exercise EXIDX and LR alone. The native reference's DWARF fallback
       faults on the synthetic remote index address. */
    int saved_method = UNW_OBJ(unwind_method);
    UNW_OBJ(unwind_method) = METHOD_EXIDX | METHOD_LR;
    f.stack[1] = CODE_START + 0x185;
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1);
    assert(reg_value(cursor, UNW_REG_IP) == f.stack[1]);
    assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
    if (pinned) {
        assert(unw_step(cursor) == 1);
        assert(reg_value(cursor, UNW_REG_IP) == f.stack[1]);
        assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
    }
    assert(unw_step(cursor) == 0);
    /* An LR recovered without an EXIDX recipe is a return address. At
       the first Thumb address in this mapping the call site is outside it. */
    f.regs[UNW_REG_IP] = CODE_START + 0x195;
    f.regs[UNW_ARM_R14] = CODE_START + 1;
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == CODE_START + 1);
    assert(unw_step(cursor) == 0 && f.last_lookup == CODE_START - 1);
    /* arm-exidx-last-byte: the same subtraction at an interior boundary
       lands on the final byte of a valid EXIDX entry. */
    f.regs[UNW_ARM_R14] = CODE_START + 0x101;
    f.stack[1] = SAVED_LR;
    assert(unw_init_remote(cursor, as, &f) == 0);
    assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == CODE_START + 0x101);
    int at_boundary = unw_step(cursor);
    assert(f.last_lookup == CODE_START + 0xff);
    if (pinned) {
        assert(at_boundary == 0);
    } else {
        assert(at_boundary == 1 && reg_value(cursor, UNW_REG_IP) == SAVED_LR);
        assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
    }
    /* unw_step(3): -UNW_ESTOPUNWIND from find_proc_info must propagate as an error,
       distinct from EHABI EXIDX_CANTUNWIND / "Refuse to unwind" bytecode (with or
       without LR fallback) and normal end of stack. */
    unw_flush_cache(as, 0, 0);
    UNW_OBJ(unwind_method) = METHOD_EXIDX;
    f.regs[UNW_REG_IP] = CODE_START + 0x195;
    f.regs[UNW_REG_SP] = STACK;
    f.regs[UNW_ARM_R14] = SAVED_LR;
    assert(unw_init_remote(cursor, as, &f) == 0);
    /* arm-exidx-only-stop: the pin follows LR for CANTUNWIND even when
       UNW_ARM_METHOD_LR is clear. */
    int stopped = unw_step(cursor);
    if (!pinned) {
        assert(stopped == 0);
        assert(reg_value(cursor, UNW_REG_IP) == CODE_START + 0x195);
        assert(reg_value(cursor, UNW_REG_SP) == STACK);
    }

    /* EHABI32 §10.3 "Refuse to unwind" bytecode (0x80 0x00) also ends cleanly
       without LR fallback, and falls back to LR when METHOD_LR is enabled. */
    f.recipe = 0x808000b0;
    f.regs[UNW_REG_IP] = STOPPED_PC;
    f.regs[UNW_REG_SP] = STACK;
    f.regs[UNW_ARM_R14] = SAVED_LR;
    assert(unw_init_remote(cursor, as, &f) == 0);
    /* arm-exidx-only-stop: the pin returns the decode error instead of 0. */
    stopped = unw_step(cursor);
    if (!pinned) {
        assert(stopped == 0);
        assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(cursor, UNW_REG_SP) == STACK);
    }
    UNW_OBJ(unwind_method) = METHOD_EXIDX | METHOD_LR;
    assert(unw_init_remote(cursor, as, &f) == 0);
    /* arm-exidx-only-stop: the pin returns the same decode error with METHOD_LR. */
    if (!pinned) {
        assert(unw_step(cursor) == 1);
        assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
        assert(reg_value(cursor, UNW_REG_SP) == STACK);
    }
    f.recipe = 0;

    /* Callback -UNW_ESTOPUNWIND propagates under EXIDX-only, DWARF-only, and
       (arm-estopunwind-lr-fallback) default METHOD_ALL without being cached. */
    f.stop_unwind = 1;
    f.regs[UNW_REG_IP] = STOPPED_PC;
    f.regs[UNW_REG_SP] = STACK;
    f.regs[UNW_ARM_R14] = SAVED_LR;
    int methods[] = {METHOD_EXIDX, METHOD_DWARF, saved_method};
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); ++i) {
        /* arm-estopunwind-lr-fallback applies to METHOD_ALL. EXIDX-only hits
           the same LR fallback because the pin ignores UNW_ARM_METHOD_LR
           (arm-exidx-only-stop). */
        if (pinned && (methods[i] == METHOD_EXIDX || methods[i] == saved_method))
            continue;
        UNW_OBJ(unwind_method) = methods[i];
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
        assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
        assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
        assert(reg_value(cursor, UNW_REG_SP) == STACK);
    }
    UNW_OBJ(unwind_method) = saved_method;
    f.stop_unwind = 0;

    unw_flush_cache(as, 0, 0);
    if (argc == 2 && strcmp(argv[1], "--dwarf-step") == 0) {
        check_exidx_read_stop(as, cursor);
        check_saved_lr_error(as, cursor);
        check_method_cache(as, cursor);
        check_saved_d8(as, cursor, 0);
        check_saved_d8(as, cursor, 1);
        check_saved_d8_without_fpreg(as, cursor);
        check_mixed_walk(as, cursor);
        /* unw_resume(3) installs the frame before the remote callback. */
        f.regs[UNW_REG_IP] = STOPPED_PC;
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == 1);
        assert(unw_resume(cursor) == -UNW_ESTOPUNWIND);
        f.deny_pc_write = 1;
        assert(unw_resume(cursor) == -UNW_EREADONLYREG);
        /* A stopped Thumb target reports a halfword PC without bit 0. */
        {
            struct fixture tf = {
                .regs = {[UNW_REG_IP] = CODE_START + 2, [UNW_REG_SP] = STACK,
                         [UNW_ARM_R4] = SAVED_R4},
                .expect_resume_ip = CODE_START + 2,
            };
            assert(unw_init_remote(cursor, as, &tf) == 0);
            assert(unw_resume(cursor) == -UNW_ESTOPUNWIND);
            assert(tf.regs[UNW_REG_IP] == CODE_START + 2);
        }
        /* arm-remote-dwarf-step: assert a caller where pinned remote libunwind stops. */
        f.dwarf_only = 1;
        f.regs[UNW_REG_IP] = STOPPED_PC;
        f.regs[UNW_REG_SP] = STACK;
        f.regs[UNW_ARM_R0] = 123;
        f.stack[1] = SAVED_LR;
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == 1);
        assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
        assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
        assert(reg_value(cursor, UNW_ARM_R4) == SAVED_R4);
        assert(reg_value(cursor, UNW_ARM_R0) == 123);
        const size_t name_len = 16;
        char *name = test_alloc(name_len);
        unw_word_t offset;
        assert(unw_get_proc_name(cursor, name, name_len, &offset) == 0);
        assert(offset == SAVED_LR - CODE_START);
        assert(unw_get_elf_filename(cursor, name, name_len, &offset) == 0);
        assert(offset == SAVED_LR - CODE_START);
        free(name);

        unw_flush_cache(as, 0, 0);
        f.jit = 1;
        assert(unw_init_remote(cursor, as, &f) == 0);
        assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == SAVED_LR);
        assert(unw_get_proc_info_by_ip(as, STOPPED_PC, &pi, &f) == 0);
        assert(pi.format == UNW_INFO_FORMAT_ARM_EXIDX && pi.start_ip == CODE_START);
        assert(!pi.unwind_info && !pi.unwind_info_size);

        /* remote-dyn-cursor-proc-info: a registered DYNAMIC procedure
           keeps its format, range, GP, handler and flags in both queries. */
        f.jit_dynamic = 1;
        unw_flush_cache(as, 0, 0);
        assert(unw_init_remote(cursor, as, &f) == 0);
        for (int by_ip = 0; by_ip <= 1; ++by_ip) {
            memset(&pi, 0, sizeof(pi));
            if (by_ip)
                assert(unw_get_proc_info_by_ip(as, STOPPED_PC, &pi, &f) == 0);
            else
                assert(unw_get_proc_info(cursor, &pi) == 0);
            assert(pi.format == UNW_INFO_FORMAT_DYNAMIC);
            assert(pi.start_ip == CODE_START && pi.end_ip == CODE_END);
            assert(pi.gp == JIT_GP && pi.handler == JIT_HANDLER && pi.flags == 2);
            assert(!pi.unwind_info && !pi.unwind_info_size);
        }
        /* arm-estopunwind-lr-fallback: signal instruction, VFP record,
           dynamic list address/header/entry, and EXIDX table stops. */
        {
            struct fixture sf = {
                .regs = {[UNW_REG_IP] = TRAMPOLINE, [UNW_REG_SP] = SIGNAL_STACK},
                .read_error = -UNW_ESTOPUNWIND,
            };
            const unw_word_t sig_stops[] = {TRAMPOLINE, SIGNAL_STACK + VFP_RECORD};
            for (size_t i = 0; i < sizeof(sig_stops) / sizeof(sig_stops[0]); ++i) {
                sf.fail_addr = sig_stops[i];
                sf.read_error = -UNW_ESTOPUNWIND;
                assert(unw_init_remote(cursor, as, &sf) == 0);
                assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
                assert(reg_value(cursor, UNW_REG_IP) == TRAMPOLINE);
                assert(reg_value(cursor, UNW_REG_SP) == SIGNAL_STACK);
                sf.read_error = 0;
                assert(unw_step(cursor) == 1);
                assert(reg_value(cursor, UNW_REG_IP) == CODE_START);
                assert(reg_value(cursor, UNW_REG_SP) == STACK);
            }
            struct fixture jf = {
                .regs = {[UNW_REG_IP] = STOPPED_PC, [UNW_REG_SP] = STACK},
                .stack = {SAVED_R4, SAVED_LR},
                .jit = 1,
                .stop_dyn_list = 1,
            };
            unw_flush_cache(as, 0, 0);
            assert(unw_init_remote(cursor, as, &jf) == 0);
            assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
            assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
            assert(unw_get_proc_info_by_ip(as, STOPPED_PC, &pi, &jf) == -UNW_ESTOPUNWIND);
            char *stop_name = test_alloc(32);
            unw_word_t stop_off = 99;
            assert(unw_get_proc_name_by_ip(as, STOPPED_PC, stop_name, 32, &stop_off, &jf) ==
                   -UNW_ESTOPUNWIND);
            assert(stop_name[0] == '\0' && stop_off == 99);
            free(stop_name);
            assert(unw_reg_states_iterate(cursor, noop_reg_state_cb, &jf) == -UNW_ESTOPUNWIND);
            assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
            assert(reg_value(cursor, UNW_REG_SP) == STACK);
            jf.stop_dyn_list = 0;
            const unw_word_t jit_stops[] = {LIST, NODE + 8, NODE + 20, INDEX};
            for (size_t i = 0; i < sizeof(jit_stops) / sizeof(jit_stops[0]); ++i) {
                jf.fail_addr = jit_stops[i];
                jf.read_error = -UNW_ESTOPUNWIND;
                assert(unw_init_remote(cursor, as, &jf) == 0);
                assert(unw_step(cursor) == -UNW_ESTOPUNWIND);
                assert(reg_value(cursor, UNW_REG_IP) == STOPPED_PC);
                assert(reg_value(cursor, UNW_REG_SP) == STACK);
                jf.read_error = 0;
                assert(unw_step(cursor) == 1);
                assert(reg_value(cursor, UNW_REG_IP) == SAVED_LR);
                assert(reg_value(cursor, UNW_REG_SP) == STACK + 8);
            }
        }
        /* null-call-recovery: initial Arm/Thumb PC 0 recovers LR once and stops at 0. */
        {
            for (unw_word_t thumb = 0; thumb <= 1; ++thumb) {
                struct fixture nf = {
                    .regs = {[UNW_REG_IP] = thumb, [UNW_REG_SP] = STACK,
                             [UNW_ARM_R14] = SAVED_LR},
                    .stack = {SAVED_R4, 0},
                };
                assert(unw_init_remote(cursor, as, &nf) == 0);
                assert(unw_step(cursor) == 1 && reg_value(cursor, UNW_REG_IP) == SAVED_LR);
                assert(reg_value(cursor, UNW_REG_SP) == STACK);
                nf.regs[UNW_REG_IP] = thumb;
                nf.regs[UNW_ARM_R14] = thumb;
                assert(unw_init_remote(cursor, as, &nf) == 0);
                assert(unw_step(cursor) == 0 && unw_step(cursor) == 0);
            }
        }
        f.jit_dynamic = 0;
    }
    unw_destroy_addr_space(as);
    puts("PASS: Arm C ABI remote unwind");
    return 0;
}
