/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> */

/* PPC64 remote ABI and perf-style callbacks in both byte orders. Exercise
   live, r0 and spilled LR reads after stepping or applying a saved row,
   LR and r31 save locations (`ppc64-save-loc`),
   a back chain, stopped reads, malformed
   frames, ELFv2 global entries, GPR, FPR
   and vector save and restore helpers and Linux signal recovery at each
   trampoline instruction with and without bctrl (`ppc64-sigtramp`).
   Check `ppc64-step-retry`, `ppc64-gpr-helpers`, `ppc64-global-entry`,
   `remote-dyn-cursor-proc-info`, `remote-resume-errors`, `misaligned-ip`
   and the remote resume callback at a zero IP.
   --pinned runs the common native cases under QEMU. */
#include <assert.h>
#include <endian.h>
#include <libunwind-ppc64.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_remote_access.h"
#include "test_remote_dynamic.h"

/* libunwind-ppc64.h and ppc64/linux-gnu/{le,be} ABI baselines. */
_Static_assert(sizeof(unw_cursor_t) == 280 * 8 && _Alignof(unw_cursor_t) == 8, "cursor");
_Static_assert(sizeof(unw_proc_info_t) == 72 && offsetof(unw_proc_info_t, unwind_info) == 56, "PI");
_Static_assert(sizeof(unw_accessors_t) == 88 && sizeof(unw_save_loc_t) == 24, "callbacks");
_Static_assert(UNW_REG_IP == 114 && UNW_REG_SP == 1 && UNW_PPC64_LR == 65, "registers");
_Static_assert(_Generic((unw_fpreg_t)0, double: 1, default: 0), "FP calling convention");

extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);
extern int UNW_OBJ(get_func_addr)(unw_addr_space_t, unw_word_t, unw_word_t *, void *);

#define CODE UINT64_C(0x100001000)
#define EH (CODE + 0x3000)
#define TABLE (EH + 0x100)
#define SP (CODE + 0x7000)
#define CALLER (CODE + 0x80)
#define HELPER (CODE + 0x200)
#define TRAMP (CODE + 0x104)
/* Linux arch/powerpc/kernel/vdso/sigtramp64.S, PTREGS. The 128-byte
   linkage area precedes ucontext.uc_mcontext.regs and the GPR array. */
#define GP (SP + 128 + 232)

struct sample {
    int big, old_kernel, r12_error;
    unsigned char eh[64];
    unw_word_t regs[UNW_REG_IP + 1], stop, chain, last;
    const uint32_t *insns;
    size_t count;
    double fp;
};

static void put32(struct sample *s, int offset, uint32_t n)
{
    uint32_t word = s->big ? htobe32(n) : htole32(n);
    memcpy(s->eh + offset, &word, sizeof(word));
}

static int mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *v, int write, void *arg)
{
    (void)as;
    struct sample *s = arg;
    if (write)
        return -UNW_EINVAL;
    if (addr == s->stop)
        return -UNW_ESTOPUNWIND;
    if (addr >= EH && addr <= EH + sizeof(s->eh) - 8) {
        uint64_t word;
        memcpy(&word, s->eh + (addr - EH), 8);
        *v = s->big ? be64toh(word) : le64toh(word);
    } else if (addr >= HELPER && addr < HELPER + s->count * 4) {
        size_t index = (addr - HELPER) / 4;
        uint64_t first = s->insns[index];
        uint64_t second = index + 1 < s->count ? s->insns[index + 1] : 0;
        *v = s->big ? (first << 32) | second : first | (second << 32);
    } else if (addr == TABLE) {
        /* LSB Core §10.6.2: datarel/sdata4 (PC, FDE) relative to EH. */
        *v = s->big ? UINT64_C(0xffffd00000000014) : UINT64_C(0x00000014ffffd000);
    } else if (addr == TRAMP) {
        /* libunwind also requests unaligned pairs at the return PC. */
        *v = s->big ? UINT64_C(0x38210080380000ac) : UINT64_C(0x380000ac38210080);
    } else if (addr == TRAMP + 8) {
        *v = s->big ? UINT64_C(0x4400000200000000) : UINT64_C(0x44000002);
    } else if (addr == TRAMP - 4) {
        /* Power ISA Book I, bctrl and addi r1,r1,128. Before Linux v5.9
           (commit 0138ba5783ae) a nop preceded the addi. */
        uint64_t first = s->old_kernel ? 0x60000000 : 0x4e800421;
        *v = s->big ? first << 32 | 0x38210080 : UINT64_C(0x3821008000000000) | first;
    } else if (addr == TRAMP + 4) {
        /* Linux powerpc syscall.tbl, rt_sigreturn (172), li r0,172 and sc. */
        *v = s->big ? UINT64_C(0x380000ac44000002) : UINT64_C(0x44000002380000ac);
    } else if (addr == GP - 8)
        *v = GP;
    /* Linux UAPI asm/ptrace.h: PT_R1, PT_NIP, PT_LNK. */
    else if (addr == GP + 8)
        *v = SP + 2048;
    else if (addr == GP + 32 * 8)
        *v = CODE;
    else if (addr == GP + (48 + 33) * 8) /* UAPI sigcontext.v_regs */
        *v = 0;
    else if (addr == GP + 36 * 8)
        *v = CALLER;
    else if (addr == SP)
        *v = s->chain;
    else if (addr == SP + 16)
        *v = CODE + 40;
    else if (addr == SP - 8)
        *v = 0x5555;
    else if (addr == SP + 56)
        *v = 0x1234;
    else if (addr == SP + 80)
        *v = CALLER;
    else if (addr == SP + 64 || (addr >= CODE && addr < CODE + 256))
        *v = 0;
    else
        return -UNW_EINVAL;
    return 0;
}

static int reg(unw_addr_space_t as, int r, unw_word_t *v, int write, void *arg)
{
    (void)as;
    struct sample *s = arg;
    if (r == UNW_PPC64_R12 && s->r12_error)
        return s->r12_error;
    if (r < 0 || (r > 31 && r != UNW_REG_IP && r != UNW_PPC64_LR && r != UNW_PPC64_CTR))
        return -UNW_EBADREG;
    if (write)
        s->regs[r] = *v;
    else
        *v = s->regs[r];
    return 0;
}

static int fp(unw_addr_space_t as, int r, unw_fpreg_t *v, int write, void *arg)
{
    (void)as;
    struct sample *s = arg;
    if (r != UNW_PPC64_F31)
        return -UNW_EBADREG;
    if (write)
        s->fp = *v;
    else
        *v = s->fp;
    return 0;
}

static int find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    struct sample *s = arg;
    s->last = ip;
    if (ip < CODE || ip >= CODE + 32)
        return -UNW_ENOINFO;
    unw_dyn_info_t di = {
        .format = UNW_INFO_FORMAT_REMOTE_TABLE, .start_ip = CODE, .end_ip = CODE + 32,
        .u.rti = {.segbase = EH, .table_len = 1, .table_data = TABLE},
    };
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
}

static int dyn_list(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
    (void)as; (void)addr; (void)arg;
    return -UNW_ENOINFO;
}

static void put(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as; (void)pi; (void)arg;
}

static unw_word_t get(unw_cursor_t *c, int r)
{
    unw_word_t value;
    assert(unw_get_reg(c, r, &value) == 0);
    return value;
}

static int copy_row(void *token, void *data, size_t size, unw_word_t start, unw_word_t end)
{
    if (start <= (CODE + 16) && (CODE + 16) < end) {
        void **copy = token;
        assert(*copy == NULL);
        *copy = malloc(size);
        assert(*copy != NULL);
        memcpy(*copy, data, size);
    }
    return 0;
}

/* OpenPOWER ELFv2 §2.3.2.1 and Power ISA Book I, addis and addi.
   The linker can relax addis r2,r12,ha to lis r2,ha. */
static void global_entry(unw_addr_space_t as, struct sample *s, int pinned)
{
    unw_cursor_t c;
    const uint32_t setup[][2] = {
        {0x3c4c0002, 0x38428000},
        {0x3c401001, 0x38428100},
    };
    s->regs[UNW_PPC64_R12] = HELPER;
    s->regs[UNW_PPC64_LR] = CODE + 8;
    s->count = 2;
    for (size_t pair = 0; pair < 2; pair++) {
        s->insns = setup[pair];
        for (size_t i = 0; i < 2; i++) {
            s->regs[UNW_REG_IP] = HELPER + 4 * i;
            assert(unw_init_remote(&c, as, s) == 0);
            assert(unw_step(&c) == 1);
            assert(get(&c, UNW_REG_IP) == (pinned ? CALLER : CODE + 8));
            assert(get(&c, UNW_REG_SP) == (pinned ? SP + 64 : SP));
        }
    }
    if (!pinned) {
        /* Probing for r12 is optional, but an explicit stop must be retriable. */
        s->r12_error = -UNW_EBADREG;
        assert(unw_init_remote(&c, as, s) == 0);
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
        s->r12_error = -UNW_ESTOPUNWIND;
        assert(unw_init_remote(&c, as, s) == 0);
        assert(unw_step(&c) == -UNW_ESTOPUNWIND);
        assert(get(&c, UNW_REG_IP) == HELPER + 4 && get(&c, UNW_REG_SP) == SP);
        s->r12_error = 0;
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CODE + 8);
    }
    /* The same instructions away from r12, or a truncated pair,
       must leave the ordinary back chain in control. */
    s->regs[UNW_PPC64_R12] = HELPER + 4;
    assert(unw_init_remote(&c, as, s) == 0);
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
    s->regs[UNW_PPC64_R12] = HELPER;
    s->regs[UNW_REG_IP] = HELPER;
    s->count = 1;
    assert(unw_init_remote(&c, as, s) == 0);
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
    s->insns = NULL;
    s->count = 0;
}

/* ELFv2 §2.3.3.1 and PowerPC64 ELFv1 §3.5.9. Power ISA Book I:
   DS-form std/ld, mtspr (mtlr) and bclr (blr). The assembler and linker
   emit these code sequences in both byte orders. */
static const uint32_t save[] = {
    0xfba1ffe8, 0xfbc1fff0, 0xfbe1fff8, 0xf8010010, 0x4e800020,
};
static const uint32_t restore[] = {
    0xe8010010, 0xeba1ffe8, 0x7c0803a6, 0xebc1fff0, 0xebe1fff8, 0x4e800020,
};
static const uint32_t restore30[] = {
    0xebc1fff0, 0xe8010010, 0xebe1fff8, 0x7c0803a6, 0x4e800020,
};

static void helpers(unw_addr_space_t as, struct sample *s, int pinned)
{
    unw_cursor_t c;
    unw_word_t loop = CODE + 40;
    const uint32_t *bodies[] = {save, restore, restore30};
    const size_t lengths[] = {sizeof(save) / sizeof(*save), sizeof(restore) / sizeof(*restore),
                              sizeof(restore30) / sizeof(*restore30)};
    s->regs[31] = 0xaaaa;
    for (size_t body = 0; body < 3; body++) {
        s->insns = bodies[body];
        s->count = lengths[body];
        for (size_t i = 0; i < s->count; i++) {
            s->regs[UNW_REG_IP] = HELPER + i * 4;
            /* Only ld r0,16(r1) makes r0 usable during restore. */
            int before_load = (body == 1 && i == 0) || (body == 2 && i <= 1);
            s->regs[0] = before_load ? 0xaaaa : loop;
            int restored = (body == 1 && i >= 3) || (body == 2 && i >= 4);
            s->regs[UNW_PPC64_LR] = restored ? loop : CODE + 8;
            assert(unw_init_remote(&c, as, s) == 0);
            assert(unw_step(&c) == 1);
            if (pinned) {
                /* libunwind follows the back chain, skipping the frameless caller. */
                assert(get(&c, UNW_REG_IP) == CALLER && get(&c, UNW_REG_SP) == SP + 64);
                continue;
            }
            assert(get(&c, UNW_REG_IP) == (body ? loop : CODE + 8));
            assert(get(&c, UNW_REG_SP) == SP);
            assert(get(&c, UNW_PPC64_R0) == loop);
            int pending = (body == 1 && i <= 4) || (body == 2 && i <= 2);
            assert(get(&c, UNW_PPC64_R31) == (pending ? 0x5555 : 0xaaaa));
            if (!body) {
                /* The caller saved its own return address in r0. */
                assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == loop);
            }
        }
    }
    /* ELFv2 §§2.3.3.1-2.3.3.3: _savegpr1_30 and _restgpr1_30 (base r12),
       _savefpr_31, _savevr_31 and _restvr_31 (base r0, offset in r12)
       return to the live LR. */
    static const uint32_t linked[][4] = {
        {0xfbccfff0, 0xfbecfff8, 0x4e800020},
        {0xebccfff0, 0xebecfff8, 0x4e800020},
        {0xdbe1fff8, 0xf8010010, 0x4e800020},
        {0x3980fff0, 0x7fec01ce, 0x4e800020},
        {0x3980fff0, 0x7fec00ce, 0x4e800020},
    };
    /* _restfpr_29 and _restfpr_30 return like _restgpr0_N. */
    static const uint32_t restfpr[][6] = {
        {0xe8010010, 0xcba1ffe8, 0x7c0803a6, 0xcbc1fff0, 0xcbe1fff8, 0x4e800020},
        {0xcbc1fff0, 0xe8010010, 0xcbe1fff8, 0x7c0803a6, 0x4e800020},
    };
    s->regs[UNW_PPC64_LR] = CODE + 8;
    s->regs[UNW_PPC64_R12] = SP;
    s->count = 3;
    for (size_t body = 0; body < sizeof(linked) / sizeof(*linked); body++) {
        s->insns = linked[body];
        for (size_t i = 0; i < s->count; i++) {
            s->regs[UNW_REG_IP] = HELPER + i * 4;
            assert(unw_init_remote(&c, as, s) == 0);
            assert(unw_step(&c) == 1);
            assert(get(&c, UNW_REG_IP) == (pinned ? CALLER : CODE + 8));
            assert(get(&c, UNW_REG_SP) == (pinned ? SP + 64 : SP));
            if (!pinned)
                assert(get(&c, UNW_PPC64_R31) == (body == 1 && i < 2 ? 0x5555 : 0xaaaa));
        }
    }
    s->fp = 2.5;
    for (size_t body = 0; body < 2; body++) {
        s->insns = restfpr[body];
        s->count = body ? 5 : 6;
        for (size_t i = 0; i < s->count; i++) {
            s->regs[UNW_REG_IP] = HELPER + i * 4;
            s->regs[0] = i <= body ? 0xaaaa : loop;
            s->regs[UNW_PPC64_LR] = i >= (body ? 4u : 3u) ? loop : CODE + 8;
            assert(unw_init_remote(&c, as, s) == 0);
            assert(unw_step(&c) == 1);
            assert(get(&c, UNW_REG_IP) == (pinned ? CALLER : loop));
            assert(get(&c, UNW_REG_SP) == (pinned ? SP + 64 : SP));
            if (pinned)
                continue;
            unw_fpreg_t value;
            uint64_t bits;
            assert(unw_get_fpreg(&c, UNW_PPC64_F31, &value) == 0);
            memcpy(&bits, &value, sizeof(bits));
            if (i <= (body ? 2u : 4u))
                assert(bits == 0x5555);
            else
                assert(value == 2.5);
        }
    }
    if (pinned)
        return;

    /* _restgpr1_30 returns through LR even if r12 is unavailable. Only
       the registers still to be loaded are then unknown. */
    unw_word_t unknown;
    s->insns = linked[1];
    s->count = 3;
    s->regs[UNW_REG_IP] = HELPER;
    s->regs[UNW_PPC64_LR] = CODE + 8;
    assert(unw_init_remote(&c, as, s) == 0);
    s->r12_error = -UNW_ESTOPUNWIND;
    assert(unw_step(&c) == -UNW_ESTOPUNWIND && get(&c, UNW_REG_IP) == HELPER);
    s->r12_error = -UNW_EBADREG;
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CODE + 8);
    assert(unw_get_reg(&c, UNW_PPC64_R31, &unknown) == -UNW_EBADREG);
    s->r12_error = 0;

    s->insns = restore;
    s->count = sizeof(restore) / sizeof(*restore);
    s->regs[UNW_REG_IP] = HELPER;
    s->regs[UNW_PPC64_LR] = CODE + 8;
    assert(unw_init_remote(&c, as, s) == 0);
    s->stop = HELPER + 8;
    assert(unw_step(&c) == -UNW_ESTOPUNWIND);
    s->stop = SP + 16;
    assert(unw_step(&c) == -UNW_ESTOPUNWIND);
    assert(get(&c, UNW_REG_IP) == HELPER && get(&c, UNW_REG_SP) == SP);
    s->stop = 0;
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == loop);

    /* A missing final blr or a load with the wrong displacement must
       leave the ordinary back-chain fallback in control. */
    s->count -= 2;
    assert(unw_init_remote(&c, as, s) == 0);
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
    uint32_t bad[sizeof(restore) / sizeof(*restore)];
    memcpy(bad, restore, sizeof(bad));
    bad[1] ^= 8;
    s->insns = bad;
    s->count = sizeof(bad) / sizeof(*bad);
    assert(unw_init_remote(&c, as, s) == 0);
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_SP) == SP + 64);
    s->insns = NULL;
    s->count = 0;
}

/* Linux sigtramp64.S: bctrl; addi r1,r1,128; li r0,172; sc.
   Only the handler's return address is a positive signal query. */
static void signal_walk(unw_addr_space_t as, struct sample *s, int pinned)
{
    unw_cursor_t c;
    for (unw_word_t ip = s->old_kernel ? TRAMP : TRAMP - 4; ip <= TRAMP + 8; ip += 4) {
        unw_word_t sp = ip > TRAMP ? SP + 128 : SP;
        s->regs[UNW_REG_IP] = ip;
        s->regs[UNW_REG_SP] = sp;
        assert(unw_init_remote(&c, as, s) == 0);
        assert(unw_is_signal_frame(&c) == (ip == TRAMP));
        if (pinned && ip != TRAMP) {
            /* ppc64-sigtramp: without CFI libunwind uses the back chain. */
            if (ip < TRAMP)
                assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
            continue;
        }
        if (!pinned) {
            s->stop = GP + 32 * 8;
            assert(unw_step(&c) == -UNW_ESTOPUNWIND);
            assert(get(&c, UNW_REG_IP) == ip && get(&c, UNW_REG_SP) == sp);
            s->stop = 0;
        }
        assert(unw_step(&c) == 1);
        assert(get(&c, UNW_REG_IP) == CODE && get(&c, UNW_REG_SP) == SP + 2048);
        assert(get(&c, UNW_PPC64_LR) == CALLER);
        if (!pinned) {
            assert(unw_is_signal_frame(&c) == 0);
            assert(unw_step(&c) == 1 && s->last == CODE);
            assert(get(&c, UNW_REG_IP) == CALLER);
        }
    }
}

static void check(int order, int pinned)
{
    check_remote_dynamic(pinned, -UNW_ENOINFO, 0, order == BIG_ENDIAN);
    /* unw_resume(3): the target callback decides whether to resume at zero. */
    unw_accessors_t resume_acc = {
        .access_mem = acc_mem, .access_reg = acc_resume_reg,
        .access_fpreg = dyn_fpreg, .resume = acc_resume,
    };
    unw_addr_space_t resume_as = unw_create_addr_space(&resume_acc, order);
    struct acc_resume target = {.reject = -1, .ip_reg = UNW_REG_IP, .sp = SP};
    unw_cursor_t c;
    assert(resume_as && unw_init_remote(&c, resume_as, &target) == 0);
    target.ip = ACC_CODE; /* Resume must install the cursor's saved zero. */
    assert(unw_resume(&c) == 0 && target.resumes == 1 && target.ip == 0);
    unw_destroy_addr_space(resume_as);

    /* DWARF 5 §6.4.2, LSB Core §10.6.1 and ELFv2 §2.4.1.
       CIE: CFA=r1, RA=LR. After mflr r0, LR is in r0. After std r0,16(r1)
       it is at CFA+16 (offset_extended_sf). Then allocate 64 and spill r31. */
    struct sample s = {
        .big = order == BIG_ENDIAN, .chain = SP + 64,
        .regs = {[UNW_REG_SP] = SP, [UNW_PPC64_LR] = CODE + 96, [0] = CODE + 100},
        .eh = {[8] = 1,'z','R',0, 1,0x78,65,1, 0x1b,0x0c,1,0,
               [36] = 0,0x44,0x09,65,0,0x44,0x11,65,0x7e,0x44,0x0e,64,0x9f,1},
    };
    put32(&s, 0, 16);
    put32(&s, 20, 28);
    put32(&s, 24, 24);
    put32(&s, 28, (uint32_t)(CODE - (EH + 28)));
    put32(&s, 32, 32);
    unw_accessors_t acc = {.access_reg = reg, .access_mem = mem, .access_fpreg = fp,
                           .get_dyn_info_list_addr = dyn_list, .find_proc_info = find,
                           .put_unwind_info = put};
    unw_addr_space_t as = unw_create_addr_space(&acc, order);
    assert(as);
    s.regs[UNW_REG_IP] = CODE + 16;
    assert(unw_init_remote(&c, as, &s) == 0);
    assert(get(&c, UNW_REG_IP) == CODE + 16 && get(&c, UNW_REG_SP) == SP);
    assert(unw_set_fpreg(&c, UNW_PPC64_F31, 1.25) == 0);
    double d;
    assert(unw_get_fpreg(&c, UNW_PPC64_F31, &d) == 0 && d == 1.25);
    void *row = NULL;
    assert(unw_reg_states_iterate(&c, copy_row, &row) == 0 && row);
    unw_cursor_t from_row = c;
    assert(unw_apply_reg_state(&from_row, row) == 1);
    free(row);
    assert(get(&from_row, UNW_REG_IP) == CALLER && get(&from_row, UNW_REG_SP) == SP + 64);
    assert(unw_step(&c) == 1);
    assert(get(&c, UNW_REG_IP) == CALLER && get(&c, UNW_REG_SP) == SP + 64);
    /* Both paths retain the LR spill for unw_get_reg(3). Seed the type
       because pinned libunwind leaves it untouched for both queries. */
    unw_cursor_t *walks[] = {&c, &from_row};
    for (size_t i = 0; i < sizeof(walks) / sizeof(*walks); i++) {
        unw_save_loc_t loc = {.type = UNW_SLT_REG};
        unw_word_t value;
        assert(get(walks[i], UNW_PPC64_LR) == CALLER);
        assert(unw_get_save_loc(walks[i], UNW_PPC64_LR, &loc) == 0);
        assert(loc.type == (pinned ? UNW_SLT_REG : UNW_SLT_NONE));
        assert(unw_get_save_loc(walks[i], UNW_PPC64_R31, &loc) == 0);
        assert(loc.type == (pinned ? UNW_SLT_REG : UNW_SLT_MEMORY));
        if (!pinned)
            assert(loc.u.addr == SP + 56);
        s.stop = SP + 80;
        assert(unw_get_reg(walks[i], UNW_PPC64_LR, &value) == -UNW_ESTOPUNWIND);
        assert(get(walks[i], UNW_REG_IP) == CALLER);
        s.stop = 0;
        assert(get(walks[i], UNW_PPC64_LR) == CALLER);
    }
    assert(get(&c, UNW_PPC64_R31) == 0x1234);
    assert(!strcmp(unw_regname(UNW_PPC64_LR), "LR"));
    assert(!strcmp(unw_regname(UNW_REG_IP), "NIP"));
    assert(unw_step(&c) == 0 && s.last == CALLER - 1);
    for (int i = 0; i < 2; i++) {
        s.regs[UNW_REG_IP] = CODE + 4 * i;
        assert(unw_init_remote(&c, as, &s) == 0);
        assert(unw_step(&c) == 1);
        assert(get(&c, UNW_REG_IP) == CODE + 96 + 4 * i);
        assert(get(&c, UNW_PPC64_LR) == CODE + 96 + 4 * i);
        assert(get(&c, UNW_REG_SP) == SP);
    }
    unw_word_t entry;
    assert(UNW_OBJ(get_func_addr)(as, SP + 80, &entry, &s) == 0);
    assert(entry == (s.big ? CALLER : SP + 80));
    if (!pinned) {
        s.regs[UNW_REG_IP] = CODE + 16;
        assert(unw_init_remote(&c, as, &s) == 0);
        s.stop = SP + 80;
        assert(unw_step(&c) == -UNW_ESTOPUNWIND);
        assert(get(&c, UNW_REG_IP) == CODE + 16 && get(&c, UNW_REG_SP) == SP);
        s.stop = 0;
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
        s.regs[UNW_REG_IP] = CODE + 48;
        assert(unw_init_remote(&c, as, &s) == 0);
        s.chain = SP;
        assert(unw_step(&c) < 0 && get(&c, UNW_REG_SP) == SP);
        s.chain = SP + 64;
        s.stop = SP + 80;
        assert(unw_step(&c) == -UNW_ESTOPUNWIND && get(&c, UNW_REG_SP) == SP);
        s.stop = 0;
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
    }
    for (s.old_kernel = 0; s.old_kernel <= 1; s.old_kernel++)
        signal_walk(as, &s, pinned);
    s.old_kernel = 0;
    s.regs[UNW_REG_SP] = SP;
    if (!pinned) {
        /* A bctrl followed by a truncated restorer is an ordinary call. */
        const uint32_t partial[] = {0x4e800421, 0x38210080, 0x380000ac};
        s.insns = partial;
        s.count = sizeof(partial) / sizeof(*partial);
        s.regs[UNW_REG_IP] = HELPER;
        assert(unw_init_remote(&c, as, &s) == 0);
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
        s.insns = NULL;
        s.count = 0;
    }
    global_entry(as, &s, pinned);
    helpers(as, &s, pinned);
    unw_destroy_addr_space(as);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--pinned"))
        check(BYTE_ORDER, 1);
    else {
        assert(argc == 1);
        check_remote_access(UNW_PPC64_R31);
        check_remote_resume(UNW_REG_IP);
        check(0, 0);
        check(LITTLE_ENDIAN, 0);
        check(BIG_ENDIAN, 0);
    }
    puts("PPC64 remote OK");
}
