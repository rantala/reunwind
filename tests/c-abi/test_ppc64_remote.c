/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> */

/* PPC64 remote ABI and perf-style callbacks in both byte orders. Exercise
   live, r0 and spilled LR reads after stepping or applying a saved row,
   LR and r31 save locations (`ppc64-save-loc`),
   a back chain, stopped reads, malformed frames and
   Linux signal recovery at each trampoline instruction (`ppc64-sigtramp`).
   Check `ppc64-step-retry`, `remote-dyn-cursor-proc-info`,
   `remote-resume-errors`, `misaligned-ip`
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
    int big, old_kernel;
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
