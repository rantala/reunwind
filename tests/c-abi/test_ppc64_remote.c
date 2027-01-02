/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com> */

/* PPC64 remote ABI and perf-style callbacks in both byte orders. Exercise
   live, r0 and spilled LR rules, a back chain, stopped reads and malformed
   frames. --pinned runs the common native cases under QEMU. */
#include <assert.h>
#include <endian.h>
#include <libunwind-ppc64.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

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

struct sample {
    int big;
    unsigned char eh[64];
    unw_word_t regs[UNW_REG_IP + 1], stop, chain, last;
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
    } else if (addr == TABLE) {
        /* LSB Core §10.6.2: datarel/sdata4 (PC, FDE) relative to EH. */
        *v = s->big ? UINT64_C(0xffffd00000000014) : UINT64_C(0x00000014ffffd000);
    } else if (addr == SP)
        *v = s->chain;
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
    if (r < 0 || (r > 31 && r != UNW_REG_IP && r != UNW_PPC64_LR))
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

static void check(int order, int pinned)
{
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
    unw_cursor_t c;
    s.regs[UNW_REG_IP] = CODE + 16;
    assert(unw_init_remote(&c, as, &s) == 0);
    assert(get(&c, UNW_REG_IP) == CODE + 16 && get(&c, UNW_REG_SP) == SP);
    assert(unw_set_fpreg(&c, UNW_PPC64_F31, 1.25) == 0);
    double d;
    assert(unw_get_fpreg(&c, UNW_PPC64_F31, &d) == 0 && d == 1.25);
    assert(unw_step(&c) == 1);
    assert(get(&c, UNW_REG_IP) == CALLER && get(&c, UNW_REG_SP) == SP + 64);
    assert(get(&c, UNW_PPC64_R31) == 0x1234);
    assert(!strcmp(unw_regname(UNW_PPC64_LR), "LR"));
    assert(!strcmp(unw_regname(UNW_REG_IP), "NIP"));
    assert(unw_step(&c) == 0 && s.last == CALLER - 1);
    for (int i = 0; i < 2; i++) {
        s.regs[UNW_REG_IP] = CODE + 4 * i;
        assert(unw_init_remote(&c, as, &s) == 0);
        assert(unw_step(&c) == 1);
        assert(get(&c, UNW_REG_IP) == CODE + 96 + 4 * i);
        assert(get(&c, UNW_REG_SP) == SP);
    }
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
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
        unw_word_t entry;
        assert(UNW_OBJ(get_func_addr)(as, SP + 80, &entry, &s) == 0);
        assert(entry == (s.big ? CALLER : SP + 80));
    }
    unw_destroy_addr_space(as);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--pinned"))
        check(BYTE_ORDER, 1);
    else {
        assert(argc == 1);
        check(0, 0);
        check(LITTLE_ENDIAN, 0);
        check(BIG_ENDIAN, 0);
    }
    puts("PPC64 remote OK");
}
