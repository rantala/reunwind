/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Remote LoongArch64 fixture for the generic libunwind-loongarch64.so.11, hosted on
   x86-64 and run natively under QEMU.
   - Checks the separate r1 and PC slots, rejected writes and resume with and without CFI.
   - Without CFI the procedure start comes from get_proc_name, and the prologue scan
     recovers the caller SP, PC and saved fp (`loongarch64-prologue-scan`). Without
     get_proc_name the walk ends at that frame, as in pinned libunwind.
   - An unmarked relative initial location requires an exact index match
     (`loongarch64-implicit-pcrel`).
   - A get_proc_name stop returns its error (`fallback-stop-unwind`).
   - A signal trampoline whose saved PC is unreadable returns that error. After the
     step the IP is the saved PC, apart from `$ra` (`loongarch64-signal-ip`).
     Register writes to a misaligned frame reach access_mem as aligned words.
   - Leaf rows and an unreadable r1 spill end the walk with 0.
   - A registered DYNAMIC procedure is reported by IP and for a cursor
     (test_remote_dynamic.h, `remote-dyn-cursor-proc-info`).
   - Only a zero accessor status is a success, and an unreadable or rejected
     register prevents resume (test_remote_access.h, `remote-resume-errors`).
   `--pinned` skips the slot and signal checks, the recovered caller and the stop
   error, because the pin ends every frame without CFI and returns 0 for that stop. */

#include <assert.h>
#include <libunwind-loongarch64.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "test_remote_access.h"
#include "test_remote_dynamic.h"
#include "test_resume_zero_ip.h"

/* Exercise the same callback path as perf with 64-bit target addresses. */
#define BASE UINT64_C(0x100000000)
#define CODE (BASE + 0x1000)
#define EH (BASE + 0x4000)
#define TABLE (BASE + 0x4100)
#define STACK (BASE + 0x8000)
#define STOP (CODE + 0x20)
#define CALLER (CODE + 0x100)
#define NOCFI (BASE + 0x2000)

/* DWARF 5 §6.4 and LoongArch DWARF ABI, "CIE": caller SP = r3 + 32.
   Save r22 and r1 at CFA - 32 and CFA - 24. LSB Core §10.5 pcrel/sdata4. */
/* Include padding for the final aligned word in the longest variant. */
static const unsigned char eh_frame[56] = {
    0x10,0,0,0, 0,0,0,0, 1,'z','R',0, 1,0x78,1,1, 0x1b,0x0c,3,32,
    0x14,0,0,0, 0x18,0,0,0, 0xe4,0xcf,0xff,0xff, 0,1,0,0,
    0,0x96,4,0x81,3,0,0,0, 0,0,0,0,0,0,0,0,
};

/* loongarch64-implicit-pcrel. DWARF 3 §6.4.1 and LoongArch DWARF ABI,
   "CIE". No R augmentation, r3 + 0 initially. LSB Core 5.0 §10.6.1.2:
   the signed eight-byte initial location is relative to EH + 28. */
static const unsigned char relative_frame[sizeof(eh_frame)] = {
    0x10,0,0,0, 0,0,0,0, 3,0,1,0x7c, 1,0x0c,3,0, 0,0,0,0,
    0x1c,0,0,0, 0x18,0,0,0, 0xe4,0xcf,0xff,0xff, 0xff,0xff,0xff,0xff,
    0,1,0,0, 0,0,0,0, 0x0e,32,0x96,8,0x81,6,0,0,
};

/* A leaf's CFA is the current SP and its caller PC is still in r1.
   Keep the same CIE and FDE lengths as above for the one-entry index. */
static const unsigned char leaf_frame[sizeof(eh_frame)] = {
    0x10,0,0,0, 0,0,0,0, 1,'z','R',0, 1,0x78,1,1, 0x1b,0x0c,3,0,
    0x14,0,0,0, 0x18,0,0,0, 0xe4,0xcf,0xff,0xff, 0,1,0,0,
};

/* A procedure without CFI (deviation loongarch64-prologue-scan). LoongArch
   Reference Manual Volume 1, Appendix B: ADDI.D sp,sp,-16; ST.D ra,sp,8;
   ST.D fp,sp,0; BL 0. */
static const uint32_t nocfi_code[] = {0x02ffc063, 0x29c02061, 0x29c00076, 0x54000000};

struct capture {
    unw_word_t regs[UNW_LOONGARCH64_PC + 1], stack[4];
    const unsigned char *cfi;
    unsigned lookups;
    int reject_writes;
};

extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

static int find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    struct capture *capture = arg;
    if (ip < CODE || ip >= CALLER)
        return -UNW_ENOINFO;
    if (!capture->cfi)
        return -UNW_ESTOPUNWIND;
    ++capture->lookups;
    unw_dyn_info_t di = {
        .start_ip = CODE, .end_ip = CALLER, .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .u.rti = {.segbase = EH, .table_len = 1, .table_data = TABLE},
    };
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
}

static int mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *v, int write, void *arg)
{
    (void)as;
    struct capture *c = arg;
    if (write && c->reject_writes)
        return -UNW_EREADONLYREG;
    if (addr >= STACK && addr <= STACK + sizeof(c->stack) - sizeof(*v)) {
        char *slot = (char *)c->stack + (addr - STACK);
        if (write)
            memcpy(slot, v, sizeof(*v));
        else
            memcpy(v, slot, sizeof(*v));
    } else if (write) {
        return -UNW_EREADONLYREG;
    } else if (addr >= CODE && addr <= CALLER + 8) {
        *v = 0;
    } else if (addr >= NOCFI && addr <= NOCFI + sizeof(nocfi_code) - sizeof(*v)) {
        memcpy(v, (const char *)nocfi_code + (addr - NOCFI), sizeof(*v));
    } else if (addr >= EH && addr <= EH + sizeof(eh_frame) - sizeof(*v)) {
        memcpy(v, c->cfi + (addr - EH), sizeof(*v));
    } else if (addr == TABLE) {
        const int32_t entry[] = {-0x3000, 20};
        memcpy(v, entry, sizeof(*v));
    } else {
        return -UNW_EINVAL;
    }
    return 0;
}

static int reg(unw_addr_space_t as, unw_regnum_t n, unw_word_t *v, int write, void *arg)
{
    (void)as;
    struct capture *c = arg;
    /* perf provides r1–r31 and the separately sampled PC. */
    if ((n < 1 || n > 31) && n != UNW_LOONGARCH64_PC)
        return -UNW_EBADREG;
    if (write && c->reject_writes)
        return -UNW_EREADONLYREG;
    if (write)
        c->regs[n] = *v;
    else
        *v = c->regs[n];
    return 0;
}

static int no_dyn_list(unw_addr_space_t as, unw_word_t *v, void *arg)
{
    (void)as; (void)v; (void)arg;
    return -UNW_ENOINFO;
}

static void put(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as; (void)pi; (void)arg;
}

/* unw_create_addr_space(3): the offset is the distance from the procedure start. */
static int proc_name(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                     unw_word_t *offset, void *arg)
{
    (void)as; (void)arg;
    const char *name;
    unw_word_t base;
    if (ip >= CODE && ip < CALLER) {
        name = "code";
        base = CODE;
    } else if (ip >= NOCFI && ip < NOCFI + 0x40) {
        name = "nocfi";
        base = NOCFI;
    } else {
        return -UNW_ENOINFO;
    }
    *offset = ip - base;
    if (len <= strlen(name))
        return -UNW_ENOMEM;
    strcpy(buf, name);
    return 0;
}

static int elf_filename(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                        unw_word_t *offset, void *arg)
{
    (void)as; (void)arg;
    if (ip < CODE || ip >= CALLER)
        return -UNW_ENOINFO;
    const char *path = "/guest/code";
    *offset = ip - CODE;
    if (len <= strlen(path))
        return -UNW_ENOMEM;
    strcpy(buf, path);
    return 0;
}

static int stop_proc_name(unw_addr_space_t as, unw_word_t ip, char *buf, size_t len,
                          unw_word_t *offset, void *arg)
{
    (void)as; (void)ip; (void)buf; (void)len; (void)offset; (void)arg;
    return -UNW_ESTOPUNWIND;
}

static unw_word_t get(unw_cursor_t *c, int n)
{
    unw_word_t value;
    assert(unw_get_reg(c, n, &value) == 0);
    return value;
}

static int apply_row(void *cursor, void *row, size_t size, unw_word_t start, unw_word_t end)
{
    (void)size;
    assert(start <= STOP && STOP < end);
    return unw_apply_reg_state(cursor, row);
}

static int resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    (void)as;
    (void)cursor;
    struct capture *capture = arg;
    assert(capture->regs[UNW_LOONGARCH64_R1] == CALLER + 4);
    assert(capture->regs[UNW_LOONGARCH64_PC] == CALLER + 8);
    return 0;
}

/* libunwind-loongarch64.h: r1 aliases IP, the captured PC is independent. */
static void check_ip(unw_cursor_t *cursor, struct capture *capture)
{
    struct capture saved = *capture;
    unw_save_loc_t loc;
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK + 8);
    assert(unw_get_save_loc(cursor, UNW_LOONGARCH64_PC, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_LOONGARCH64_PC);
    capture->reject_writes = 1;
    assert(unw_set_reg(cursor, UNW_REG_IP, CALLER + 4) == -UNW_EREADONLYREG);
    assert(unw_set_reg(cursor, UNW_LOONGARCH64_PC, CALLER + 8) == -UNW_EREADONLYREG);
    assert(get(cursor, UNW_REG_IP) == CALLER);
    capture->reject_writes = 0;
    assert(unw_set_reg(cursor, UNW_REG_IP, CALLER + 4) == 0);
    assert(get(cursor, UNW_REG_IP) == CALLER + 4 && capture->stack[1] == CALLER + 4);
    assert(get(cursor, UNW_LOONGARCH64_PC) == saved.regs[UNW_LOONGARCH64_PC]);
    assert(unw_set_reg(cursor, UNW_LOONGARCH64_PC, CALLER + 8) == 0);
    assert(get(cursor, UNW_REG_IP) == CALLER + 8 && capture->stack[1] == CALLER + 4);
    assert(unw_resume(cursor) == 0);
    *capture = saved;
}

/* Linux arch/loongarch/include/asm/sigframe.h: a 128-byte siginfo and a ucontext
   whose sigcontext, sc_pc then sc_regs[32], starts at byte 176. */
#define SC_WORD ((128 + 176) / 8)
#define INTERRUPTED (CODE + 0x40)

struct signal_sample {
    unw_word_t regs[UNW_LOONGARCH64_PC + 1];
    unw_word_t frame[SC_WORD + 34];
    unw_word_t hidden; /* an address that access_mem does not have */
    int reject; /* a register that cannot be written */
    unsigned lookups, resumes;
};

static int signal_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *v, int write, void *arg)
{
    (void)as;
    struct signal_sample *s = arg;
    assert(addr % sizeof(*v) == 0);
    if (addr == s->hidden)
        return -UNW_ENOINFO;
    if (addr == CODE && !write) {
        /* arch/loongarch/vdso/sigreturn.S: li.w a7,139; syscall 0. */
        *v = UINT64_C(0x002b000003822c0b);
        return 0;
    }
    if (addr < STACK || addr >= STACK + sizeof(s->frame))
        return -UNW_EINVAL;
    unw_word_t *slot = &s->frame[(addr - STACK) / sizeof(*slot)];
    if (write)
        *slot = *v;
    else
        *v = *slot;
    return 0;
}

static int signal_reg(unw_addr_space_t as, unw_regnum_t n, unw_word_t *v, int write, void *arg)
{
    (void)as;
    struct signal_sample *s = arg;
    if (n < 0 || n > UNW_LOONGARCH64_PC || n == 32)
        return -UNW_EBADREG;
    if (write && s->reject == n)
        return -UNW_EREADONLYREG;
    if (write)
        s->regs[n] = *v;
    else
        *v = s->regs[n];
    return 0;
}

static int signal_find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    (void)as; (void)ip; (void)pi; (void)need;
    ++((struct signal_sample *)arg)->lookups;
    return -UNW_ENOINFO;
}

static int signal_resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
    (void)as; (void)cursor;
    ++((struct signal_sample *)arg)->resumes;
    return 0;
}

static void check_signal(void)
{
    unw_accessors_t accessors = {.access_reg = signal_reg, .access_mem = signal_mem,
                                 .find_proc_info = signal_find, .resume = signal_resume, .put_unwind_info = put,
                                 .get_dyn_info_list_addr = no_dyn_list};
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    struct signal_sample s = {.regs = {[1] = CALLER, [3] = STACK, [UNW_LOONGARCH64_PC] = CODE}};
    s.frame[SC_WORD] = INTERRUPTED;
    for (int r = 0; r < 32; ++r)
        s.frame[SC_WORD + 1 + r] = 0x1000 + r * 16;
    unw_cursor_t c;
    /* A recognized trampoline without its sc_pc has no CFI caller to try. */
    s.hidden = STACK + SC_WORD * 8;
    assert(unw_init_remote(&c, as, &s) == 0);
    assert(unw_is_signal_frame(&c) == 1);
    assert(unw_step(&c) == -UNW_ENOINFO && s.lookups == 0);
    assert(get(&c, UNW_REG_IP) == CODE && get(&c, UNW_REG_SP) == STACK);
    s.hidden = 0;
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == INTERRUPTED);
    assert(get(&c, UNW_REG_SP) == 0x1030 && get(&c, 22) == 0x1000 + 22 * 16);
    /* loongarch64-signal-ip: the IP is sc_pc, and the interrupted $ra survives. */
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_REG_IP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == STACK + SC_WORD * 8);
    assert(unw_set_reg(&c, UNW_REG_IP, INTERRUPTED + 4) == 0);
    assert(get(&c, UNW_REG_IP) == INTERRUPTED + 4 && s.frame[SC_WORD] == INTERRUPTED + 4);
    assert(s.frame[SC_WORD + 2] == 0x1010);
    s.hidden = STACK + (SC_WORD + 1 + 22) * 8;
    assert(unw_resume(&c) == -UNW_ENOINFO && s.resumes == 0 && s.regs[1] == CALLER);
    s.hidden = 0;
    s.reject = 3;
    assert(unw_resume(&c) == -UNW_EREADONLYREG && s.resumes == 0);
    s.reject = 0;
    assert(unw_resume(&c) == 0 && s.resumes == 1);
    assert(s.regs[UNW_LOONGARCH64_PC] == INTERRUPTED + 4 && s.regs[1] == 0x1010);

    /* unw_create_addr_space(3): a slot across two words is written as aligned words. */
    unsigned char *bytes = (unsigned char *)s.frame;
    memmove(bytes + 4, bytes, sizeof(s.frame) - 4);
    s.regs[3] = STACK + 4;
    s.regs[UNW_LOONGARCH64_PC] = CODE;
    assert(unw_init_remote(&c, as, &s) == 0 && unw_step(&c) == 1);
    assert(get(&c, 22) == 0x1000 + 22 * 16);
    assert(unw_set_reg(&c, 22, UINT64_C(0x1122334455667788)) == 0);
    assert(get(&c, 21) == 0x1000 + 21 * 16 && get(&c, 23) == 0x1000 + 23 * 16);
    assert(get(&c, 22) == UINT64_C(0x1122334455667788));
    unw_destroy_addr_space(as);
}

int main(int argc, char **argv)
{
    const int pinned = argc == 2 && strcmp(argv[1], "--pinned") == 0;
    unw_accessors_t accessors = {.access_reg = reg, .access_mem = mem, .find_proc_info = find,
                                 .put_unwind_info = put, .get_dyn_info_list_addr = no_dyn_list};
    accessors.resume = resume;
    check_remote_dynamic(pinned, 0, 4, 0); /* remote-dyn-cursor-proc-info */
    check_resume_zero_ip(pinned);
    if (!pinned) {
        check_remote_access(UNW_LOONGARCH64_R22);
        check_remote_resume(UNW_LOONGARCH64_PC);
    }
    if (!pinned)
        check_signal();
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);
    assert(as);
    struct capture capture = {.regs = {[1] = 0xdead, [3] = STACK, [23] = 0x5353,
                                       [UNW_LOONGARCH64_PC] = STOP},
                              .stack = {0x2222, CALLER}, .cfi = eh_frame};
    unw_cursor_t c;
    assert(unw_init_remote(&c, as, &capture) == 0);
    assert(get(&c, UNW_REG_IP) == STOP && get(&c, UNW_LOONGARCH64_PC) == STOP);
    assert(get(&c, UNW_REG_SP) == STACK);
    assert(unw_set_reg(&c, UNW_REG_SP, 0) == -UNW_EREADONLYREG);
    assert(!unw_is_fpreg(32));
    unw_fpreg_t fp = 1.25L;
    assert(unw_set_fpreg(&c, 32, fp) == -UNW_EBADREG);
    assert(unw_get_fpreg(&c, 32, &fp) == -UNW_EBADREG);
    assert(strcmp(unw_regname(4), "a0(v0)") == 0);
    assert(strcmp(unw_regname(32), "pc") == 0);
    assert(strcmp(unw_regname(UNW_LOONGARCH64_PC), "???") == 0);
    if (!pinned) { /* regname-negative */
        assert(strcmp(unw_regname(-1), "???") == 0);
        assert(strcmp(unw_regname(INT32_MIN), "???") == 0);
    }
    assert(unw_set_reg(&c, 4, 0x4567) == 0 && get(&c, 4) == 0x4567);
    assert(capture.regs[4] == 0);
    unw_proc_info_t pi;
    assert(unw_get_proc_info(&c, &pi) == 0 && pi.start_ip == CODE && pi.end_ip == CALLER);
    assert(unw_step(&c) == 1 && capture.lookups);
    assert(get(&c, UNW_REG_IP) == CALLER && get(&c, UNW_REG_SP) == STACK + 32);
    assert(get(&c, 22) == 0x2222 && get(&c, 23) == 0x5353);

    /* The pin reads the displacement as an absolute PC. Only a
       matching index lets us decode and step from the relative range. */
    struct capture relative = capture;
    relative.cfi = relative_frame;
    unw_flush_cache(as, 0, 0);
    for (int last = 0; last <= 1; ++last) {
        unw_word_t ip = last ? CALLER - 1 : CODE;
        int rc = find(as, ip, &pi, 0, &relative);
        if (pinned)
            assert(rc == -UNW_ENOINFO);
        else
            assert(rc == 0 && pi.start_ip == CODE && pi.end_ip == CALLER);
    }
    if (!pinned) {
        unw_cursor_t moved;
        assert(unw_init_remote(&moved, as, &relative) == 0);
        assert(unw_step(&moved) == 1);
        assert(get(&moved, UNW_REG_IP) == CALLER && get(&moved, UNW_REG_SP) == STACK + 32);
        assert(get(&moved, 22) == 0x2222);
    }
    unw_flush_cache(as, 0, 0);
    if (!pinned)
        check_ip(&c, &capture);
    capture.regs[UNW_LOONGARCH64_PC] = CALLER + 32;
    assert(unw_init_remote(&c, as, &capture) == 0);
    assert(unw_get_proc_info(&c, &pi) == 0);
    assert(pi.start_ip == CALLER + 32 && pi.end_ip == CALLER + 36);
    assert(unw_step(&c) == 0);
    /* The dynamic loader has leaf rows which recover the same PC and SP
       at the bottom of a walk. unw_step(3) returns zero at the last frame. */
    capture.cfi = leaf_frame;
    unw_flush_cache(as, 0, 0);
    capture.regs[UNW_LOONGARCH64_PC] = STOP;
    capture.regs[UNW_LOONGARCH64_R1] = STOP;
    assert(unw_init_remote(&c, as, &capture) == 0);
    unw_cursor_t copy = c;
    assert(unw_reg_states_iterate(&c, apply_row, &copy) == -UNW_EBADFRAME);
    assert(unw_step(&c) == 0);
    assert(get(&c, UNW_REG_IP) == STOP && get(&c, UNW_REG_SP) == STACK);
    /* The ordinary row spills r1 outside the captured stack. Explicit row
       application reports the read error. A walk ends at this frame. */
    capture.cfi = eh_frame;
    unw_flush_cache(as, 0, 0);
    capture.regs[UNW_LOONGARCH64_R3] = STACK + sizeof(capture.stack);
    assert(unw_init_remote(&c, as, &capture) == 0);
    copy = c;
    assert(unw_reg_states_iterate(&c, apply_row, &copy) == -UNW_EINVAL);
    assert(unw_step(&c) == 0);

    capture.cfi = NULL;
    unw_flush_cache(as, 0, 0);
    assert(unw_init_remote(&c, as, &capture) == 0);
    assert(unw_step(&c) == -UNW_ESTOPUNWIND);
    unw_destroy_addr_space(as);

    /* Without CFI, a get_proc_name start lets unw_step(3) follow the
       prologue: the caller's SP is 16 bytes up and ra and fp come from
       their saves. */
    accessors.get_proc_name = proc_name;
    accessors.get_elf_filename = elf_filename;
    as = unw_create_addr_space(&accessors, 0);
    assert(as);
    capture.cfi = eh_frame;
    /* Caller PC equals CALLER, the exclusive end of [CODE, CALLER). */
    capture.regs[UNW_LOONGARCH64_R3] = STACK;
    capture.regs[UNW_LOONGARCH64_PC] = CODE;
    unw_word_t off = 99;
    char name[32];
    assert(unw_init_remote(&c, as, &capture) == 0);
    assert(unw_get_proc_name(&c, name, sizeof(name), &off) == 0);
    assert(strcmp(name, "code") == 0 && off == 0);
    assert(unw_get_elf_filename(&c, name, sizeof(name), &off) == 0);
    assert(strcmp(name, "/guest/code") == 0 && off == 0);
    capture.regs[UNW_LOONGARCH64_PC] = STOP;
    assert(unw_init_remote(&c, as, &capture) == 0);
    assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
    if (!pinned) {
        assert(unw_get_proc_name(&c, name, sizeof(name), &off) == 0);
        assert(strcmp(name, "code") == 0 && off == CALLER - CODE);
        assert(unw_get_elf_filename(&c, name, sizeof(name), &off) == 0);
        assert(strcmp(name, "/guest/code") == 0 && off == CALLER - CODE);
        off = 99;
        assert(unw_get_proc_name(&c, name, 3, &off) == -UNW_ENOMEM);
        assert(off == CALLER - 1 - CODE);
        off = 99;
        assert(unw_get_elf_filename(&c, name, 3, &off) == -UNW_ENOMEM);
        assert(off == CALLER - 1 - CODE);
    }
    capture.regs[UNW_LOONGARCH64_PC] = NOCFI + sizeof(nocfi_code);
    assert(unw_init_remote(&c, as, &capture) == 0);
    /* loongarch64-prologue-scan: the pin ends a frame without CFI. */
    if (!pinned) {
        unw_save_loc_t loc;
        assert(unw_step(&c) == 1);
        assert(get(&c, UNW_REG_IP) == CALLER && get(&c, UNW_REG_SP) == STACK + 16);
        assert(get(&c, 22) == 0x2222 && get(&c, 23) == 0x5353);
        assert(unw_get_save_loc(&c, 22, &loc) == 0 && loc.type == UNW_SLT_MEMORY);
        assert(loc.u.addr == STACK);
        check_ip(&c, &capture);
    }
    /* Without a start the walk ends at a frame without CFI, as before. */
    accessors.get_proc_name = NULL;
    unw_destroy_addr_space(as);
    as = unw_create_addr_space(&accessors, 0);
    assert(as);
    assert(unw_init_remote(&c, as, &capture) == 0);
    assert(unw_step(&c) == 0);
    assert(get(&c, UNW_REG_IP) == NOCFI + sizeof(nocfi_code) && get(&c, UNW_REG_SP) == STACK);
    unw_destroy_addr_space(as);
    /* Deviation fallback-stop-unwind: a stop from get_proc_name ends the
       walk with the accessor's error. The pin returns 0. */
    accessors.get_proc_name = stop_proc_name;
    as = unw_create_addr_space(&accessors, 0);
    assert(as);
    assert(unw_init_remote(&c, as, &capture) == 0);
    if (!pinned)
        assert(unw_step(&c) == -UNW_ESTOPUNWIND);
    /* null-call-recovery: initial PC 0 recovers r1 once and stops at 0. */
    if (!pinned) {
        capture.regs[UNW_LOONGARCH64_PC] = 0;
        capture.regs[UNW_LOONGARCH64_R1] = CALLER;
        capture.regs[UNW_LOONGARCH64_R3] = STACK;
        assert(unw_init_remote(&c, as, &capture) == 0);
        assert(unw_step(&c) == 1 && get(&c, UNW_REG_IP) == CALLER);
        assert(get(&c, UNW_REG_SP) == STACK);
        capture.regs[UNW_LOONGARCH64_R1] = 0;
        assert(unw_init_remote(&c, as, &capture) == 0);
        assert(unw_step(&c) == 0 && unw_step(&c) == 0);
    }
    unw_destroy_addr_space(as);
    return 0;
}
