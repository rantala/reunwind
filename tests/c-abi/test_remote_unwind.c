/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* End-to-end remote x86_64 unwinding test driving the generic libunwind-x86_64.so.11 the
 * same way Linux perf does (unw_create_addr_space + _Ux86_64_dwarf_search_unwind_table +
 * unw_init_remote + unw_step + unw_get_reg + unw_is_signal_frame), including:
 *   1. Multi-frame call chain crossing into libc's bsearch() and back (like perf dwarf-unwind),
 *      also with a short count, reversed entries and uniformly shifted keys
 *      (`eh-frame-hdr-scan-fallback`).
 *   2. Hand-crafted DWARF expression (DW_CFA_expression) and out-of-range DW_CFA_register
 *      via upstream x64-test-dwarf-expressions.S.
 *   3. Global RS cache hit path and unw_flush_cache(). The address space is created on a
 *      64 KiB pthread stack, smaller than the embedded register-state cache, and then used
 *      on the main thread.
 *   4. unw_set_cache_size (`fixed-rs-cache-capacity`): size 0, combined error precedence and
 *      -UNW_ENOMEM for 129 and SIZE_MAX. Controlled cache keys and find_proc_info counts
 *      show that a smaller capacity is preserved.
 *   5. AVX-512 register saves in a 50-rule row on an alternate stack.
 *      PIE DW_OP_addr relocation before dereference and after copying a row.
 *      Reject composite RIP locations and instructions after DW_OP_stack_value.
 *      Reject a CFI advance past the FDE before delivering a row.
 *      Relocate a raw .debug_frame with four-byte CIE addresses on a 64-bit host.
 *      Providers that omit the procedure start retain the decoded FDE range.
 *      DWARF expression lifetime under all three cache policies. The provider overwrites the
 *      FDE in put_unwind_info. unw_step, and unw_apply_reg_state on a fresh cursor with an
 *      unaligned copy of the callback data, must recover the original caller PC. A second
 *      expression uses DW_OP_deref to read a target stack word changed after the copy. A
 *      simulated perf short read clears the output word and returns 1: applying the row
 *      fails without changing the IP, and retrying the same saved row succeeds.
 *   5b. Repeat unw_get_proc_info on the same remote cursor after changing the provider's
 *       LSDA from 0x1000 to 0x2000 under UNW_CACHE_NONE and across unw_flush_cache().
 *   6. Cursor copies taken before and after a step whose CFI undefines RAX, RDX and RBX.
 *      Exception-argument overrides stay private through repeated writes until unw_resume,
 *      and the unavailable ordinary register rejects both writes.
 *   7. A find_proc_info provider returning 1 is rejected by both the step lookup and
 *      unw_reg_states_iterate, leaving the cursor unchanged. A failed saved-RA read leaves
 *      the cursor unchanged and a retry succeeds. A perf short read of the saved RA, or
 *      perf's -EINVAL for an address in no mapping, ends the walk instead of failing it.
 *   8. A JIT table supplied through get_dyn_info_list_addr while find_proc_info returns
 *      -UNW_ENOINFO: all three cache policies, a flush from inside the callback,
 *      cancellation, a generation change during lookup, an unreadable entry, single- and
 *      multi-node cycles, and a step through the oldest of 4,097 registrations.
 *   9. Remote JIT names with no static get_proc_name callback, by cursor and by IP, for both
 *      UNW_INFO_FORMAT_DYNAMIC and remote-table entries (`remote-dyn-names`). Metadata-only
 *      DYNAMIC queries by IP and cursor preserve range, GP, handler and flags
 *      (`remote-dyn-cursor-proc-info`). Covers both list versions at odd generations,
 *      cancellation with or without a generation change during a table, CFI or name read,
 *      one-byte and prefix truncation, and unreadable names. A table entry's name wins
 *      over a static callback, which still serves uncovered ranges. A truncated name
 *      keeps the caller's offset, or the IP's (`x86-64-truncated-proc-name-offset`).
 *  10. Signal frames without trampoline CFI. A copy of the trampoline cursor steps and checks
 *      all 17 register values and save addresses against the kernel's ucontext_t. A context
 *      repeating both RIP and RSP fails on the first step, while a changed RSP permits
 *      progress (`x86-64-signal-no-progress`). A fresh or interrupted zero RIP is a null call
 *      with a caller, unlike a completed walk (`null-call-recovery`), and each
 *      instruction of the trampoline is recognized (`x86-64-restorer-syscall`).
 *  11. An S-augmented CIE uses RBP as its frame base while the RSP accessor fails. The
 *      recovered locations remain visible after unw_get_proc_info, and the next step retains
 *      a spill and drops a register marked undefined (`x86-64-scratch-saves`).
 *  12. RBP frame-pointer fallback when no CFI is available.
 *  13. Zeroed ordinary return-address slot with CFI (mirroring x86-64 CET shstk_ra) stops
 *      cleanly without fabricating a caller from RBP.
 *  14. Vsyscall, lazy PLT and mold PLT entries (x86-64-mold-plt): zero and unreadable
 *      return addresses, stack pointer overflow and a return PC on a function boundary. Lookup
 *      uses the preceding byte while the cursor reports the actual PC. A vsyscall frame steps
 *      to the return address at the top of the stack (`vsyscall-step-updates-ip`). PLT
 *      classification is compared with stepping, and repeated pops report the final RBX
 *      save (`x86-64-last-pop`). A signal interrupting a mold stub returns through the PLT
 *      to the caller's CFI. PLT0 and unconfirmed jumps leave the frame-pointer walk
 *      intact. Stopped queries at every supported mold .plt and .plt.got instruction
 *      return zero and can retry without losing the frame.
 *  15. FP register requests are rejected before either accessor is invoked.
 *  16. Rejected and repeated IP writes to the live RIP register and a stack return word,
 *      checking both the cursor and the backing storage after each attempt, including the
 *      stack slot after a failed indirect call (`x86-rejected-ip-write`). SP and CFA writes
 *      fail before and after a step (`x86-64-readonly-rsp`). A frame-pointer step reports
 *      the frame record as the save slot of RBP and writes through it.
 *  17. Rejected writes to the IP, SP and a preserved register, and an unreadable saved
 *      register, each abort unw_resume; the resume callback runs only after successful
 *      installation (`x86-resume-write-error`).
 *  18. An explicit stop from each accessor call of a step without CFI is returned and
 *      leaves the cursor unchanged, and every memory access is an aligned word
 *      (`fallback-stop-unwind`).
 *  19. dlopen("libunwind-x86_64.so.11") pulls in libunwind.so.11 via DT_NEEDED. The
 *      local-only _ULx86_64_get_save_loc export receives a generic remote cursor while both
 *      libraries are loaded, and its R12 location must remain a register.
 */

#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <elf.h>
#include <libunwind-x86_64.h>
#include <link.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "asan.h"
#include "x86_64_context.h"
#include "x86_64_mold_plt.h"

#ifdef __FreeBSD__
/* getcontext(2) is a system call. Its context is inside libsys's stub, whose frame is gone
   when the call returns. */
#define capture_context unw_getcontext
#else
#define capture_context getcontext
#endif

extern int UNW_OBJ(dwarf_search_unwind_table)(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_dyn_info_t *di,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg
);

/* From the libunwind submodule's tests/x64-test-dwarf-expressions.S. */
extern int64_t DW_CFA_expression_testcase(int64_t regnum, int64_t height);
extern int64_t DW_CFA_register_testcase(int64_t regnum, int64_t height);

/* ---- Minimal .eh_frame_hdr lookup via dl_iterate_phdr (mirrors perf's find_proc_info) ---- */

struct eh_hdr_lookup {
    uint64_t ip;
    int found;
    uint64_t start_ip;
    uint64_t end_ip;
    uint64_t segbase;
    uint64_t table_data;
    uint64_t fde_count;
};

static int read_pe_val(const uint8_t **p, uint8_t enc, uint64_t *out) {
    if (enc == 0xff) {
        *out = 0;
        return 0;
    }
    uint64_t base = ((enc & 0x70) == 0x10) ? (uint64_t)(uintptr_t)(*p) : 0;
    switch (enc & 0x0f) {
    case 0x00: {
        uint64_t v;
        memcpy(&v, *p, 8);
        *p += 8;
        *out = base + v;
        return 0;
    }
    case 0x03: {
        uint32_t v;
        memcpy(&v, *p, 4);
        *p += 4;
        *out = base + v;
        return 0;
    }
    case 0x0b: {
        int32_t v;
        memcpy(&v, *p, 4);
        *p += 4;
        *out = base + (uint64_t)(int64_t)v;
        return 0;
    }
    case 0x04: {
        uint64_t v;
        memcpy(&v, *p, 8);
        *p += 8;
        *out = base + v;
        return 0;
    }
    case 0x0c: {
        int64_t v;
        memcpy(&v, *p, 8);
        *p += 8;
        *out = base + (uint64_t)v;
        return 0;
    }
    default:
        return -1;
    }
}

static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct eh_hdr_lookup *lk = (struct eh_hdr_lookup *)data;
    int ip_in_obj = 0;
    uint64_t seg_start = UINT64_MAX;
    uint64_t seg_end = 0;
    const Elf64_Phdr *eh_phdr = NULL;

    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *p = &info->dlpi_phdr[i];
        if (p->p_type == PT_LOAD) {
            uint64_t lo = (uint64_t)info->dlpi_addr + p->p_vaddr;
            uint64_t hi = lo + p->p_memsz;
            if (lo < seg_start)
                seg_start = lo;
            if (hi > seg_end)
                seg_end = hi;
            if (lk->ip >= lo && lk->ip < hi)
                ip_in_obj = 1;
        } else if (p->p_type == PT_GNU_EH_FRAME) {
            eh_phdr = p;
        }
    }

    if (!ip_in_obj || !eh_phdr)
        return 0;

    uint64_t eh_hdr_addr = (uint64_t)info->dlpi_addr + eh_phdr->p_vaddr;
    const uint8_t *hdr = (const uint8_t *)(uintptr_t)eh_hdr_addr;
    if (hdr[0] != 1)
        return 0;

    uint8_t eh_frame_ptr_enc = hdr[1];
    uint8_t fde_count_enc = hdr[2];
    uint8_t table_enc = hdr[3];
    if (table_enc != 0x3b) /* DW_EH_PE_datarel | DW_EH_PE_sdata4 */
        return 0;

    const uint8_t *cur = hdr + 4;
    uint64_t eh_frame_ptr = 0;
    uint64_t fde_count = 0;
    if (read_pe_val(&cur, eh_frame_ptr_enc, &eh_frame_ptr) != 0)
        return 0;
    if (read_pe_val(&cur, fde_count_enc, &fde_count) != 0)
        return 0;

    lk->found = 1;
    lk->start_ip = seg_start;
    lk->end_ip = seg_end;
    lk->segbase = eh_hdr_addr;
    lk->table_data = (uint64_t)(uintptr_t)cur;
    lk->fde_count = fde_count;
    return 1;
}

/* ---- Remote accessors over a captured ucontext_t snapshot ---- */

struct remote_ctx {
    ucontext_t uc;
    unw_word_t unreadable_addr;
    /* Clear the unreadable word and return 1, as perf does outside the sample. */
    bool short_read;
    unw_word_t *writable_slot;
    unw_word_t stop_at_lookup;
    bool force_no_cfi;
    bool denied_cfi;
    bool deny_rsp;
    bool denied_rsp;
    int find_result; /* unless 0, find_proc_info returns it and fills nothing */
    int reject_reg;
    int reject_read_reg;
    int resumed;
    /* Refuse the stop_call'th accessor call, counting from one. */
    unsigned calls;
    unsigned stop_call;
    bool require_aligned;
    /* get_proc_name reports this start when it is set. */
    unw_word_t proc_start;
};

static bool stop_requested(struct remote_ctx *ctx) {
    return ++ctx->calls == ctx->stop_call;
}

/* eh-frame-hdr-scan-fallback: short count, reversed pairs or stale keys. */
static enum { INTACT, SHORT, REVERSED, SHIFTED } index_damage;
static struct eh_hdr_lookup damaged_index;

static int remote_find_proc_info(
    unw_addr_space_t as,
    unw_word_t ip,
    unw_proc_info_t *pi,
    int need_unwind_info,
    void *arg
) {
    struct remote_ctx *ctx = arg;
    if (ctx->find_result)
        return ctx->find_result;
    if (ctx->stop_at_lookup) {
        assert(ip == ctx->stop_at_lookup);
        return -UNW_ESTOPUNWIND;
    }
    if (ctx->force_no_cfi) {
        ctx->denied_cfi = true;
        return -UNW_ENOINFO;
    }
    struct eh_hdr_lookup lk;
    memset(&lk, 0, sizeof(lk));
    lk.ip = ip;
    dl_iterate_phdr(phdr_cb, &lk);
    if (!lk.found)
        return -UNW_ENOINFO;

    unw_dyn_info_t di;
    memset(&di, 0, sizeof(di));
    di.format = UNW_INFO_FORMAT_REMOTE_TABLE;
    di.start_ip = lk.start_ip;
    di.end_ip = lk.end_ip;
    di.u.rti.segbase = lk.segbase;
    di.u.rti.table_data = lk.table_data;
    di.u.rti.table_len = index_damage == SHORT ? 1 : lk.fde_count;
    damaged_index = lk;

    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need_unwind_info, arg);
}

static void remote_put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg) {
    (void)as;
    (void)pi;
    (void)arg;
}

static int remote_get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *dilap, void *arg) {
    (void)as;
    (void)dilap;
    (void)arg;
    return -UNW_ENOINFO;
}

static int remote_access_mem(
    unw_addr_space_t as,
    unw_word_t addr,
    unw_word_t *valp,
    int write,
    void *arg
) {
    (void)as;
    struct remote_ctx *ctx = arg;
    if (stop_requested(ctx))
        return -UNW_ESTOPUNWIND;
    assert(!ctx->require_aligned || addr % sizeof(*valp) == 0);
    if (write && ctx->writable_slot && addr == (uintptr_t)ctx->writable_slot) {
        *ctx->writable_slot = *valp;
        return 0;
    }
    if (ctx->short_read && addr == ctx->unreadable_addr) {
        *valp = 0;
        return 1;
    }
    if (write || addr < 0x1000 || addr == ctx->unreadable_addr)
        return -UNW_EINVAL;
    if (index_damage == REVERSED && addr + 8 > damaged_index.table_data &&
        addr < damaged_index.table_data + 8 * damaged_index.fde_count) {
        /* LSB Core 5.0 §10.6.2: four-byte words, two for each entry. */
        for (unsigned half = 0; half < 2; ++half) {
            uint64_t at = addr + 4 * half - damaged_index.table_data;
            if (at / 8 < damaged_index.fde_count)
                at = 8 * (damaged_index.fde_count - 1 - at / 8) + at % 8;
            memcpy((char *)valp + 4 * half, (const char *)(uintptr_t)damaged_index.table_data + at,
                   4);
        }
        return 0;
    }
    memcpy(valp, (const void *)(uintptr_t)addr, sizeof(*valp));
    if (index_damage == SHIFTED) {
        /* LSB Core 5.0 §10.6.2. Move only the key of each pair.
           The callbacks may read aligned words that straddle two pairs. */
        for (unsigned half = 0; half < 2; ++half) {
            uint64_t at = addr + 4 * half - damaged_index.table_data;
            if (at % 8 == 0 && at / 8 < damaged_index.fde_count) {
                uint32_t key;
                memcpy(&key, (char *)valp + 4 * half, sizeof(key));
                key -= 0x490;
                memcpy((char *)valp + 4 * half, &key, sizeof(key));
            }
        }
    }
    return 0;
}

/* AMD64 psABI §3.6.2 register numbers mapped to Linux sys/ucontext.h. */
static const int greg_index[] = {
    REG_RAX, REG_RDX, REG_RCX, REG_RBX, REG_RSI, REG_RDI, REG_RBP, REG_RSP,
    REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15,
    REG_RIP,
};

static int remote_access_reg(
    unw_addr_space_t as,
    unw_regnum_t regnum,
    unw_word_t *valp,
    int write,
    void *arg
) {
    (void)as;
    struct remote_ctx *ctx = arg;
    if (stop_requested(ctx))
        return -UNW_ESTOPUNWIND;
    if (regnum < 0 || regnum > UNW_X86_64_RIP)
        return -UNW_EBADREG;
    if (!write && regnum == UNW_REG_SP && ctx->deny_rsp) {
        ctx->denied_rsp = true;
        return -UNW_EBADREG;
    }
    if (write) {
        if (regnum == ctx->reject_reg)
            return -UNW_EREADONLYREG;
        CONTEXT_REGS(&ctx->uc)[greg_index[regnum]] = *valp;
    } else {
        if (ctx->reject_read_reg > 0 && regnum == ctx->reject_read_reg)
            return -UNW_EBADREG;
        *valp = (unw_word_t)CONTEXT_REGS(&ctx->uc)[greg_index[regnum]];
    }
    return 0;
}

static unsigned fp_calls;

static int remote_access_fpreg(unw_addr_space_t as, unw_regnum_t regnum, unw_fpreg_t *valp,
                               int write, void *arg) {
    (void)as;
    (void)regnum;
    (void)valp;
    (void)write;
    (void)arg;
    ++fp_calls;
    return 0;
}

static int remote_resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg) {
    (void)as;
    struct remote_ctx *ctx = arg;
    unw_word_t ip, sp;
    assert(unw_get_reg(cursor, UNW_REG_IP, &ip) == 0);
    assert(unw_get_reg(cursor, UNW_REG_SP, &sp) == 0);
    assert(ip == (unw_word_t)CONTEXT_REGS(&ctx->uc)[REG_RIP]);
    assert(sp == (unw_word_t)CONTEXT_REGS(&ctx->uc)[REG_RSP]);
    ++ctx->resumed;
    return -UNW_ESTOPUNWIND;
}

static int remote_get_proc_name(
    unw_addr_space_t as,
    unw_word_t ip,
    char *buf,
    size_t len,
    unw_word_t *offp,
    void *arg
) {
    (void)as;
    struct remote_ctx *ctx = arg;
    if (stop_requested(ctx))
        return -UNW_ESTOPUNWIND;
    if (!ctx->proc_start || len < 2)
        return -UNW_ENOINFO;
    memcpy(buf, "f", 2);
    *offp = ip - ctx->proc_start;
    return 0;
}

static unw_accessors_t g_acc = {
    .find_proc_info = remote_find_proc_info,
    .put_unwind_info = remote_put_unwind_info,
    .get_dyn_info_list_addr = remote_get_dyn_info_list_addr,
    .access_mem = remote_access_mem,
    .access_reg = remote_access_reg,
    .access_fpreg = remote_access_fpreg,
    .resume = remote_resume,
    .get_proc_name = remote_get_proc_name,
};

static unw_addr_space_t g_as = NULL;

/* ---- Callbacks required by x64-test-dwarf-expressions.S ---- */

int64_t recover_register(int64_t regnum, int64_t height) {
    struct remote_ctx ctx = {0};
    assert(capture_context(&ctx.uc) == 0);

    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);

    for (int64_t i = 0; i < height; ++i) {
        int rc = unw_step(&cursor);
        assert(rc > 0);
        unw_word_t pc = 0;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &pc) == 0);
        assert(pc != 0);
    }

    unw_word_t val = 0;
    assert(unw_get_reg(&cursor, (unw_regnum_t)regnum, &val) == 0);
    return (int64_t)val;
}

int64_t register_is_recoverable(int64_t regnum, int64_t height) {
    struct remote_ctx ctx = {0};
    assert(capture_context(&ctx.uc) == 0);

    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);

    for (int64_t i = 0; i < height; ++i) {
        int rc = unw_step(&cursor);
        assert(rc > 0);
    }

    unw_word_t val = 0;
    return unw_get_reg(&cursor, (unw_regnum_t)regnum, &val) == 0;
}

/* ---- Perf-style multi-frame backtrace across libc's bsearch() ---- */

static int found_compare = 0;
static int found_krava_3 = 0;
static int found_krava_2 = 0;
static int found_krava_1 = 0;
static int found_main = 0;

__attribute__((noinline))
static void unwind_current_stack_remote(void) {
    struct remote_ctx ctx = {0};
    assert(capture_context(&ctx.uc) == 0);

    /* Run twice to exercise both cache miss and RS cache hit paths, then flush. */
    for (int pass = 0; pass < 2; ++pass) {
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);

        int frames = 0;
        int rc;
        while ((rc = unw_step(&cursor)) > 0) {
            unw_word_t ip = 0;
            assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
            if (unw_is_signal_frame(&cursor) <= 0)
                --ip;

            Dl_info dli;
            if (dladdr((void *)(uintptr_t)ip, &dli) && dli.dli_sname) {
                if (strcmp(dli.dli_sname, "test_compare") == 0)
                    found_compare = 1;
                else if (strcmp(dli.dli_sname, "krava_3") == 0)
                    found_krava_3 = 1;
                else if (strcmp(dli.dli_sname, "krava_2") == 0)
                    found_krava_2 = 1;
                else if (strcmp(dli.dli_sname, "krava_1") == 0)
                    found_krava_1 = 1;
                else if (strcmp(dli.dli_sname, "main") == 0)
                    found_main = 1;
            }
            frames++;
            assert(frames < 64);
        }
        assert(rc == 0);
        assert(frames >= 5);
    }
    unw_flush_cache(g_as, 0, 0);
}

__attribute__((noinline))
int test_compare(const void *a, const void *b) {
    (void)a;
    (void)b;
    unwind_current_stack_remote();
    __asm__ __volatile__("" ::: "memory");
    return 0;
}

__attribute__((noinline))
int krava_3(void) {
    int key = 42;
    int arr[4] = { 1, 2, 42, 99 };
    void *res = bsearch(&key, arr, 4, sizeof(int), test_compare);
    __asm__ __volatile__("" ::: "memory");
    return res != NULL;
}

__attribute__((noinline))
int krava_2(void) {
    int r = krava_3();
    __asm__ __volatile__("" ::: "memory");
    return r + 1;
}

__attribute__((noinline))
int krava_1(void) {
    int r = krava_2();
    __asm__ __volatile__("" ::: "memory");
    return r + 1;
}

/* ---- Signal-frame unwinding test (SIGUSR1 -> __restore_rt -> caller) ---- */

static volatile int g_sig_saw_trampoline = 0;
static volatile int g_sig_saw_sender = 0;
static volatile int g_sig_longest_run = 0;

/* x86-64-scratch-saves: GNU as .cfi_signal_frame, DWARF 5 §6.4.2.
   The signal row uses RBP for its CFA. Failure to read the old RSP
   prevents sigreturn but leaves the recovered locations usable. */
extern const char signal_row[], ordinary_row[];
__asm__(".text\n"
        "signal_row:\n"
        ".cfi_startproc\n"
        ".cfi_signal_frame\n"
        ".cfi_def_cfa %rbp, 8\n"
        ".cfi_offset %rdi, -16\n"
        "nop\n ret\n"
        ".cfi_endproc\n"
        "ordinary_row:\n"
        ".cfi_startproc\n"
        ".cfi_undefined %r8\n"
        "nop\n ret\n"
        ".cfi_endproc\n");

static void check_signal_locations(void) {
    unw_word_t stack[] = {0x2468, (uintptr_t)(ordinary_row + 1), 0x2244};
    struct remote_ctx ctx = {0};
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)(signal_row + 1);
    CONTEXT_REGS(&ctx.uc)[REG_RBP] = (uintptr_t)&stack[1];
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)stack;
    unw_cursor_t c;
    assert(unw_init_remote(&c, g_as, &ctx) == 0);
    ctx.deny_rsp = true;
    assert(unw_step(&c) == 1 && ctx.denied_rsp);
    unw_proc_info_t pi;
    assert(unw_get_proc_info(&c, &pi) == 0);
    unw_save_loc_t loc;
    assert(unw_get_save_loc(&c, UNW_X86_64_R8, &loc) == 0);
    assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_X86_64_R8);
    assert(unw_get_save_loc(&c, UNW_X86_64_RDI, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)stack);
    assert(unw_step(&c) == 1);
    assert(unw_get_save_loc(&c, UNW_X86_64_R8, &loc) == 0 && loc.type == UNW_SLT_NONE);
    assert(unw_get_save_loc(&c, UNW_X86_64_RDI, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)stack);
}

/* The signal frame at the trampoline's stack pointer. */
struct signal_frame {
#ifdef __FreeBSD__
    /* struct sigframe in <machine/sigframe.h>. */
    unw_word_t first, padding;
    ucontext_t uc;
#else
    union {
        unw_word_t first;
        ucontext_t uc;
    };
#endif
};

/* The trampoline without CFI, and the offsets of its instructions. */
#ifdef __FreeBSD__
/* sys/amd64/amd64/sigtramp.S: lea 16(%rsp),%rdi; push $0; mov $417,%rax; syscall. */
#define TRAMPOLINE 0x48, 0x8d, 0x7c, 0x24, 0x10, 0x6a, 0, 0x48, 0xc7, 0xc0, 0xa1, 0x01, 0, 0, 0x0f, 5
#define TRAMPOLINE_INSNS {0, 5, 7, 14}
/* The stack pointer moves at this offset. */
#define TRAMPOLINE_PUSHED 7
#else
/* rt_sigreturn(2): mov $15,%rax; syscall. */
#define TRAMPOLINE 0x48, 0xc7, 0xc0, 15, 0, 0, 0, 0x0f, 5
#define TRAMPOLINE_INSNS {0, 7, 9}
#define TRAMPOLINE_PUSHED 16
#endif

/* x86-64-signal-no-progress: a corrupt ucontext points back to the same
 * trampoline and stack slot. The pinned reference stops with 0. */
static void check_signal_progress(unw_word_t ip) {
    struct remote_ctx ctx = {.force_no_cfi = true};
    struct signal_frame saved = {0};
    const unw_word_t sp = (uintptr_t)&saved;
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = ip;
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = sp;
    CONTEXT_REGS(&saved.uc)[REG_RIP] = ip;
    CONTEXT_REGS(&saved.uc)[REG_RSP] = sp;
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) == -UNW_EBADFRAME);
    assert(ctx.denied_cfi);

    /* A nested signal can return to the same instruction on another stack. */
    CONTEXT_REGS(&saved.uc)[REG_RSP] = sp + sizeof(saved);
    assert(unw_step(&cursor) == 1);
    unw_word_t value;
    assert(unw_get_reg(&cursor, UNW_REG_SP, &value) == 0 && value == sp + sizeof(saved));

    /* null-call-recovery: the caller is at the top of the interrupted stack. The pinned
     * fallback stops at the zero RIP. */
    saved.first = ip;
    CONTEXT_REGS(&saved.uc)[REG_RIP] = 0;
    CONTEXT_REGS(&saved.uc)[REG_RSP] = sp;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &value) == 0 && value == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &value) == 0 && value == ip);

    /* Without a return address the walk ends, and stays ended. */
    saved.first = 0;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_step(&cursor) == 0);
    saved.first = ip;
    assert(unw_step(&cursor) == 0);

    CONTEXT_REGS(&ctx.uc)[REG_RIP] = 0;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &value) == 0 && value == ip);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &value) == 0 && value == sp + sizeof(value));
}

/* x86-64-restorer-syscall. */
static void check_restorer_boundaries(void) {
    _Alignas(unw_word_t) uint8_t code_buf[32] = {[sizeof(unw_word_t)] = TRAMPOLINE};
    uint8_t *code = code_buf + sizeof(unw_word_t);
    static const int insns[] = TRAMPOLINE_INSNS;
    const int count = sizeof(insns) / sizeof(*insns);
    struct remote_ctx ctx = {.force_no_cfi = true};
    struct {
        unw_word_t pushed[2]; /* ucontext_t may be 16-byte aligned. */
        struct signal_frame frame;
    } stack = {0};
    CONTEXT_REGS(&stack.frame.uc)[REG_RIP] = 0x1234;
    CONTEXT_REGS(&stack.frame.uc)[REG_RSP] = 0x5678;
#ifndef __FreeBSD__
    CONTEXT_REGS(&stack.frame.uc)[REG_CSGSFS] = 0x33;
#endif
    for (int i = 0, next = 0; i <= insns[count - 1] + 2; ++i) {
        unw_cursor_t c;
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)&code[i];
        CONTEXT_REGS(&ctx.uc)[REG_RSP] =
            i < TRAMPOLINE_PUSHED ? (uintptr_t)&stack.frame : (uintptr_t)&stack.pushed[1];
        assert(unw_init_remote(&c, g_as, &ctx) == 0);
        if (next >= count || i != insns[next]) {
            assert(unw_is_signal_frame(&c) == 0);
            continue;
        }
        ++next;
        assert(unw_is_signal_frame(&c) > 0 && unw_step(&c) == 1);
        unw_word_t word;
        assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0 && word == 0x1234);
        assert(unw_get_reg(&c, UNW_REG_SP, &word) == 0 && word == 0x5678);
    }
#ifndef __FreeBSD__
    /* Verify post-syscall IP still matches when followed by nopl (0x0f 0x1f)
       or mov (0x48 0x89), and when placed right before an unmapped guard page. */
    static const uint8_t tails[2][2] = {{0x0f, 0x1f}, {0x48, 0x89}};
    for (int t = 0; t < 2; ++t) {
        unw_cursor_t c;
        code[9] = tails[t][0];
        code[10] = tails[t][1];
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)&code[9];
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)&stack.frame;
        assert(unw_init_remote(&c, g_as, &ctx) == 0);
        assert(unw_is_signal_frame(&c) > 0 && unw_step(&c) == 1);
        unw_word_t word;
        assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0 && word == 0x1234);
        assert(unw_get_reg(&c, UNW_REG_SP, &word) == 0 && word == 0x5678);
    }
    const size_t pg = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *area = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(area != MAP_FAILED);
    assert(mprotect(area + pg, pg, PROT_NONE) == 0);
    memcpy(area + pg - 9, code, 9);
    {
        unw_cursor_t c;
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)(area + pg);
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)&stack.frame;
        assert(unw_init_remote(&c, g_as, &ctx) == 0);
        assert(unw_is_signal_frame(&c) > 0 && unw_step(&c) == 1);
        unw_word_t word;
        assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0 && word == 0x1234);
        assert(unw_get_reg(&c, UNW_REG_SP, &word) == 0 && word == 0x5678);
    }
    assert(mprotect(area + pg, pg, PROT_READ | PROT_WRITE) == 0);
    memcpy(area + pg, code, 9);
    assert(mprotect(area, pg, PROT_NONE) == 0);
    {
        unw_cursor_t c;
        ctx.unreadable_addr = (uintptr_t)(area + pg - sizeof(unw_word_t));
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)(area + pg);
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)&stack.frame;
        assert(unw_init_remote(&c, g_as, &ctx) == 0);
        assert(unw_is_signal_frame(&c) > 0 && unw_step(&c) == 1);
        unw_word_t word;
        assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0 && word == 0x1234);
        assert(unw_get_reg(&c, UNW_REG_SP, &word) == 0 && word == 0x5678);
        ctx.unreadable_addr = 0;
    }
    assert(munmap(area, 2 * pg) == 0);
    /* Without a valid saved user CS (and zero uc_link, gs, fs) at %rsp,
       code placed immediately after rt_sigreturn without padding or CFI
       (such as musl's sigsetjmp) must not be treated as a signal frame. */
    {
        static const _Alignas(unw_word_t) uint8_t adj_buf[48] = {
            [sizeof(unw_word_t)] = TRAMPOLINE,
            [sizeof(unw_word_t) + 9] = 0xc3,  /* ret */
            [sizeof(unw_word_t) + 16] = 0xe8, /* call rel32; return at +21 */
        };
        const uint8_t *adj = adj_buf + sizeof(unw_word_t);
        const unw_word_t caller_ra = (uintptr_t)(adj + 21);
        unw_word_t plain_stack[32] = {caller_ra, 0};
        unw_cursor_t c;
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)(adj + 9);
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)plain_stack;
        assert(unw_init_remote(&c, g_as, &ctx) == 0);
        assert(unw_is_signal_frame(&c) == 0);
        assert(unw_step(&c) == 1);
        unw_word_t word;
        assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0 && word == caller_ra);
    }
#endif
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)&code[insns[count - 1]];
    code[3] ^= 1;
    unw_cursor_t c;
    assert(unw_init_remote(&c, g_as, &ctx) == 0 && unw_is_signal_frame(&c) == 0);
}

static void check_signal_step_without_cfi(struct remote_ctx *ctx, const unw_cursor_t *trampoline,
                                          const ucontext_t *interrupted) {
    unw_cursor_t cursor = *trampoline;
    unw_flush_cache(g_as, 0, 0);
    unw_word_t ip;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    check_signal_progress(ip);
    ctx->force_no_cfi = true;
    assert(unw_step(&cursor) > 0);
    ctx->force_no_cfi = false;
    assert(ctx->denied_cfi);
    assert(unw_is_signal_frame(&cursor) > 0);

    for (int reg = 0; reg <= UNW_X86_64_RIP; ++reg) {
        const greg_t *slot = &CONTEXT_REGS(interrupted)[greg_index[reg]];
        unw_word_t value;
        unw_save_loc_t loc;
        assert(unw_get_reg(&cursor, reg, &value) == 0 && value == (unw_word_t)*slot);
        assert(unw_get_save_loc(&cursor, reg, &loc) == 0);
        assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (unw_word_t)(uintptr_t)slot);
    }
}

static void sigusr1_handler(int signo, siginfo_t *si, void *ucontext) {
    (void)signo;
    (void)si;

    struct remote_ctx ctx = {0};
    assert(capture_context(&ctx.uc) == 0);

    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);

    int frames = 0;
    int sig_run = 0;
    int rc;
    while ((rc = unw_step(&cursor)) > 0) {
        int sig = unw_is_signal_frame(&cursor);
        if (sig > 0) {
            if (!g_sig_saw_trampoline)
                check_signal_step_without_cfi(&ctx, &cursor, ucontext);
            g_sig_saw_trampoline = 1;
            if (++sig_run > g_sig_longest_run)
                g_sig_longest_run = sig_run;
        } else {
            sig_run = 0;
        }

        unw_word_t ip = 0;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
        if (sig <= 0)
            --ip;

        Dl_info dli;
        if (dladdr((void *)(uintptr_t)ip, &dli) && dli.dli_sname) {
            if (strcmp(dli.dli_sname, "trigger_signal_frame") == 0)
                g_sig_saw_sender = 1;
        }
        frames++;
        assert(frames < 64);
    }
    assert(rc == 0);
}

__attribute__((noinline))
int trigger_signal_frame(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_handler;
    sa.sa_flags = SA_SIGINFO;
    assert(sigaction(SIGUSR1, &sa, NULL) == 0);
    assert(raise(SIGUSR1) == 0);
    __asm__ __volatile__("" ::: "memory");
    return 1;
}

/* ---- RBP frame-pointer fallback test (find_proc_info returns -UNW_ENOINFO) ---- */

static int g_rbp_found_caller = 0;

/* Clang builds use -fno-omit-frame-pointer for this translation unit. */
#if defined(__GNUC__) && !defined(__clang__)
#define RBP_FRAME __attribute__((noinline, optimize("no-omit-frame-pointer")))
#else
#define RBP_FRAME __attribute__((noinline))
#endif
RBP_FRAME
int rbp_inner(void) {
    struct remote_ctx ctx = {.force_no_cfi = true};
    assert(capture_context(&ctx.uc) == 0);

    unw_flush_cache(g_as, 0, 0);

    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);

    int frames = 0;
    int rc;
    while ((rc = unw_step(&cursor)) > 0) {
        unw_word_t ip = 0;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
        Dl_info dli;
        if (dladdr((void *)(uintptr_t)(ip - 1), &dli) && dli.dli_sname) {
            if (strcmp(dli.dli_sname, "rbp_outer") == 0)
                g_rbp_found_caller = 1;
        }
        frames++;
        if (frames >= 32)
            break;
    }

    __asm__ __volatile__("" ::: "memory");
    return frames;
}

RBP_FRAME
int rbp_outer(void) {
    int n = rbp_inner();
    __asm__ __volatile__("" ::: "memory");
    return n;
}

/* ---- Legacy vsyscall page (deviation vsyscall-step-updates-ip) ---- */

/* A frame in the vsyscall page steps to the return address at the top of the stack and
 * continues from there, instead of staying in the page and reading the next stack word. */
static void test_vsyscall_step(void) {
    unw_word_t *fake_stack = malloc(2 * sizeof(*fake_stack));
    assert(fake_stack);
    const unw_word_t ra = (unw_word_t)(uintptr_t)&rbp_outer + 1;
    fake_stack[0] = ra;
    fake_stack[1] = 0x1234; /* not a return address */
    poison_region(&fake_stack[1], sizeof(*fake_stack));

    struct remote_ctx ctx = {.force_no_cfi = true};
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (greg_t)0xffffffffff600400ULL; /* in the page */
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (greg_t)(uintptr_t)&fake_stack[0];
    CONTEXT_REGS(&ctx.uc)[REG_RBP] = 0;

    unw_flush_cache(g_as, 0, 0);
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) > 0);
    unw_word_t ip = 0, sp = 0;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0);
    assert(ip == ra);
    assert(sp == (unw_word_t)(uintptr_t)&fake_stack[1]);
    /* The caller has no CFI and %rbp is 0, so the chain ends here. */
    assert(unw_step(&cursor) == 0);
    unpoison_region(&fake_stack[1], sizeof(*fake_stack));
    free(fake_stack);
}

/* Mirrors perf-backtrace-test-progs src/x86/shstk.S (shstk_ra): a frame with
 * ordinary CFI whose stack return-address slot is zero stops cleanly without
 * falling back to RBP to fabricate a caller. */
extern const char shstk_ra_fixture_site[];
__asm__(".text\n"
        ".type shstk_ra_fixture,@function\n"
        "shstk_ra_fixture:\n"
        ".cfi_startproc\n"
        "pushq %rbx\n"
        ".cfi_adjust_cfa_offset 8\n"
        ".cfi_offset %rbx, -16\n"
        "shstk_ra_fixture_site:\n"
        "nop\n"
        "popq %rbx\n"
        ".cfi_adjust_cfa_offset -8\n"
        ".cfi_restore %rbx\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size shstk_ra_fixture,.-shstk_ra_fixture\n");

static void test_shstk_zeroed_return_slot(void) {
    unw_word_t fake_caller = (unw_word_t)(uintptr_t)&rbp_outer + 1;
    unw_word_t stack[4] = {0, 0, 0, fake_caller};
    struct remote_ctx ctx = {0};
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (greg_t)(uintptr_t)shstk_ra_fixture_site;
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (greg_t)(uintptr_t)&stack[0];
    CONTEXT_REGS(&ctx.uc)[REG_RBP] = (greg_t)(uintptr_t)&stack[2];

    unw_flush_cache(g_as, 0, 0);
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) == 0);
    unw_word_t ip = 1;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == 0);
    assert(unw_step(&cursor) == 0);
}

/* x86-64-last-pop: Intel SDM Vol. 2 POP, RET, CALL. */
static void test_repeated_pop(void) {
    static const _Alignas(unw_word_t) uint8_t epilogue_buf[16] = {
        [sizeof(unw_word_t)] = 0x5b, 0x5b, 0xc3
    };
    const uint8_t *epilogue = epilogue_buf + sizeof(unw_word_t);
    static const _Alignas(unw_word_t) uint8_t caller[16] = {[3] = 0xe8};
    unw_word_t stack[] = {0x1111, 0x2222, (uintptr_t)&caller[8]};
    struct remote_ctx ctx = {.force_no_cfi = true};
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)epilogue;
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)stack;
    unw_cursor_t c;
    assert(unw_init_remote(&c, g_as, &ctx) == 0);
    assert(unw_is_plt_entry(&c) == 0 && unw_step(&c) == 1);
    unw_word_t word;
    unw_save_loc_t loc;
    assert(unw_get_reg(&c, UNW_REG_IP, &word) == 0 && word == stack[2]);
    assert(unw_get_reg(&c, UNW_X86_64_RBX, &word) == 0 && word == stack[1]);
    assert(unw_get_save_loc(&c, UNW_X86_64_RBX, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&stack[1]);
}

static void test_page_edge_prologue(void) {
    size_t pg = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *area = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(area != MAP_FAILED);
    assert(mprotect(area + pg, pg, PROT_NONE) == 0);
    area[16] = 0xe8; /* CALL rel32; keep 8+ readable bytes before it for follows_call */
    unw_word_t caller = (uintptr_t)(area + 21);
    /* 2-byte push %r12 followed by 1-byte nop right before the guard page. */
    static const uint8_t insns[3] = {0x41, 0x54, 0x90};
    memcpy(area + pg - 3, insns, sizeof(insns));
    unw_word_t stack[2] = {0x123456789abcdef0ULL, caller};
    struct remote_ctx ctx = {
        .force_no_cfi = true,
        .proc_start = (uintptr_t)(area + pg - 3),
        .unreadable_addr = (uintptr_t)(area + pg),
    };
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (greg_t)(uintptr_t)(area + pg - 1);
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)stack;
    unw_cursor_t c;
    unw_word_t ip = 0, r12 = 0;
    assert(unw_init_remote(&c, g_as, &ctx) == 0 && unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0 && ip == caller);
    assert(unw_get_reg(&c, UNW_X86_64_R12, &r12) == 0 && r12 == stack[0]);
    assert(munmap(area, 2 * pg) == 0);
}

static void test_leaf_fallbacks(void) {
    /* AMD64 psABI §5.3.1, Figure 5.2. jmp *GOT(%rip), push index, jmp PLT0. */
    static const _Alignas(unw_word_t) uint8_t plt_buf[24] = {
        [sizeof(unw_word_t)] = 0xff, 0x25, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0
    };
    const uint8_t *plt = plt_buf + sizeof(unw_word_t);
    /* Linux asm/vsyscall.h, VSYSCALL_ADDR. See vsyscall-step-updates-ip. */
    const unw_word_t other[] = {0xffffffffff600400ULL, (uintptr_t)plt};
    const size_t n_other = sizeof(other) / sizeof(other[0]);
    for (size_t i = 0; i < n_other + MOLD_ENTRY_COUNT; ++i) {
        const unw_word_t entry = i < n_other ? other[i] : (uintptr_t)mold_entries[i - n_other];
        unw_word_t slot = 0;
        struct remote_ctx ctx = {.force_no_cfi = true};
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (greg_t)entry;
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (greg_t)(uintptr_t)&slot;
        unw_flush_cache(g_as, 0, 0);
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        assert(unw_step(&cursor) == 0);

        if (i != 0) {
            assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
            assert(unw_is_plt_entry(&cursor) == 1);
        }
        slot = 0x3000;
        if (i >= n_other) {
            /* Deny the other word in the block. The IP itself must stay
               readable or the bad-call-target fallback would apply. */
            const unw_word_t block = entry & ~(unw_word_t)15;
            ctx.unreadable_addr = entry < block + 8 ? block + 8 : block;
            assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
            assert(unw_is_plt_entry(&cursor) == 0);
            assert(unw_step(&cursor) == 0);
        }
        ctx.unreadable_addr = (uintptr_t)&slot;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        assert(unw_step(&cursor) == 0);

        ctx.unreadable_addr = 0;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        assert(unw_step(&cursor) == 1);
        unw_word_t ip;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == 0x3000);
        unw_word_t sp;
        unw_save_loc_t ra;
        assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0 && sp == (uintptr_t)(&slot + 1));
        assert(unw_get_save_loc(&cursor, UNW_REG_IP, &ra) == 0);
        assert(ra.type == UNW_SLT_MEMORY && ra.u.addr == (uintptr_t)&slot);
        /* Look up the call site even if the return PC starts another function. */
        ctx.stop_at_lookup = 0x2fff;
        assert(unw_step(&cursor) == -UNW_ESTOPUNWIND);

        /* Reject a wrapping caller SP before probing the invalid stack. */
        ctx.stop_at_lookup = 0;
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (greg_t)UINT64_MAX;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        assert(unw_step(&cursor) == -UNW_EBADFRAME);
    }
}

/* x86-64-mold-plt: a signal interrupts a PLT call with RBP zero. The caller
   has pushed RBX, so only its CFI can recover the next return address. */
static void test_interrupted_plt(void) {
    static const _Alignas(16) uint8_t trampoline_buf[32] = {
        [sizeof(unw_word_t)] = TRAMPOLINE
    };
    const uint8_t *trampoline = trampoline_buf + sizeof(unw_word_t);
    unw_word_t stack[] = {
        (uintptr_t)(shstk_ra_fixture_site + 1), 0x1234, (uintptr_t)(ordinary_row + 1), 0,
    };
    for (size_t i = 0; i < MOLD_ENTRY_COUNT; ++i) {
        struct signal_frame saved = {0};
        CONTEXT_REGS(&saved.uc)[REG_RIP] = (uintptr_t)mold_entries[i];
        CONTEXT_REGS(&saved.uc)[REG_RSP] = (uintptr_t)stack;
        CONTEXT_REGS(&saved.uc)[REG_RBX] = 0x5678;
        struct remote_ctx ctx = {.force_no_cfi = true};
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)trampoline;
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)&saved;
        unw_cursor_t c;
        unw_word_t value;
        unw_flush_cache(g_as, 0, 0);
        assert(unw_init_remote(&c, g_as, &ctx) == 0);
        assert(unw_step(&c) == 1 && unw_is_signal_frame(&c) > 0);
        assert(unw_get_reg(&c, UNW_REG_IP, &value) == 0 && value == (uintptr_t)mold_entries[i]);
        assert(unw_is_plt_entry(&c) == 1);
        assert(unw_step(&c) == 1);
        ctx.force_no_cfi = false;
        assert(unw_is_signal_frame(&c) == 0);
        assert(unw_get_reg(&c, UNW_REG_IP, &value) == 0 && value == stack[0]);
        assert(unw_get_reg(&c, UNW_X86_64_RBX, &value) == 0 && value == 0x5678);
        assert(unw_step(&c) == 1);
        assert(unw_get_reg(&c, UNW_REG_IP, &value) == 0 && value == stack[2]);
        assert(unw_get_reg(&c, UNW_REG_SP, &value) == 0 && value == (uintptr_t)&stack[3]);
        assert(unw_get_reg(&c, UNW_X86_64_RBX, &value) == 0 && value == stack[1]);
        assert(unw_step(&c) == 0);
    }
}

/* A false PLT match would consume stack[0] instead of the frame-pointer record. */
static void check_non_plt_frame(const uint8_t *ip, const uint8_t *unreadable) {
    unw_word_t stack[6] = {0x1111, 0, (uintptr_t)&stack[4], 0x2222};
    struct remote_ctx ctx = {
        .force_no_cfi = true,
        .short_read = unreadable != NULL,
        .unreadable_addr = (uintptr_t)unreadable,
    };
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)ip;
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)stack;
    CONTEXT_REGS(&ctx.uc)[REG_RBP] = (uintptr_t)&stack[2];
    unw_cursor_t c;
    unw_word_t value;
    assert(unw_init_remote(&c, g_as, &ctx) == 0);
    assert(unw_is_plt_entry(&c) == 0);
    assert(unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_REG_IP, &value) == 0 && value == stack[3]);
    assert(unw_get_reg(&c, UNW_REG_SP, &value) == 0 && value == (uintptr_t)&stack[4]);
}

static void test_non_plt_frames(void) {
    /* PLT0 changes the stack. Probe ENDBR64, both pushes and the final JMP. */
    const unsigned offsets[] = {0, 4, 6, 12};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
        check_non_plt_frame(mold_plt.resolver + offsets[i], NULL);

    /* A padded JMP rel32 or JMPABS alone is ambiguous. Try a non-PLT
       predecessor and a perf short read of either the preceding entry or
       the resolver. */
    _Alignas(16) uint8_t code[2][16] = {0};
    memcpy(code[1], mold_plt.rewritten, sizeof(code[1]));
    check_non_plt_frame(code[1], NULL);
    memcpy(code[1], mold_plt.absolute, sizeof(code[1]));
    check_non_plt_frame(code[1], NULL);
    memcpy(code[1], mold_plt.ibt_absolute, sizeof(code[1]));
    check_non_plt_frame(code[1], NULL);
    check_non_plt_frame(code[1] + 4, NULL);
    check_non_plt_frame(mold_plt.rewritten, mold_plt.indirect);
    check_non_plt_frame(mold_plt.first, mold_plt.resolver);
    check_non_plt_frame(mold_plt.canonical + 10, mold_plt.canonical);
    check_non_plt_frame(mold_plt.ibt_direct + 4, mold_plt.canonical);
    check_non_plt_frame(mold_plt.absolute, mold_plt.ibt_direct);
    check_non_plt_frame(mold_plt.ibt_absolute + 4, mold_plt.after_absolute);

    /* A damaged .plt.got stub, an isolated short jump and missing
       evidence for either half of a compact pair must not pop the stack. */
    memcpy(code[1], mold_got.ordinary, sizeof(code[1]));
    code[1][15] = 0x90; /* Intel SDM Vol. 2: NOP instead of INT3 */
    check_non_plt_frame(code[1], NULL);
    memcpy(code[1], mold_got.last, sizeof(code[1]));
    check_non_plt_frame(code[1], NULL);
    check_non_plt_frame(mold_got.ifunc + 4, mold_got.ifunc + 8);
    check_non_plt_frame(mold_got.pair, mold_got.pair + 8);
    check_non_plt_frame(mold_got.pair + 8, mold_got.pair);
    check_non_plt_frame(mold_got.last, mold_got.pair);
}

static void test_failed_cfi_step(void) {
    struct remote_ctx ctx = {0};
    assert(capture_context(&ctx.uc) == 0);
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);

    /* Locate the saved return address with a successful step on a second cursor. */
    unw_cursor_t caller = cursor;
    unw_save_loc_t ra;
    assert(unw_step(&caller) == 1);
    assert(unw_get_save_loc(&caller, UNW_REG_IP, &ra) == 0 && ra.type == UNW_SLT_MEMORY);
    unw_save_loc_t sp_loc;
    unw_word_t sp;
    assert(unw_get_reg(&caller, UNW_REG_SP, &sp) == 0);
    assert(unw_get_save_loc(&caller, UNW_REG_SP, &sp_loc) == 0);
    assert(sp_loc.type == UNW_SLT_MEMORY && sp_loc.u.addr == sp);
    ctx.unreadable_addr = ra.u.addr;
    assert(unw_step(&cursor) == -UNW_EINVAL);
    for (int reg = 0; reg <= UNW_X86_64_RIP; ++reg) {
        unw_save_loc_t loc;
        unw_word_t value;
        assert(unw_get_save_loc(&cursor, reg, &loc) == 0);
        /* AMD64 psABI §3.2.1: only frame and preserved registers. */
        if (reg == UNW_X86_64_RBX || reg == UNW_X86_64_RBP || reg == UNW_REG_SP ||
            reg >= UNW_X86_64_R12)
            assert(loc.type == UNW_SLT_REG && loc.u.regnum == reg);
        else
            assert(loc.type == UNW_SLT_NONE);
        assert(unw_get_reg(&cursor, reg, &value) == 0);
        assert(value == (unw_word_t)CONTEXT_REGS(&ctx.uc)[greg_index[reg]]);
    }

    /* The walk ends, so that perf keeps the frames before the missing word. */
    unw_word_t before, ip, expected_ip;
    ctx.short_read = true;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &before) == 0);
    assert(unw_step(&cursor) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == before);

    ctx.unreadable_addr = 0;
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(unw_get_reg(&caller, UNW_REG_IP, &expected_ip) == 0 && ip == expected_ip);
}

static int count_reg_state(void *token, void *data, size_t size, unw_word_t start, unw_word_t end) {
    (void)data;
    (void)size;
    (void)start;
    (void)end;
    ++*(int *)token;
    return 0;
}

/* A find_proc_info provider returning 1 has not filled the proc info.
 * Both the step lookup and reg-state iteration reject it as unspecified. */
static void test_positive_find_proc_info(void) {
    struct remote_ctx ctx = {.find_result = 1};
    assert(capture_context(&ctx.uc) == 0);
    unw_flush_cache(g_as, 0, 0);
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    unw_word_t ip;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0);
    assert(unw_step(&cursor) == -UNW_EUNSPEC);
    unw_word_t after;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &after) == 0 && after == ip);
    int count = 0;
    assert(unw_reg_states_iterate(&cursor, count_reg_state, &count) == -UNW_EUNSPEC);
    assert(count == 0);

    /* perf returns -EINVAL for an address in no mapping. The walk ends there. */
    ctx.find_result = -22;
    assert(unw_step(&cursor) == 0);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &after) == 0 && after == ip);
}

/* Synthetic target addresses. None of these are host pointers. */
enum { JIT_CODE = 0x1000, JIT_HEAD = 0x2000, JIT_NODE = 0x3000, JIT_TABLE = 0x4000,
       JIT_FRAME = 0x5000, JIT_STACK = 0x6000, JIT_CALLER = 0x7000, JIT_NAME = 0x8000,
       JIT_PREFIX = 0x10000, JIT_COUNT = 4096 };

struct jit_target {
    struct remote_ctx ctx;
    unw_dyn_info_list_t head;
    unw_dyn_info_t node;
    unw_word_t address;
    unsigned prefix_reads;
    unsigned queries;
    unsigned puts;
    unw_word_t missing;
    bool flush_in_callback;
    bool change_generation;
    bool cancel_on_name;
    bool unlink_on_name;
    unw_word_t unlink_on_read;
    unsigned reads_before_unlink;
};

static int jit_address(unw_addr_space_t as, unw_word_t *out, void *arg) {
    struct jit_target *target = arg;
    ++target->queries;
    *out = target->address;
    if (target->flush_in_callback)
        unw_flush_cache(as, 0, 0);
    return 0;
}

static void jit_put(unw_addr_space_t as, unw_proc_info_t *pi, void *arg) {
    (void)as;
    (void)pi;
    ++((struct jit_target *)arg)->puts;
}

static int jit_memory(unw_addr_space_t as, unw_word_t addr, unw_word_t *out, int write,
                      void *arg) {
    (void)as;
    struct jit_target *target = arg;
    /* DWARF 5 §6.4 and AMD64 psABI §3.6.2. CFA = RSP + 8, RIP at CFA - 8.
       LSB Core 5.0 §10.5–10.6. FDE address is pcrel/sdata4 at JIT_FRAME + 28. */
    uint8_t frame[] = {
        16,0,0,0, 0,0,0,0, 1,'z','R',0, 1,0x78,16,1, 0x1b,0x0c,7,8,
        16,0,0,0, 24,0,0,0, 0xe4,0xbf,0xff,0xff, 0x50,0,0,0, 0,0x90,1,0,
    };
    /* LSB Core 5.0 §§10.5.1 and 10.6.2. The index remains relative
       to JIT_FRAME when the record uses a separate GOT base. */
    if (target->node.gp) {
        frame[16] = 0x3b;
        int32_t offset = JIT_CODE - target->node.gp;
        memcpy(frame + 28, &offset, sizeof(offset));
    }
    static const int32_t table[] = {JIT_CODE - JIT_FRAME, 20};
    if (write || addr == target->missing)
        return -UNW_EINVAL;
    if (addr == target->unlink_on_read && !target->reads_before_unlink--)
        target->head.first = NULL;
    if (addr >= JIT_PREFIX && addr < JIT_PREFIX + JIT_COUNT * sizeof(target->node)) {
        /* Synthesize disjoint registrations newest first, ending at JIT_NODE. */
        size_t index = (addr - JIT_PREFIX) / sizeof(target->node);
        size_t offset = (addr - JIT_PREFIX) % sizeof(target->node);
        unw_dyn_info_t entry = {
            .next = (void *)(index ? JIT_PREFIX + (index - 1) * sizeof(entry) : JIT_NODE),
            .start_ip = 0x100000 + index * 16, .end_ip = 0x100010 + index * 16,
        };
        assert(++target->prefix_reads <= 3 * JIT_COUNT);
        assert(offset <= sizeof(entry) - sizeof(*out));
        memcpy(out, (const char *)&entry + offset, sizeof(*out));
        return 0;
    }
    if (addr >= JIT_HEAD && addr <= JIT_HEAD + sizeof(target->head) - sizeof(*out))
        memcpy(out, (const char *)&target->head + (addr - JIT_HEAD), sizeof(*out));
    else if (addr >= JIT_NODE && addr <= JIT_NODE + sizeof(target->node) - sizeof(*out))
        memcpy(out, (const char *)&target->node + (addr - JIT_NODE), sizeof(*out));
    else if (addr == JIT_TABLE) {
        if (target->change_generation)
            ++target->head.generation;
        memcpy(out, table, sizeof(*out));
    } else if (addr >= JIT_FRAME && addr <= JIT_FRAME + sizeof(frame) - sizeof(*out))
        memcpy(out, frame + (addr - JIT_FRAME), sizeof(*out));
    else if (addr >= JIT_NAME && addr < JIT_NAME + 16) {
        /* Padded so each aligned word read stays inside the array. */
        static const char jit_name[24] = "remote_jit_proc";
        if (target->cancel_on_name)
            target->head.generation += 2;
        if (target->unlink_on_name)
            target->head.first = NULL;
        memcpy(out, jit_name + (addr - JIT_NAME), sizeof(*out));
    } else if (addr == JIT_STACK)
        *out = JIT_CALLER;
    else
        return -UNW_EINVAL;
    return 0;
}

static void test_remote_jit(void) {
    unw_accessors_t acc = g_acc;
    acc.get_dyn_info_list_addr = jit_address;
    acc.put_unwind_info = jit_put;
    acc.access_mem = jit_memory;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    struct jit_target t = {
        .ctx.force_no_cfi = true,
        .address = JIT_HEAD,
        .head = {.generation = 1, .first = (void *)JIT_NODE},
        .node = {.start_ip = JIT_CODE, .end_ip = JIT_CODE + 0x50,
                 .format = UNW_INFO_FORMAT_REMOTE_TABLE,
                 .u.rti = {.segbase = JIT_FRAME, .table_len = 1, .table_data = JIT_TABLE}},
    };
    CONTEXT_REGS(&t.ctx.uc)[REG_RSP] = JIT_STACK;
    unw_proc_info_t pi;
    unw_cursor_t cursor;
    const int policies[] = {UNW_CACHE_GLOBAL, UNW_CACHE_PER_THREAD, UNW_CACHE_NONE};
    for (size_t i = 0; i < sizeof(policies) / sizeof(policies[0]); ++i) {
        assert(unw_set_caching_policy(as, policies[i]) == 0);
        t.queries = 0;
        for (int j = 0; j < 2; ++j) {
            CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = JIT_CODE + 4 + j;
            assert(unw_init_remote(&cursor, as, &t) == 0);
            assert(unw_step(&cursor) == 1);
            unw_word_t ip, sp;
            assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == JIT_CALLER);
            assert(unw_get_reg(&cursor, UNW_REG_SP, &sp) == 0 && sp == JIT_STACK + 8);
        }
        assert(t.queries == (policies[i] == UNW_CACHE_NONE ? 2u : 1u));
        unw_flush_cache(as, 0, 0);
        t.queries = 0;
        assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0);
        assert(t.queries == 1 && pi.start_ip == JIT_CODE && pi.end_ip == JIT_CODE + 0x50);
        assert(!pi.unwind_info);
        int rows = 0;
        assert(unw_init_remote(&cursor, as, &t) == 0);
        assert(unw_reg_states_iterate(&cursor, count_reg_state, &rows) == 0 && rows == 1);
        assert(t.puts == 0);
    }

    t.node.gp = JIT_FRAME + 0x1000;
    ++t.head.generation;
    assert(unw_init_remote(&cursor, as, &t) == 0);
    assert(unw_step(&cursor) == 1 && unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0);
    assert(pi.start_ip == JIT_CODE && pi.gp == t.node.gp);
    t.node.gp = 0;
    t.head.first = (void *)(JIT_PREFIX + (JIT_COUNT - 1) * sizeof(t.node));
    ++t.head.generation;
    assert(unw_init_remote(&cursor, as, &t) == 0);
    assert(unw_step(&cursor) == 1);
    unw_word_t caller;
    assert(unw_get_reg(&cursor, UNW_REG_IP, &caller) == 0 && caller == JIT_CALLER);
    assert(t.prefix_reads >= JIT_COUNT);
    /* A cycle through three distinct nodes must terminate promptly. */
    t.prefix_reads = 0;
    t.head.first = (void *)JIT_NODE;
    t.node.next = (void *)(JIT_PREFIX + sizeof(t.node));
    ++t.head.generation;
    assert(unw_get_proc_info_by_ip(as, JIT_CALLER, &pi, &t) == -UNW_ENOINFO);
    assert(t.prefix_reads > 0 && t.prefix_reads < 32);
    t.node.next = NULL;
    ++t.head.generation;

    /* Cache the returned address, including zero, never a borrowed node.
       A flush during the accessor invalidates its pending cache fill. */
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);
    t.address = 0;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
    t.address = JIT_HEAD;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
    unw_flush_cache(as, 0, 0);
    t.flush_in_callback = true;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0);
    t.flush_in_callback = false;
    t.queries = 0;
    t.node.format = UNW_INFO_FORMAT_TABLE;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0 && t.queries == 1);
    t.head.first = NULL;
    ++t.head.generation;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
    t.head.first = (void *)JIT_NODE;
    t.missing = JIT_NODE + offsetof(unw_dyn_info_t, u.rti.table_data);
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
    t.missing = 0;
    t.change_generation = true;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
    t.change_generation = false;
    t.head.version = UINT32_MAX;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
    /* A target can stop with an update half done and the generation odd.
       The list is complete at every step, so the frame still unwinds. */
    t.head.version = 1;
    for (t.head.generation = 3; t.head.generation <= 4; ++t.head.generation) {
        assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0);
        assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &caller) == 0 && caller == JIT_CALLER);
    }

    /* A cancellation that already advanced a version-0 generation, or
       made a version-1 one odd, unlinks the entry during the search.
       Reject the table, and stop iterating before the callback. */
    for (t.head.version = 0; t.head.version <= 1; ++t.head.version) {
        t.head.generation = 5;
        const unw_word_t reads[] = {JIT_TABLE, JIT_FRAME + 24};
        for (size_t i = 0; i < sizeof(reads) / sizeof(reads[0]); ++i) {
            t.head.first = (void *)JIT_NODE;
            t.unlink_on_read = reads[i];
            t.reads_before_unlink = 0;
            assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == -UNW_ENOINFO);
            assert(!t.head.first);
        }
        /* Skip as many reads as the search needs, so the entry goes
           away while the CFI program at the end of the FDE is read. */
        t.head.first = (void *)JIT_NODE;
        t.unlink_on_read = JIT_FRAME + 32;
        t.reads_before_unlink = UINT_MAX;
        assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0);
        t.reads_before_unlink = UINT_MAX - t.reads_before_unlink;
        assert(t.reads_before_unlink);
        int rows = 0;
        assert(unw_init_remote(&cursor, as, &t) == 0);
        assert(unw_reg_states_iterate(&cursor, count_reg_state, &rows) == -UNW_ENOINFO);
        assert(rows == 0 && !t.head.first);
    }
    t.unlink_on_read = 0;
    t.head.first = (void *)JIT_NODE;
    t.head.version = 1;
    t.head.generation = 6;
    t.node.next = (void *)JIT_NODE;
    assert(unw_get_proc_info_by_ip(as, JIT_CALLER, &pi, &t) == -UNW_ENOINFO);
    assert(t.queries == 1 && t.puts == 0);
    unw_destroy_addr_space(as);
}

static unsigned static_name_calls;
static bool static_name_offset; /* with a truncated name too */

static int static_get_proc_name(unw_addr_space_t as, unw_word_t ip, char *buf,
                                size_t len, unw_word_t *offp, void *arg) {
    (void)as;
    (void)arg;
    ++static_name_calls;
    static const char name[] = "static_name";
    if (len < sizeof(name)) {
        if (static_name_offset)
            *offp = ip;
        return -UNW_ENOMEM;
    }
    memcpy(buf, name, sizeof(name));
    if (offp)
        *offp = ip;
    return 0;
}

/* Remote JIT names are resolved from the registration list before the
 * optional static get_proc_name callback, and a metadata-only
 * UNW_INFO_FORMAT_DYNAMIC request is served from the registered range
 * and GP even when find_proc_info returns -UNW_ENOINFO
 * (libunwind-dynamic.h, unw_get_proc_name_by_ip(3)). */
static void test_remote_jit_names(void) {
    unw_accessors_t acc = g_acc;
    acc.get_dyn_info_list_addr = jit_address;
    acc.put_unwind_info = jit_put;
    acc.access_mem = jit_memory;
    acc.get_proc_name = NULL;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    struct jit_target t = {
        .ctx.force_no_cfi = true,
        .address = JIT_HEAD,
        .head = {.version = 1, .generation = 2, .first = (void *)JIT_NODE},
        .node = {.start_ip = JIT_CODE, .end_ip = JIT_CODE + 0x50, .gp = 0x1234,
                 .format = UNW_INFO_FORMAT_DYNAMIC,
                 .u.pi = {.name_ptr = JIT_NAME, .handler = 0x777, .flags = 2}},
    };
    CONTEXT_REGS(&t.ctx.uc)[REG_RSP] = JIT_STACK;
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = JIT_CODE + 4;

    /* remote-dyn-cursor-proc-info: include handler and flags by IP too. */
    unw_proc_info_t pi;
    assert(unw_get_proc_info_by_ip(as, JIT_CODE + 4, &pi, &t) == 0);
    assert(pi.start_ip == JIT_CODE && pi.end_ip == JIT_CODE + 0x50);
    assert(pi.gp == 0x1234 && pi.format == UNW_INFO_FORMAT_DYNAMIC);
    assert(pi.handler == 0x777 && pi.flags == 2 && !pi.unwind_info);
    assert(t.puts == 0);

    /* By-IP and cursor name queries with no static name callback. */
    char out[32];
    unw_word_t off = 0;
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t) == 0);
    assert(off == 4 && strcmp(out, "remote_jit_proc") == 0);
    unw_cursor_t cursor;
    assert(unw_init_remote(&cursor, as, &t) == 0);
    off = 0;
    assert(unw_get_proc_name(&cursor, out, sizeof(out), &off) == 0);
    assert(off == 4 && strcmp(out, "remote_jit_proc") == 0);
    /* A cursor without CFI reports the registration, as by-IP does. */
    memset(&pi, 0, sizeof(pi));
    assert(unw_get_proc_info(&cursor, &pi) == 0);
    assert(pi.start_ip == JIT_CODE && pi.end_ip == JIT_CODE + 0x50);
    assert(pi.gp == 0x1234 && pi.format == UNW_INFO_FORMAT_DYNAMIC);
    assert(pi.handler == 0x777 && pi.flags == 2 && !pi.unwind_info);

    /* Truncation: -UNW_ENOMEM with a NUL-terminated prefix. */
    char tiny[5];
    off = 0;
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, tiny, sizeof(tiny), &off, &t)
           == -UNW_ENOMEM);
    assert(off == 4 && strcmp(tiny, "remo") == 0);
    char one[1] = {'x'};
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, one, sizeof(one), &off, &t)
           == -UNW_ENOMEM);
    assert(one[0] == '\0');
    char exact[16];
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, exact, sizeof(exact), &off, &t) == 0);
    assert(strcmp(exact, "remote_jit_proc") == 0);

    /* Both list versions can hold an odd generation while the list is
     * complete, and can unlink an entry without changing it again. */
    t.head.generation = 3;
    for (t.head.version = 0; t.head.version <= 1; ++t.head.version) {
        assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t) == 0);
        assert(off == 4 && strcmp(out, "remote_jit_proc") == 0);
        t.unlink_on_name = true;
        off = 99;
        assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t)
               == -UNW_ENOINFO);
        assert(!out[0] && off == 99 && !t.head.first);
        t.unlink_on_name = false;
        t.head.first = (void *)JIT_NODE;
    }
    t.head.version = 1;
    t.head.generation = 4;

    /* Cancellation while the name is copied (the generation moves on
     * every name read) must not publish a stale name. */
    t.cancel_on_name = true;
    memset(out, 'x', sizeof(out));
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t)
           == -UNW_ENOINFO);
    assert(out[0] == '\0');
    t.cancel_on_name = false;
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t) == 0);
    assert(strcmp(out, "remote_jit_proc") == 0);

    /* An unreadable name falls back to the absent static callback at
     * every buffer size, including a single byte. */
    t.node.u.pi.name_ptr = JIT_NAME + 0x100;
    one[0] = 'x';
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, one, sizeof(one), &off, &t)
           == -UNW_ENOINFO);
    assert(one[0] == '\0');
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t)
           == -UNW_ENOINFO);
    t.node.u.pi.name_ptr = JIT_NAME;
    unw_destroy_addr_space(as);

    /* A table registration's name wins over the static callback, which
     * still serves ranges no registration covers. */
    acc.get_proc_name = static_get_proc_name;
    as = unw_create_addr_space(&acc, 0);
    assert(as);
    t.node.format = UNW_INFO_FORMAT_REMOTE_TABLE;
    t.node.u.rti = (unw_dyn_remote_table_info_t){
        .name_ptr = JIT_NAME, .segbase = JIT_FRAME, .table_len = 1, .table_data = JIT_TABLE};
    t.head.generation += 2;
    static_name_calls = 0;
    assert(unw_get_proc_name_by_ip(as, JIT_CODE + 4, out, sizeof(out), &off, &t) == 0);
    assert(off == 4 && strcmp(out, "remote_jit_proc") == 0 && static_name_calls == 0);
    assert(unw_get_proc_name_by_ip(as, JIT_CALLER, out, sizeof(out), &off, &t) == 0);
    assert(strcmp(out, "static_name") == 0 && static_name_calls == 1);
    assert(unw_get_proc_info_by_ip(as, JIT_CODE, &pi, &t) == 0);
    assert(pi.start_ip == JIT_CODE && pi.end_ip == JIT_CODE + 0x50);

    /* x86-64-truncated-proc-name-offset: the lookup of a return address uses the call. */
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(unw_get_proc_name(&cursor, out, sizeof(out), &off) == 0 && off == JIT_CALLER);
    off = 99;
    assert(unw_get_proc_name(&cursor, tiny, sizeof(tiny), &off) == -UNW_ENOMEM && off == 99);
    static_name_offset = true;
    assert(unw_get_proc_name(&cursor, tiny, sizeof(tiny), &off) == -UNW_ENOMEM);
    assert(off == JIT_CALLER);
    assert(unw_get_proc_name(&cursor, tiny, sizeof(tiny), NULL) == -UNW_ENOMEM);
    static_name_offset = false;
    unw_destroy_addr_space(as);
}

/* unw_create_addr_space(3) permits the provider to reuse the FDE as soon
 * as put_unwind_info runs. Keep the mapping live so early release produces
 * a deterministic wrong PC even when all memory probes succeed. */
struct expression_provider {
    struct remote_ctx ctx;
    unw_proc_info_t *active;
    unsigned releases;
    enum { VALID_ROW, LONG_ROW, PIECES, TRAILING_VALUE, TRUNCATED_ROW, INVALID_EXPRESSION, READ_TARGET, ADDRESS, DEREF_ADDRESS, WIDE_ROW, UNDEFINED_ARGS } mode;
    bool short_read, unknown_start;
    unw_word_t stack_word, bias;
    uint8_t *section;
};

/* DWARF 5 §§6.4, 7.24, 7.7 and AMD64 psABI §3.6.2. A .debug_frame
 * CIE defines CFA = RSP + 8. The FDE for [0x1100, 0x1150) sets
 * RIP with DW_CFA_val_expression(DW_OP_const2u 0x2244). */
static const uint8_t expression_section[192] = {
    16,0,0,0, 0xff,0xff,0xff,0xff, 4,0,8,0, 1,0x78,16, 0x0c,7,8,0,0,
    36,0,0,0, 0,0,0,0, 0,0x11,0,0,0,0,0,0, 0x50,0,0,0,0,0,0,0,
    0x16,16,3, 0x0a,0x44,0x22, 0,0,
};

static int find_expression(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                           int need, void *arg) {
    struct expression_provider *p = arg;
    assert(!p->active && need);
    if (p->releases) {
        unpoison_region(p->section, sizeof(expression_section));
        assert(p->section[49] == 0x33);
    }
    memcpy(p->section, expression_section, sizeof(expression_section));
    if (p->mode == WIDE_ROW) {
        /* DWARF 5 §7.24, AMD64 psABI §3.6.2. Model the columns saved
         * by Clang 21 for no_caller_saved_registers, -march=skylake-avx512.
         * The fixture needs no AVX-512 instructions or host registers. */
        const unsigned char columns[] = {
            16, 2, 1, 4, 5, 8, 9, 10, 11, 0,
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
            67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82,
            118, 119, 120, 121, 122, 123, 124, 125,
        };
        size_t pos = 44;
        for (size_t i = 0; i < sizeof(columns); ++i) {
            unsigned column = columns[i];
            if (column < 64) {
                p->section[pos++] = 0x80 | column; /* DW_CFA_offset */
            } else {
                p->section[pos++] = 0x05; /* DW_CFA_offset_extended */
                p->section[pos++] = column;
            }
            p->section[pos++] = i + 1;
        }
        p->section[20] = pos - 24;
    }
    if (p->mode == UNDEFINED_ARGS) {
        /* DWARF 5 §6.4.2.3, AMD64 psABI §3.6.2: RIP at CFA-8,
           DW_CFA_undefined for RAX, RDX and RBX. */
        const uint8_t rules[] = {0x90,1, 7,0, 7,1, 7,3};
        memcpy(p->section + 44, rules, sizeof(rules));
    }
    if (p->mode == PIECES || p->mode == TRAILING_VALUE) {
        /* DWARF 5 §§2.6.1, 7.7.1. Two four-byte register pieces, or
         * DW_OP_lit0 followed by DW_OP_stack_value and DW_OP_nop. */
        const uint8_t pieces[] = {6, 0x50, 0x93, 4, 0x51, 0x93, 4};
        const uint8_t trailing[] = {3, 0x30, 0x9f, 0x96};
        if (p->mode == PIECES)
            memcpy(p->section + 46, pieces, sizeof(pieces));
        else
            memcpy(p->section + 46, trailing, sizeof(trailing));
    }
    if (p->mode == LONG_ROW) {
        /* DWARF 5 §6.4.2.1: DW_CFA_advance_loc1 exceeds the 0x50-byte FDE. */
        p->section[44] = 0x02;
        p->section[45] = 0x51;
    }
    if (p->mode == TRUNCATED_ROW)
        p->section[46] = 14; /* Expression extends past the FDE. */
    if (p->mode == INVALID_EXPRESSION)
        p->section[47] = 0xff; /* Unsupported DW_OP_hi_user (DWARF 5 §7.7). */
    if (p->mode == READ_TARGET) {
        /* DWARF 5 §7.7 and AMD64 psABI §3.6.2. DW_OP_breg7 0, DW_OP_deref. */
        p->section[47] = 0x77;
        p->section[48] = 0;
        p->section[49] = 0x06;
    }
    if (p->mode == ADDRESS || p->mode == DEREF_ADDRESS) {
        /* DWARF 5 §§2.5.1.1 and 7.7.1: DW_OP_addr [DW_OP_deref]. */
        unw_word_t address = p->mode == ADDRESS ? 0x1002 : 0x8000;
        p->section[46] = p->mode == ADDRESS ? 9 : 10;
        p->section[47] = 0x03;
        memcpy(p->section + 48, &address, sizeof(address));
        if (p->mode == DEREF_ADDRESS) p->section[56] = 0x06;
    }
    unw_dyn_info_t di = {
        .start_ip = p->bias + 0x1100, .end_ip = p->bias + 0x1150, .format = UNW_INFO_FORMAT_TABLE,
        .u.ti = {.segbase = p->bias, .table_data = (unw_word_t *)p->section,
                 .table_len = sizeof(expression_section)},
    };
    int rc = UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
    assert(rc == 0);
    /* unw_get_proc_info(3) permits each unknown endpoint to be zero. */
    if (p->unknown_start) {
        pi->start_ip = 0;
        if (p->mode == DEREF_ADDRESS)
            pi->end_ip = 0;
    }
    p->active = pi;
    return rc;
}

static void release_expression(unw_addr_space_t as, unw_proc_info_t *pi, void *arg) {
    (void)as;
    struct expression_provider *p = arg;
    assert(p->active == pi && pi->unwind_info);
    p->section[49] = 0x33; /* Reuse the last byte of the expression. */
    poison_region(p->section, sizeof(expression_section));
    p->active = NULL;
    ++p->releases;
}

static int read_expression_stack(unw_addr_space_t as, unw_word_t addr,
                                 unw_word_t *value, int write, void *arg) {
    (void)as;
    struct expression_provider *p = arg;
    if (write || addr != p->bias + 0x8000)
        return -UNW_EINVAL;
    if (p->short_read) {
        /* perf's access_dso_mem reports short reads with a positive status. */
        *value = 0;
        return 1;
    }
    *value = p->stack_word;
    return 0;
}

static int save_expression(void *token, void *data, size_t size,
                           unw_word_t start, unw_word_t end) {
    uint8_t **saved = token;
    assert((start == 0x1100 || start == 0x555500001100) && end == start + 0x50);
    assert(!*saved && size > 0 && size < SIZE_MAX);
    /* unw_reg_states_iterate(3) allows a byte copy with no alignment requirement. */
    *saved = malloc(size + 1);
    assert(*saved);
    memcpy(*saved + 1, data, size);
    return -UNW_ESTOPUNWIND;
}

static void test_exception_args(unw_addr_space_t as) {
    struct expression_provider p = {
        .section = malloc(sizeof(expression_section)), .mode = UNDEFINED_ARGS,
        .stack_word = 0x2244, .ctx.reject_reg = -1,
    };
    assert(p.section);
    greg_t *regs = CONTEXT_REGS(&p.ctx.uc);
    regs[REG_RIP] = 0x1120;
    regs[REG_RSP] = 0x8000;
    regs[REG_RAX] = 5;
    unw_cursor_t c;
    unw_word_t word;
    assert(unw_init_remote(&c, as, &p) == 0);
    unw_cursor_t original = c;
    assert(unw_set_reg(&c, UNW_X86_64_RAX, 10) == 0);
    assert(unw_get_reg(&original, UNW_X86_64_RAX, &word) == 0 && word == 5);
    assert(unw_step(&c) == 1);
    assert(unw_get_reg(&c, UNW_X86_64_RAX, &word) == 0 && word == 10);
    unw_cursor_t copy = c;
    for (int i = 0; i < 2; ++i) {
        assert(unw_set_reg(&c, UNW_X86_64_RAX, 11 + i) == 0);
        assert(unw_set_reg(&c, UNW_X86_64_RDX, 21 + i) == 0);
        assert(unw_set_reg(&c, UNW_X86_64_RBX, 42) == -UNW_EBADREG);
    }
    assert(unw_get_reg(&copy, UNW_X86_64_RAX, &word) == 0 && word == 10);
    assert(unw_get_reg(&copy, UNW_X86_64_RDX, &word) == -UNW_EBADREG);
    assert(regs[REG_RAX] == 5 && regs[REG_RDX] == 0);
    assert(unw_resume(&c) == -UNW_ESTOPUNWIND && p.ctx.resumed == 1);
    assert(regs[REG_RAX] == 12 && regs[REG_RDX] == 22);
    unpoison_region(p.section, sizeof(expression_section));
    free(p.section);
}

static unw_addr_space_t wide_as;
static struct expression_provider wide;
static unsigned char wide_stack[256 * 1024];

static void step_wide_row(int sig) {
    unw_cursor_t c;
    unw_word_t ip;
    assert(sig == SIGUSR2 && !unw_init_remote(&c, wide_as, &wide));
    assert(unw_step(&c) == 1);
    assert(!unw_get_reg(&c, UNW_REG_IP, &ip) && ip == wide.stack_word);
}

static void test_wide_row(unw_addr_space_t as) {
    wide_as = as;
    wide.mode = WIDE_ROW;
    wide.section = malloc(sizeof(expression_section));
    assert(wide.section);
    wide.stack_word = 0x2244;
    CONTEXT_REGS(&wide.ctx.uc)[REG_RIP] = 0x1120;
    CONTEXT_REGS(&wide.ctx.uc)[REG_RSP] = 0x8000;
    memset(wide_stack, 0xa5, sizeof(wide_stack));
    stack_t stack = {.ss_sp = wide_stack, .ss_size = sizeof(wide_stack)}, previous;
    struct sigaction action = {.sa_handler = step_wide_row, .sa_flags = SA_ONSTACK}, old;
    assert(!sigaltstack(&stack, &previous) && !sigaction(SIGUSR2, &action, &old));
    assert(!raise(SIGUSR2));
    assert(!sigaction(SIGUSR2, &old, NULL) && !sigaltstack(&previous, NULL));
    /* Memcheck retires the signal stack at sigreturn. The static buffer
       is ordinary storage again once the handler and stack are removed. */
    unpoison_region(wide_stack, sizeof wide_stack);
    size_t unused = 0;
    while (unused < sizeof(wide_stack) && wide_stack[unused] == 0xa5) ++unused;
    assert(unused && unused < sizeof(wide_stack));
    fprintf(stderr, "50-rule remote step used %zu alternate-stack bytes\n", sizeof(wide_stack) - unused);
    unw_cursor_t c;
    uint8_t *saved = NULL;
    assert(!unw_init_remote(&c, as, &wide));
    assert(unw_reg_states_iterate(&c, save_expression, &saved) == -UNW_ESTOPUNWIND);
    assert(saved && unw_apply_reg_state(&c, saved + 1) == 1);
    free(saved);
    unpoison_region(wide.section, sizeof(expression_section));
    free(wide.section);
}

static void test_cie_address_size(unw_addr_space_t as) {
    /* DWARF 5 §6.4.1. A v4 CIE specifies four-byte addresses. The
       section pointer stays full width while the PC moves by -0x100. */
    _Alignas(unw_word_t) uint8_t section[] = {
        12,0,0,0, 0xff,0xff,0xff,0xff, 4,0,4,0, 1,0x7c,8,0,
        12,0,0,0, 0,0,0,0, 0,0x10,0,0, 0x10,0,0,0,
    };
    unw_dyn_info_t di = {
        .start_ip = 0xf00, .end_ip = 0x1000, .format = UNW_INFO_FORMAT_TABLE,
        .u.ti = {.segbase = 0xffffff00, .table_data = (unw_word_t *)section,
                 .table_len = sizeof(section)},
    };
    unw_proc_info_t pi = {0};
    assert(UNW_OBJ(dwarf_search_unwind_table)(as, 0xf0f, &di, &pi, 1, NULL) == 0);
    assert(pi.start_ip == 0xf00 && pi.end_ip == 0xf10 && pi.unwind_info == section + 16);
    assert(UNW_OBJ(dwarf_search_unwind_table)(as, 0xf10, &di, &pi, 0, NULL) == -UNW_ENOINFO);
    /* DWARF 5 §7.24 still specifies CIE version 4. */
    section[8] = 5;
    assert(UNW_OBJ(dwarf_search_unwind_table)(as, 0xf0f, &di, &pi, 0, NULL) < 0);
    section[8] = 4;
    /* DWARF 5 §7.2.2 reserves these initial lengths. */
    for (uint32_t len = 0xfffffff0; len < 0xffffffff; ++len) {
        memcpy(section, &len, sizeof(len));
        assert(UNW_OBJ(dwarf_search_unwind_table)(as, 0xf0f, &di, &pi, 0, NULL) < 0);
    }
    memcpy(section, (uint8_t[]){12, 0, 0, 0}, 4);
    --di.u.ti.table_len;
    assert(UNW_OBJ(dwarf_search_unwind_table)(as, 0xf0f, &di, &pi, 0, NULL) == -UNW_ENOINFO);
}

static void test_expression_lifetime(void) {
    unw_accessors_t acc = g_acc;
    acc.find_proc_info = find_expression;
    acc.put_unwind_info = release_expression;
    acc.access_mem = read_expression_stack;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    test_cie_address_size(as);
    const int policies[] = {UNW_CACHE_NONE, UNW_CACHE_GLOBAL, UNW_CACHE_PER_THREAD};
    for (size_t i = 0; i < sizeof(policies) / sizeof(policies[0]); ++i) {
        assert(unw_set_caching_policy(as, policies[i]) == 0);
        struct expression_provider p = {.section = malloc(sizeof(expression_section))};
        assert(p.section);
        CONTEXT_REGS(&p.ctx.uc)[REG_RIP] = 0x1120;
        CONTEXT_REGS(&p.ctx.uc)[REG_RSP] = 0x8000;
        unw_cursor_t cursor;
        for (unsigned pass = 1; pass <= 2; ++pass) {
            unw_word_t ip;
            assert(unw_init_remote(&cursor, as, &p) == 0);
            assert(unw_step(&cursor) == 1);
            assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == 0x2244);
            assert(!p.active && p.releases == pass);
        }
        /* Release once on both CFI decoding and rule application errors. */
        p.mode = TRUNCATED_ROW;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        assert(unw_step(&cursor) == -UNW_EBADFRAME);
        assert(!p.active && p.releases == 3);
        p.mode = INVALID_EXPRESSION;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        assert(unw_step(&cursor) == -UNW_EBADVERSION);
        assert(!p.active && p.releases == 4);

        /* Apply the saved row on a fresh cursor after the provider has
         * reused the original FDE. No lookup can refresh the expression. */
        uint8_t *saved = NULL;
        p.mode = VALID_ROW;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        assert(unw_reg_states_iterate(&cursor, save_expression, &saved) == -UNW_ESTOPUNWIND);
        assert(!p.active && p.releases == 5 && saved);
        unw_word_t ip;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        assert(unw_apply_reg_state(&cursor, saved + 1) == 1);
        free(saved);
        saved = NULL;
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == 0x2244);
        assert(!p.active && p.releases == 5);

        /* Only the bytecode is saved. DW_OP_deref reads the current target. */
        p.mode = READ_TARGET;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        assert(unw_reg_states_iterate(&cursor, save_expression, &saved) == -UNW_ESTOPUNWIND);
        assert(!p.active && p.releases == 6 && saved);
        p.stack_word = 0x5566;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        p.short_read = true;
        assert(unw_apply_reg_state(&cursor, saved + 1) == -UNW_EUNSPEC);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == 0x1120);
        p.short_read = false;
        assert(unw_apply_reg_state(&cursor, saved + 1) == 1);
        free(saved);
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == p.stack_word);
        assert(!p.active && p.releases == 6);
        unpoison_region(p.section, sizeof(expression_section));
        assert(p.section[49] == 0x33);
        free(p.section);
    }
    assert(unw_set_caching_policy(as, UNW_CACHE_NONE) == 0);
    test_exception_args(as);
    struct expression_provider bad = {.section = malloc(sizeof(expression_section)), .mode = LONG_ROW};
    assert(bad.section);
    CONTEXT_REGS(&bad.ctx.uc)[REG_RIP] = 0x1120;
    CONTEXT_REGS(&bad.ctx.uc)[REG_RSP] = 0x8000;
    unw_cursor_t invalid;
    uint8_t *unexpected = NULL;
    assert(!unw_init_remote(&invalid, as, &bad));
    assert(unw_reg_states_iterate(&invalid, save_expression, &unexpected) == -UNW_EBADFRAME);
    assert(!unexpected && bad.releases == 1);
    assert(!unw_init_remote(&invalid, as, &bad));
    assert(unw_step(&invalid) == -UNW_EBADFRAME && bad.releases == 2);
    bad.mode = PIECES;
    assert(!unw_init_remote(&invalid, as, &bad));
    assert(unw_step(&invalid) == -UNW_EBADFRAME && bad.releases == 3);
    bad.mode = TRAILING_VALUE;
    assert(!unw_init_remote(&invalid, as, &bad));
    assert(unw_step(&invalid) == -UNW_EBADFRAME && bad.releases == 4);
    unpoison_region(bad.section, sizeof(expression_section));
    free(bad.section);
    test_wide_row(as);
    const struct {
        unw_word_t bias;
        bool unknown_start;
    } ranges[] = {{0, false}, {0x555500000000, false}, {0, true}};
    for (size_t i = 0; i < sizeof ranges / sizeof ranges[0]; ++i) {
        for (int deref = 0; deref <= 1; ++deref) {
            struct expression_provider p = {
                .section = malloc(sizeof(expression_section)), .stack_word = 0x2244,
                .mode = deref ? DEREF_ADDRESS : ADDRESS,
                .bias = ranges[i].bias, .unknown_start = ranges[i].unknown_start,
            };
            assert(p.section);
            CONTEXT_REGS(&p.ctx.uc)[REG_RIP] = p.bias + 0x1120;
            CONTEXT_REGS(&p.ctx.uc)[REG_RSP] = 0x8000;
            unw_word_t ip, expected = deref ? p.stack_word : p.bias + 0x1002;
            unw_cursor_t c;
            assert(!unw_init_remote(&c, as, &p) && unw_step(&c) == 1);
            assert(!unw_get_reg(&c, UNW_REG_IP, &ip) && ip == expected);
            uint8_t *saved = NULL;
            assert(!unw_init_remote(&c, as, &p));
            assert(unw_reg_states_iterate(&c, save_expression, &saved) == -UNW_ESTOPUNWIND);
            assert(saved && !p.active && p.releases == 2);
            unpoison_region(p.section, sizeof(expression_section));
            free(p.section);
            assert(unw_apply_reg_state(&c, saved + 1) == 1);
            assert(!unw_get_reg(&c, UNW_REG_IP, &ip) && ip == expected);
            free(saved);
        }
    }
    unw_destroy_addr_space(as);
}

static void *create_space(void *accessors) {
    return unw_create_addr_space(accessors, 0);
}

static int cache_cap_find(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                          int need, void *arg) {
    struct jit_target *t = arg;
    ++t->queries;
    unw_dyn_info_t di = {
        .start_ip = JIT_CODE, .end_ip = JIT_CODE + 0x50,
        .format = UNW_INFO_FORMAT_REMOTE_TABLE,
        .u.rti = {.segbase = JIT_FRAME, .table_len = 1, .table_data = JIT_TABLE},
    };
    return UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
}

/* fixed-rs-cache-capacity: verify remote cache size bounds, error precedence,
 * and preservation of both cached entries and a sub-128 capacity on -UNW_ENOMEM. */
static void test_remote_cache_size_cap(void) {
    unw_accessors_t acc = g_acc;
    acc.find_proc_info = cache_cap_find;
    acc.put_unwind_info = jit_put;
    acc.access_mem = jit_memory;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    assert(unw_set_caching_policy(as, UNW_CACHE_GLOBAL) == 0);
    assert(unw_set_cache_size(as, 0, 0) == 0);
    assert(unw_set_cache_size(as, 1, 0) == 0);

    struct jit_target t = {0};
    CONTEXT_REGS(&t.ctx.uc)[REG_RSP] = JIT_STACK;
    const unw_word_t ip_a = JIT_CODE + 4;
    const unw_word_t ip_b = JIT_CODE + 5;
    unw_cursor_t cursor;
    unw_word_t caller;

    /* Warm ip_a into the single-slot cache. */
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = ip_a;
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &caller) == 0 && caller == JIT_CALLER);
    assert(t.queries == 1);
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 1);

    /* Error precedence and oversized rejection must neither flush nor resize. */
    assert(unw_set_cache_size(NULL, 129, 0) == -UNW_EINVAL);
    assert(unw_set_cache_size(as, 129, 1) == -UNW_EUNSPEC);
    assert(unw_set_cache_size(as, SIZE_MAX, 1) == -UNW_EUNSPEC);
    assert(unw_set_cache_size(as, 129, 0) == -UNW_ENOMEM);
    assert(unw_set_cache_size(as, SIZE_MAX, 0) == -UNW_ENOMEM);

    /* Entry survives rejection, and ip_b still evicts ip_a because capacity stayed 1. */
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 1);
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = ip_b;
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 2);
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = ip_a;
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 3);

    /* Growing to the 128-slot maximum retains both distinct IPs together. */
    assert(unw_set_cache_size(as, 128, 0) == 0);
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = ip_a;
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 4);
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = ip_b;
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 5);
    CONTEXT_REGS(&t.ctx.uc)[REG_RIP] = ip_a;
    assert(unw_init_remote(&cursor, as, &t) == 0 && unw_step(&cursor) == 1);
    assert(t.queries == 5);

    unw_destroy_addr_space(as);
}

/* x86-rejected-ip-write. Both a rejected and a successful update must
   retain the backing location so a subsequent write goes through it. */
static void check_ip(unw_cursor_t *cursor, unw_word_t expected, unw_word_t *slot) {
    unw_word_t ip;
    unw_save_loc_t loc;
    assert(unw_get_reg(cursor, UNW_REG_IP, &ip) == 0 && ip == expected);
    assert(unw_get_save_loc(cursor, UNW_REG_IP, &loc) == 0);
    if (slot)
        assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)slot && *slot == expected);
    else
        assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_X86_64_RIP);
}

static void test_ip_writes(void) {
    _Alignas(16) unsigned char code[64] = {0};
    unw_word_t entry = (uintptr_t)&code[16], caller = (uintptr_t)&code[32];
    unw_word_t stack[8] = {0, 0, (uintptr_t)&stack[6], caller};
    struct remote_ctx ctx = {.force_no_cfi = true, .reject_reg = UNW_REG_IP};
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = entry;
    CONTEXT_REGS(&ctx.uc)[REG_RBP] = (uintptr_t)&stack[2];
    CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)stack;
    unw_cursor_t cursor;
    unw_flush_cache(g_as, 0, 0);
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_set_reg(&cursor, UNW_REG_IP, entry + 1) == -UNW_EREADONLYREG);
    check_ip(&cursor, entry, NULL);
    assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RIP] == entry);
    ctx.reject_reg = -1;
    for (int i = 1; i <= 2; ++i) {
        assert(unw_set_reg(&cursor, UNW_REG_IP, entry + i) == 0);
        check_ip(&cursor, entry + i, NULL);
        assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RIP] == entry + i);
    }
    /* x86-64-readonly-rsp: neither the bank nor the cursor may change. */
    const int stack_regs[] = {UNW_REG_SP, UNW_X86_64_CFA};
    for (int step = 0; step < 2; ++step) {
        const unw_word_t expected = (uintptr_t)(step ? &stack[4] : stack);
        for (size_t i = 0; i < sizeof(stack_regs) / sizeof(*stack_regs); ++i) {
            unw_word_t value;
            assert(unw_set_reg(&cursor, stack_regs[i], 0x1230) == -UNW_EREADONLYREG);
            assert(unw_get_reg(&cursor, stack_regs[i], &value) == 0 && value == expected);
            assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RSP] == (uintptr_t)stack);
        }
        if (!step)
            assert(unw_step(&cursor) == 1);
    }
    assert(unw_set_reg(&cursor, UNW_REG_IP, caller + 1) == -UNW_EINVAL);
    check_ip(&cursor, caller, &stack[3]);
    ctx.writable_slot = &stack[3];
    for (int i = 1; i <= 2; ++i) {
        assert(unw_set_reg(&cursor, UNW_REG_IP, caller + i) == 0);
        check_ip(&cursor, caller + i, &stack[3]);
    }
    assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RIP] == entry + 2);

    /* The frame record holds the caller's RBP and accepts a new value. */
    unw_save_loc_t loc;
    unw_word_t value;
    assert(unw_get_save_loc(&cursor, UNW_X86_64_RBP, &loc) == 0);
    assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (uintptr_t)&stack[2]);
    ctx.writable_slot = &stack[2];
    assert(unw_set_reg(&cursor, UNW_X86_64_RBP, 0x4560) == 0 && stack[2] == 0x4560);
    assert(unw_get_reg(&cursor, UNW_X86_64_RBP, &value) == 0 && value == 0x4560);

    /* A failed indirect call also leaves a writable return word at RSP. */
    ctx.unreadable_addr = entry;
    CONTEXT_REGS(&ctx.uc)[REG_RIP] = entry;
    stack[0] = caller;
    ctx.writable_slot = &stack[0];
    assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
    assert(unw_step(&cursor) == 1);
    check_ip(&cursor, caller, &stack[0]);
    assert(unw_set_reg(&cursor, UNW_REG_IP, caller + 1) == 0);
    check_ip(&cursor, caller + 1, &stack[0]);
}

/* x86-resume-write-error. Exercise a real frame-pointer step with
   independent live and saved registers before rejecting each write. */
static void test_resume_writes(void) {
    const int rejected[] = {UNW_REG_IP, UNW_REG_SP, UNW_X86_64_RBP, -1};
    _Alignas(16) unsigned char code[64] = {0};
    unw_flush_cache(g_as, 0, 0);
    for (size_t i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
        unw_word_t stack[8] = {0};
        stack[2] = (uintptr_t)&stack[6];
        stack[3] = (uintptr_t)&code[32];
        struct remote_ctx ctx = {.force_no_cfi = true, .reject_reg = rejected[i]};
        CONTEXT_REGS(&ctx.uc)[REG_RIP] = (uintptr_t)&code[16];
        CONTEXT_REGS(&ctx.uc)[REG_RBP] = (uintptr_t)&stack[2];
        CONTEXT_REGS(&ctx.uc)[REG_RSP] = (uintptr_t)stack;
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        assert(unw_step(&cursor) == 1);
        if (rejected[i] >= 0) {
            assert(unw_resume(&cursor) == -UNW_EREADONLYREG && !ctx.resumed);
        } else {
            /* An unreadable non-IP/SP register also aborts before resuming. */
            ctx.reject_read_reg = UNW_X86_64_RBX;
            assert(unw_resume(&cursor) == -UNW_EBADREG && !ctx.resumed);
            ctx.reject_read_reg = 0;
            assert(unw_resume(&cursor) == -UNW_ESTOPUNWIND && ctx.resumed == 1);
            assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RBP] == stack[2]);
            assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RIP] == stack[3]);
            assert((uintptr_t)CONTEXT_REGS(&ctx.uc)[REG_RSP] == (uintptr_t)&stack[4]);
        }
    }
}

/* Compare registers, because the cursor itself has uninitialized padding. */
static void check_same_frame(unw_cursor_t *a, unw_cursor_t *b) {
    for (int reg = UNW_X86_64_RAX; reg <= UNW_X86_64_RIP; ++reg) {
        unw_word_t left = 0, right = 0;
        assert(unw_get_reg(a, reg, &left) == unw_get_reg(b, reg, &right));
        assert(left == right);
    }
}

/* fallback-stop-unwind: stop each accessor call of a step without CFI in turn.
   The cursor must keep its frame, and a retry must recover the same caller.
   access_mem takes aligned words (unw_create_addr_space(3)). */
static void check_stops(struct remote_ctx *ctx, unw_word_t caller) {
    unw_cursor_t start;
    ctx->force_no_cfi = ctx->require_aligned = true;
    unw_flush_cache(g_as, 0, 0);
    assert(unw_init_remote(&start, g_as, ctx) == 0);
    for (unsigned stop = 0, last = 1; stop <= last; ++stop) {
        unw_cursor_t cursor = start;
        unw_word_t ip;
        ctx->calls = 0;
        ctx->stop_call = stop;
        const int rc = unw_step(&cursor);
        if (stop) {
            assert(rc == -UNW_ESTOPUNWIND);
            ctx->stop_call = 0;
            check_same_frame(&cursor, &start);
            assert(unw_step(&cursor) == 1);
        } else {
            assert(rc == 1);
            last = ctx->calls;
            assert(last > 0);
        }
        assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == caller);
    }
}

/* Unlike unw_step, unw_is_plt_entry returns zero on an accessor stop.
   The first rewritten entry needs both halves of PLT0. The indirect JMP
   at +6 also starts like a lazy stub, so a stopped probe must not retry
   the same read as part of a different pattern. */
static void check_plt_query_stops(struct remote_ctx *ctx, unw_word_t caller) {
    unw_cursor_t start;
    assert(unw_init_remote(&start, g_as, ctx) == 0);
    unw_cursor_t cursor = start;
    ctx->calls = 0;
    assert(unw_is_plt_entry(&cursor) == 1);
    const unsigned calls = ctx->calls;
    assert(calls > 0);
    for (unsigned stop = 1; stop <= calls; ++stop) {
        ctx->calls = 0;
        ctx->stop_call = stop;
        assert(unw_is_plt_entry(&cursor) == 0);
        assert(ctx->calls == stop);
        ctx->stop_call = 0;
        check_same_frame(&cursor, &start);
        assert(unw_is_plt_entry(&cursor) == 1);
    }
    unw_word_t ip;
    assert(unw_step(&cursor) == 1);
    assert(unw_get_reg(&cursor, UNW_REG_IP, &ip) == 0 && ip == caller);
}

static void test_fallback_stops(void) {
    /* Intel SDM Vol. 2: CALL rel32 ends at each return address. The odd
       addresses also check that instruction probes read aligned words. */
    static const _Alignas(16) uint8_t code[128] = {
        [0] = 0x50, 0x53, 0x48, 0x83, 0xec, 0x10, 0x90,       /* push; push; sub; nop */
        [17] = 0x5b, 0xc3,                                    /* pop %rbx; ret */
        [33] = 0x90, 0x90,                                    /* nothing to decode */
        [49] = 0xff, 0x25, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0xe9, /* lazy PLT entry */
        [65] = TRAMPOLINE,
        [96] = 0xe8,                                          /* call; return at 101 */
    };
    const unw_word_t text = (uintptr_t)code, caller = text + 101;
    unw_word_t stack[8] = {0};
    greg_t *regs;
#define FALLBACK_CTX(name, ip)                              \
    struct remote_ctx name = {.reject_reg = -1};            \
    regs = CONTEXT_REGS(&name.uc);                          \
    regs[REG_RIP] = (greg_t)(ip);                           \
    regs[REG_RSP] = (uintptr_t)stack

    /* The prologue pushed two words and reserved another two. */
    stack[4] = caller;
    FALLBACK_CTX(prologue, text + 6);
    prologue.proc_start = text;
    check_stops(&prologue, caller);

    stack[1] = caller;
    FALLBACK_CTX(epilogue, text + 17);
    check_stops(&epilogue, caller);

    stack[2] = (uintptr_t)&stack[6];
    stack[3] = caller;
    FALLBACK_CTX(frame_pointer, text + 33);
    regs[REG_RBP] = (uintptr_t)&stack[2];
    check_stops(&frame_pointer, caller);

    stack[0] = caller;
    FALLBACK_CTX(plt, text + 49);
    check_stops(&plt, caller);
    for (size_t i = 0; i < MOLD_ENTRY_COUNT; ++i) {
        FALLBACK_CTX(mold, mold_entries[i]);
        check_stops(&mold, caller);
        check_plt_query_stops(&mold, caller);
    }
    FALLBACK_CTX(vsyscall, 0xffffffffff600400ULL);
    check_stops(&vsyscall, caller);
    FALLBACK_CTX(null_call, 0);
    check_stops(&null_call, caller);
    FALLBACK_CTX(bad_call, 0x801);
    check_stops(&bad_call, caller);

    struct signal_frame interrupted = {0};
    CONTEXT_REGS(&interrupted.uc)[REG_RIP] = (greg_t)caller;
    CONTEXT_REGS(&interrupted.uc)[REG_RSP] = (uintptr_t)stack;
#ifndef __FreeBSD__
    CONTEXT_REGS(&interrupted.uc)[REG_CSGSFS] = 0x33;
#endif
    FALLBACK_CTX(sigreturn, text + 65);
    regs[REG_RSP] = (uintptr_t)&interrupted;
    check_stops(&sigreturn, caller);
#ifndef __FreeBSD__
    FALLBACK_CTX(sigreturn_after, text + 65 + 9);
    regs[REG_RSP] = (uintptr_t)&interrupted;
    check_stops(&sigreturn_after, caller);
#endif
#undef FALLBACK_CTX
}

struct lsda_provider {
    struct remote_ctx ctx;
    unw_word_t lsda;
    unsigned finds;
    uint8_t section[sizeof(expression_section)];
};

static int find_lsda_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi,
                               int need, void *arg) {
    struct lsda_provider *p = arg;
    ++p->finds;
    memcpy(p->section, expression_section, sizeof(expression_section));
    /* Replace DW_CFA_val_expression with DW_CFA_offset RIP, -8 so RS cache stores the row. */
    p->section[44] = 0x90;
    p->section[45] = 1;
    memset(p->section + 46, 0, 6);
    unw_dyn_info_t di = {
        .start_ip = 0x1100, .end_ip = 0x1150, .format = UNW_INFO_FORMAT_TABLE,
        .u.ti = {.segbase = 0, .table_data = (unw_word_t *)p->section,
                 .table_len = sizeof(p->section)},
    };
    int rc = UNW_OBJ(dwarf_search_unwind_table)(as, ip, &di, pi, need, arg);
    assert(rc == 0);
    pi->lsda = p->lsda;
    return 0;
}

static void test_proc_info_cache_invalidation(void) {
    unw_accessors_t acc = g_acc;
    acc.find_proc_info = find_lsda_proc_info;
    acc.put_unwind_info = NULL;
    unw_addr_space_t as = unw_create_addr_space(&acc, 0);
    assert(as);
    int policies[] = {UNW_CACHE_NONE, UNW_CACHE_GLOBAL, UNW_CACHE_PER_THREAD};
    for (size_t i = 0; i < sizeof(policies) / sizeof(policies[0]); ++i) {
        assert(unw_set_caching_policy(as, policies[i]) == 0);
        unw_flush_cache(as, 0, 0);
        struct lsda_provider p = {.lsda = 0x1000};
        CONTEXT_REGS(&p.ctx.uc)[REG_RIP] = 0x1120;
        CONTEXT_REGS(&p.ctx.uc)[REG_RSP] = 0x8000;
        unw_cursor_t cursor;
        unw_proc_info_t pi;
        assert(unw_init_remote(&cursor, as, &p) == 0);
        assert(unw_get_proc_info(&cursor, &pi) == 0 && pi.lsda == 0x1000);
        p.lsda = 0x2000;
        if (policies[i] == UNW_CACHE_NONE) {
            assert(unw_get_proc_info(&cursor, &pi) == 0 && pi.lsda == 0x2000);
            assert(p.finds == 2);
        } else {
            assert(unw_get_proc_info(&cursor, &pi) == 0 && pi.lsda == 0x1000);
            assert(p.finds == 1);
            unw_flush_cache(as, 0, 0);
            assert(unw_get_proc_info(&cursor, &pi) == 0 && pi.lsda == 0x2000);
            assert(p.finds == 2);
        }
    }
    unw_destroy_addr_space(as);
}

int main(void) {
    test_remote_jit();
    test_remote_jit_names();
    test_expression_lifetime();
    test_proc_info_cache_invalidation();

    /* A 64 KiB pthread stack is smaller than the embedded register-state
     * cache. Only creation runs here. Exercise the resulting space below. */
    pthread_attr_t attr;
    pthread_t thread;
    void *space;
    assert(pthread_attr_init(&attr) == 0);
    assert(pthread_attr_setstacksize(&attr, 64 * 1024) == 0);
    assert(pthread_create(&thread, &attr, create_space, &g_acc) == 0);
    assert(pthread_attr_destroy(&attr) == 0);
    assert(pthread_join(thread, &space) == 0);
    g_as = space;
    assert(g_as != NULL);
    assert(unw_set_caching_policy(g_as, UNW_CACHE_GLOBAL) == 0);
    test_remote_cache_size_cap();
    test_ip_writes();
    test_resume_writes();
    test_fallback_stops();

    /* 1. Multi-frame unwind across libc's bsearch() (perf dwarf-unwind pattern). */
    for (index_damage = INTACT; index_damage <= SHIFTED; ++index_damage) {
        found_compare = found_krava_3 = found_krava_2 = found_krava_1 = found_main = 0;
        assert(krava_1() > 0);
        assert(found_compare);
        assert(found_krava_3);
        assert(found_krava_2);
        assert(found_krava_1);
        assert(found_main);
    }
    index_damage = INTACT;
    test_failed_cfi_step();
    test_positive_find_proc_info();

    /* 2. DWARF expression recovery (DW_CFA_expression with implicit CFA) &
     *    out-of-range DW_CFA_register (r(1 << 58)) via upstream assembly. */
    assert(DW_CFA_expression_testcase(12, 1) == 0);
    assert(DW_CFA_expression_testcase(12, 2) == 111222333);
    assert(DW_CFA_register_testcase(12, 2) == 0);

    /* 3. Signal trampoline frame detection & unwinding back to interrupted caller. */
    check_signal_locations();
    check_restorer_boundaries();
    assert(trigger_signal_frame() == 1);
    assert(g_sig_saw_trampoline == 1);
    assert(g_sig_saw_sender == 1);
    /* Both the rt_sigreturn trampoline and the frame it interrupted are signal frames, as
       in libunwind; perf keeps the exact interrupted IP only when the latter reports > 0. */
    assert(g_sig_longest_run == 2);

    /* 4. RBP frame-pointer fallback when no CFI is available. */
    assert(rbp_outer() >= 1);
    assert(g_rbp_found_caller == 1);

    /* 4b. Step out of the legacy vsyscall page. */
    test_vsyscall_step();
    test_leaf_fallbacks();
    test_interrupted_plt();
    test_non_plt_frames();
    test_repeated_pop();
    test_page_edge_prologue();
    test_shstk_zeroed_return_slot();

    /* 5. The configured libunwind-x86_64.h has no public FP columns.
       test_aarch64_remote exercises the shared SysV trampoline with V0. */
    {
        struct remote_ctx ctx = {0};
        assert(capture_context(&ctx.uc) == 0);
        unw_cursor_t cursor;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        unw_fpreg_t readback = 42.0L;
        for (int reg = -1; reg <= UNW_X86_64_CFA + 1; ++reg) {
            assert(!unw_is_fpreg(reg));
            assert(unw_set_fpreg(&cursor, reg, 3.14L) == -UNW_EBADREG);
            assert(unw_get_fpreg(&cursor, reg, &readback) == -UNW_EBADREG);
        }
        assert(unw_get_fpreg(&cursor, INT_MIN, &readback) == -UNW_EBADREG);
        assert(unw_set_fpreg(&cursor, INT_MAX, 3.14L) == -UNW_EBADREG);
        assert(readback == 42.0L && fp_calls == 0);
    }

    /* 6. dlopen("libunwind-x86_64.so.11") pulls in libunwind.so.11 via DT_NEEDED
     *    so base symbols like _Ux86_64_getcontext resolve through its handle. */
    {
        void *h = dlopen("libunwind-x86_64.so.11", RTLD_LAZY);
        assert(h != NULL);
        void *sym = dlsym(h, "_Ux86_64_getcontext");
        assert(sym != NULL);
        /* A local-only query on a generic remote cursor cannot interpret
           the provider's opaque argument as a Linux ucontext. */
        int (*local_save)(unw_cursor_t *, int, unw_save_loc_t *) =
            dlsym(h, "_ULx86_64_get_save_loc");
        assert(local_save);
        struct remote_ctx ctx = {0};
        assert(capture_context(&ctx.uc) == 0);
        unw_cursor_t cursor;
        unw_save_loc_t loc;
        assert(unw_init_remote(&cursor, g_as, &ctx) == 0);
        assert(local_save(&cursor, UNW_X86_64_R12, &loc) == 0);
        assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_X86_64_R12);
        dlclose(h);
    }

    unw_destroy_addr_space(g_as);
    printf("PASS: Remote x86_64 unwind (bsearch CFI + DWARF expr + signal frame + RBP + FP validation + DT_NEEDED + RS cache)\n");
    return 0;
}
