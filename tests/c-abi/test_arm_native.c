/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Mixed Arm and Thumb local walk on native armhf under QEMU, built with -marm and
   -mthumb against the local libunwind.so.11 and the generic libunwind-arm.so.11,
   using the frames in arm_native_frames.S.
   - --exidx or --dwarf: from a capture below a Thumb child and an Arm parent,
     check IP, SP, procedure info, name and ELF file, then step to the Thumb
     return and, with the method word forced, to the Arm return, checking SP
     and the saved r4. The printed offsets are compared with libunwind.
   - --vfp: an assembled `vmov s0, lr` frame clears LR and declares
     `.cfi_register 14, 64`. A DWARF step must recover the caller from D0
     (`arm-vfp-register-source`), and D8 from D9 with its value, writes and
     save location in the captured D9. */

#include <assert.h>
#include <libunwind.h>
#include <stdio.h>
#include <string.h>

#include "test_alloc.h"

struct frames { unw_word_t arm_sp, thumb_sp; };
extern void arm_parent(struct frames *);
extern unw_word_t arm_vfp_return(unw_context_t *);
extern const char arm_return[], thumb_return[];
/* Exported by the Arm ABI in each library. The method bits are part of
   libunwind's Arm unwinding interface. */
extern int UNW_OBJ(unwind_method);
enum { METHOD_DWARF = 1, METHOD_EXIDX = 4 };
static int dwarf;

static unw_word_t read_reg(unw_cursor_t *cursor, int reg)
{
    unw_word_t result;
    assert(unw_get_reg(cursor, reg, &result) == 0);
    return result;
}

__attribute__((noinline)) void arm_capture(const struct frames *frames)
{
    unw_context_t ctx = {0};
    unw_cursor_t cursor;
    assert(unw_getcontext(&ctx) == 0);
    assert(unw_init_local(&cursor, &ctx) == 0);
    assert(read_reg(&cursor, UNW_REG_IP) == ctx.regs[UNW_ARM_R15]);
    assert(read_reg(&cursor, UNW_REG_SP) == ctx.regs[UNW_ARM_R13]);
    unw_word_t ip = read_reg(&cursor, UNW_REG_IP), offset;
    unw_proc_info_t proc;
    const size_t name_len = 256;
    char *name = test_alloc(name_len);
    const size_t image_len = 512;
    char *image = test_alloc(image_len);
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, ip, &proc, NULL) == 0);
    assert(proc.start_ip <= ip && ip < proc.end_ip);
    assert(unw_get_proc_name(&cursor, name, name_len, &offset) == 0);
    assert(strcmp(name, "arm_capture") == 0);
    free(name);
    assert(unw_get_elf_filename_by_ip(unw_local_addr_space, ip, image, image_len,
                                      &offset, NULL) == 0);
    assert(image[0] && offset > 0);
    free(image);
    assert(unw_step(&cursor) == 1);
    unw_word_t pc = read_reg(&cursor, UNW_REG_IP);
    assert(pc == ((unw_word_t)thumb_return | 1));
    assert(read_reg(&cursor, UNW_REG_SP) == frames->thumb_sp);
    assert(read_reg(&cursor, UNW_ARM_R4) == 73);
    int previous = UNW_OBJ(unwind_method);
    UNW_OBJ(unwind_method) = dwarf ? METHOD_DWARF : METHOD_EXIDX;
    assert(unw_step(&cursor) == 1);
    UNW_OBJ(unwind_method) = previous;
    assert(read_reg(&cursor, UNW_REG_IP) == (unw_word_t)arm_return);
    assert(read_reg(&cursor, UNW_REG_SP) == frames->arm_sp);
    assert(read_reg(&cursor, UNW_ARM_R4) == 42);
    printf("thumb +%lu arm +%lu sp +%lu\n",
           (unsigned long)(pc - (unw_word_t)arm_parent),
           (unsigned long)((unw_word_t)arm_return - (unw_word_t)arm_parent),
           (unsigned long)(frames->arm_sp - frames->thumb_sp));
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--vfp") == 0) {
        unw_context_t ctx = {0};
        unw_cursor_t cursor;
        unw_word_t caller = arm_vfp_return(&ctx);
        assert(caller && ctx.regs[UNW_ARM_R14] == 0);
        assert((unw_word_t)ctx.fpregs[0] == caller);
        UNW_OBJ(unwind_method) = METHOD_DWARF;
        assert(unw_init_local(&cursor, &ctx) == 0);
        assert(unw_step(&cursor) == 1);
        assert(read_reg(&cursor, UNW_REG_IP) == caller);
        unw_fpreg_t value;
        unw_save_loc_t loc;
        ctx.fpregs[9] = UINT64_C(0x4029000000000000); /* 12.5 */
        assert(unw_get_fpreg(&cursor, UNW_ARM_D8, &value) == 0 && value == 12.5L);
        assert(unw_set_fpreg(&cursor, UNW_ARM_D8, 73.0L) == 0);
        assert(ctx.fpregs[9] == UINT64_C(0x4052400000000000) && ctx.fpregs[8] == 0);
        assert(unw_get_save_loc(&cursor, UNW_ARM_D8, &loc) == 0);
#ifdef UNW_LOCAL_ONLY
        assert(loc.type == UNW_SLT_MEMORY && loc.u.addr == (unw_word_t)&ctx.fpregs[9]);
#else
        assert(loc.type == UNW_SLT_REG && loc.u.regnum == UNW_ARM_S0 + 9);
#endif
        /* D9 itself has no rule and stays unlisted. */
        assert(unw_get_fpreg(&cursor, UNW_ARM_D8 + 1, &value) < 0);
        return 0;
    }
    struct frames frames;
    dwarf = argc == 2 && strcmp(argv[1], "--dwarf") == 0;
    arm_parent(&frames);
    return 0;
}
