/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* x86-64 walks through frames whose CFA, return address or %rbx is in an
   opmask or APX register (`x86-64-companion-extended`, AMD64 psABI §3.6.2:
   %k0-%k7 are DWARF columns 118-125 and %r16-%r31 are 130-145).
   - Synthesized cores hold both chains with two XSAVE layouts, an initial
     component, a thread record that is one byte short, and no layout note.
     The registers become unknown behind a signal frame.
   - A child stops inside the opmask chain and is walked with ptrace, then
     dies there and is walked from the kernel's core file. This needs AVX-512BW
     and, for the core, Linux 6.12 and a core_pattern of "core".
   - The public calls report none of these registers. An accessor other than
     the companion's own never sees a register number above UNW_REG_IP.
   --reference checks that the pinned libunwind ends both chains at the frame
   with its return address in such a register. */
#define _GNU_SOURCE
#include <assert.h>
#include <cpuid.h>
#include <elf.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/procfs.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <libunwind-coredump.h>
#include <libunwind-ptrace.h>

#define SAVED_RBX 0x1122334455667788
#define NT_XSAVE_LAYOUT 0x205 /* Linux UAPI linux/elf.h, NT_X86_XSAVE_LAYOUT */
enum { OPMASK = 5, APX = 19 }; /* Linux asm/fpu/types.h, enum xfeature */

/* GNU as takes DWARF column numbers in CFI, so this needs no APX support.
   Nothing executes the apx_* functions. */
__asm__(".text\n"
        ".globl mask_enter\n"
        ".type mask_enter,@function\n"
        "mask_enter:\n"
        ".cfi_startproc\n"
        "push %rbx\n"
        ".cfi_def_cfa_offset 16\n"
        ".cfi_offset %rbx, -16\n"
        "movabs $0x1122334455667788, %rbx\n"
        "call mask_cfa\n"
        "mask_enter_ret: pop %rbx\n"
        ".cfi_def_cfa_offset 8\n"
        ".cfi_restore %rbx\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size mask_enter,.-mask_enter\n"

        ".type mask_cfa,@function\n"
        "mask_cfa:\n"
        ".cfi_startproc\n"
        "lea 8(%rsp), %rax\n"
        "kmovq %rax, %k2\n"
        ".cfi_def_cfa 120, 0\n"
        "and $-64, %rsp\n"
        "call mask_ra\n"
        "mask_cfa_ret: kmovq %k2, %rax\n"
        "lea -8(%rax), %rsp\n"
        ".cfi_def_cfa %rsp, 8\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size mask_cfa,.-mask_cfa\n"

        ".type mask_ra,@function\n"
        "mask_ra:\n"
        ".cfi_startproc\n"
        "mov (%rsp), %rax\n"
        "kmovq %rax, %k1\n"
        ".cfi_register %rip, 119\n"
        "movq $0, (%rsp)\n"
        "call mask_leaf\n"
        "mask_ra_ret: kmovq %k1, %rax\n"
        "mov %rax, (%rsp)\n"
        ".cfi_offset %rip, -8\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size mask_ra,.-mask_ra\n"

        ".type mask_leaf,@function\n"
        "mask_leaf:\n"
        ".cfi_startproc\n"
        "kmovq %rbx, %k3\n"
        ".cfi_register %rbx, 121\n"
        "xor %ebx, %ebx\n"
        "int3\n"
        "mask_leaf_ip: kmovq %k3, %rbx\n"
        ".cfi_restore %rbx\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size mask_leaf,.-mask_leaf\n"

        ".type apx_enter,@function\n"
        "apx_enter:\n"
        ".cfi_startproc\n"
        "call apx_cfa\n"
        "apx_enter_ret: ret\n"
        ".cfi_endproc\n"
        ".size apx_enter,.-apx_enter\n"

        ".type apx_cfa,@function\n"
        "apx_cfa:\n"
        ".cfi_startproc\n"
        ".cfi_def_cfa 145, 0\n" /* %r31 */
        "call apx_ra\n"
        "apx_cfa_ret: ret\n"
        ".cfi_endproc\n"
        ".size apx_cfa,.-apx_cfa\n"

        ".type apx_ra,@function\n"
        "apx_ra:\n"
        ".cfi_startproc\n"
        ".cfi_def_cfa_offset 16\n"
        ".cfi_register %rip, 130\n" /* %r16 */
        "call apx_leaf\n"
        "apx_ra_ret: ret\n"
        ".cfi_endproc\n"
        ".size apx_ra,.-apx_ra\n"

        ".type apx_leaf,@function\n"
        "apx_leaf:\n"
        ".cfi_startproc\n"
        ".cfi_def_cfa_offset 24\n"
        ".cfi_offset 145, -16\n"
        ".cfi_same_value 130\n"
        "apx_leaf_ip: ret\n"
        ".cfi_endproc\n"
        ".size apx_leaf,.-apx_leaf\n"

        ".type apx_signal,@function\n"
        "apx_signal:\n"
        ".cfi_startproc\n"
        ".cfi_signal_frame\n"
        "apx_signal_ip: ret\n"
        ".cfi_endproc\n"
        ".size apx_signal,.-apx_signal\n");

void mask_enter(void);
extern const char mask_leaf_ip[], mask_ra_ret[], mask_cfa_ret[], mask_enter_ret[];
extern const char apx_leaf_ip[], apx_ra_ret[], apx_cfa_ret[], apx_enter_ret[];
extern const char apx_signal_ip[];

static const char *const mask_chain[4] = {mask_leaf_ip, mask_ra_ret, mask_cfa_ret, mask_enter_ret};
static const char *const apx_chain[4] = {apx_leaf_ip, apx_ra_ret, apx_cfa_ret, apx_enter_ret};
static const char *const signal_chain[4] = {apx_signal_ip, apx_ra_ret, apx_cfa_ret, apx_enter_ret};
enum chain { MASK_CHAIN, APX_CHAIN, SIGNAL_CHAIN };
static const char *const *const chains[] = {mask_chain, apx_chain, signal_chain};

/* Return how many frames of the chain the walk reports. */
static int walk(unw_accessors_t *accessors, void *arg, const char *const chain[4])
{
    unw_addr_space_t as = unw_create_addr_space(accessors, 0);
    unw_cursor_t c;
    int depth = 0;
    assert(as && unw_init_remote(&c, as, arg) == 0);
    do {
        unw_word_t ip, value;
        assert(unw_get_reg(&c, UNW_REG_IP, &ip) == 0);
        if (ip != (uintptr_t)chain[depth])
            break;
        for (int reg = 18; reg < 160; ++reg)
            assert(unw_get_reg(&c, reg, &value) == -UNW_EBADREG);
        ++depth;
    } while (depth < 4 && unw_step(&c) > 0);
    unw_destroy_addr_space(as);
    return depth;
}

/* mask_leaf keeps its caller's %rbx in %k3, and mask_enter saved it in memory. */
static void check_moved_rbx(unw_accessors_t *accessors, void *arg)
{
    unw_addr_space_t as = unw_create_addr_space(accessors, 0);
    unw_cursor_t c;
    unw_word_t value;
    unw_save_loc_t loc;
    assert(as && unw_init_remote(&c, as, arg) == 0);
    assert(unw_get_reg(&c, UNW_X86_64_RBX, &value) == 0 && value == 0);
    for (int depth = 1; depth < 4; ++depth) {
        assert(unw_step(&c) > 0);
        assert(unw_get_reg(&c, UNW_X86_64_RBX, &value) == 0 && value == SAVED_RBX);
        assert(unw_get_save_loc(&c, UNW_X86_64_RBX, &loc) == 0 && loc.type == UNW_SLT_NONE);
        assert(unw_set_reg(&c, UNW_X86_64_RBX, 1) < 0);
    }
    unw_destroy_addr_space(as);
}

static int public_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write,
                      void *core)
{
    assert(reg >= 0 && reg <= UNW_REG_IP);
    return _UCD_access_reg(as, reg, value, write, core);
}

static void emit(FILE *f, const void *bytes, size_t size)
{
    assert(fwrite(bytes, 1, size, f) == size);
}

static void note(FILE *f, const char *owner, unsigned kind, const void *data, size_t size)
{
    Elf64_Nhdr nh = {.n_namesz = strlen(owner) + 1, .n_descsz = size, .n_type = kind};
    emit(f, &nh, sizeof(nh));
    emit(f, owner, nh.n_namesz);
    emit(f, "\0\0", -nh.n_namesz % 4);
    emit(f, data, size);
    emit(f, "\0\0", -size % 4);
}

/* Linux UAPI asm/elf.h, struct x86_xfeat_component. */
struct layout { uint32_t type, size, offset, flags; };
/* Offsets of the opmasks and the APX registers, and the end of the image. */
struct offsets { unsigned opmask, apx, end; };

#define STACK 0x7ff000000000
static uint64_t stack[34];

static void thread(FILE *f, int pid, enum chain chain, struct offsets at, uint64_t present, size_t cut)
{
    static unsigned char state[4096];
    struct elf_prstatus status = {.pr_pid = pid, .pr_cursig = SIGTRAP};
    struct user_regs_struct regs = {.rsp = STACK, .rip = (uintptr_t)chains[chain][0]};
    uint64_t masks[8] = {0, (uintptr_t)mask_cfa_ret, STACK + 256, SAVED_RBX};
    uint64_t gprs[16] = {[0] = (uintptr_t)apx_cfa_ret, [15] = 0xbad};
    /* Intel SDM Vol. 1 §13.4 and Linux struct user_xstateregs. */
    const uint64_t enabled = 7 | 1 << OPMASK | 1 << APX;
    memcpy(&status.pr_reg, &regs, sizeof(regs));
    note(f, "CORE", NT_PRSTATUS, &status, sizeof(status));
    memset(state, 0xee, sizeof(state));
    memcpy(state + 464, &enabled, 8);
    memset(state + 512, 0, 64);
    memcpy(state + 512, &present, 8);
    memcpy(state + at.opmask, masks, sizeof(masks));
    memcpy(state + at.apx, gprs, sizeof(gprs));
    note(f, "LINUX", NT_X86_XSTATE, state, at.end - cut);
}

/* Three threads: complete, opmasks and APX registers in their initial state, and
   one byte short. */
static struct UCD_info *synthesize(enum chain chain, struct offsets at, int with_layout)
{
    enum { MAX = 16 };
    Elf64_Ehdr eh;
    Elf64_Phdr ph[MAX + 2] = {{.p_type = PT_NOTE, .p_align = 4}};
    struct { unsigned long count, page, range[MAX][3]; } files = {.page = 1};
    char exe[PATH_MAX], line[PATH_MAX + 128], path[] = "./extended-core-XXXXXX";
    const ssize_t len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    assert(len > 0);
    exe[len] = 0;
    FILE *f = fopen("/proc/self/exe", "rb");
    assert(f && fread(&eh, sizeof(eh), 1, f) == 1);
    fclose(f);
    /* Every file mapping of this program, without dumped bytes. */
    f = fopen("/proc/self/maps", "r");
    assert(f);
    while (fgets(line, sizeof(line), f)) {
        unsigned long start, end, offset;
        char name[PATH_MAX];
        if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %4095[^\n]", &start, &end, &offset, name) != 4 ||
            strcmp(name, exe))
            continue;
        assert(files.count < MAX);
        memcpy(files.range[files.count++], (unsigned long[]){start, end, offset}, 24);
        ph[files.count] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_vaddr = start,
                                       .p_memsz = end - start, .p_align = 1};
    }
    fclose(f);
    assert(files.count);
    const unsigned loads = files.count;
    memset(stack, 0, sizeof(stack));
    if (chain == SIGNAL_CHAIN) {
        stack[0] = (uintptr_t)apx_ra_ret;
    } else if (chain == APX_CHAIN) {
        stack[1] = STACK + 256; /* saved %r31 */
        stack[2] = (uintptr_t)apx_ra_ret;
        stack[31] = (uintptr_t)apx_enter_ret;
    } else {
        stack[0] = (uintptr_t)mask_ra_ret;
        stack[31] = (uintptr_t)mask_enter_ret;
    }
    eh.e_type = ET_CORE;
    eh.e_entry = eh.e_shoff = eh.e_shnum = eh.e_shstrndx = 0;
    eh.e_phoff = sizeof(eh);
    eh.e_phnum = loads + 2;
    int fd = mkstemp(path);
    assert(fd >= 0 && (f = fdopen(fd, "wb")));
    ph[0].p_offset = sizeof(eh) + sizeof(ph);
    assert(fseek(f, ph[0].p_offset, SEEK_SET) == 0);
    const uint64_t live = 1 << OPMASK | 1 << APX;
    thread(f, 100, chain, at, live, 0);
    thread(f, 101, chain, at, 0, 0);
    thread(f, 102, chain, at, live, 1);
    /* core(5), NT_FILE: count, page size, ranges and names. */
    char desc[sizeof(files) + MAX * PATH_MAX], *end = desc + 16 + 24 * loads;
    memcpy(desc, &files, sizeof(files));
    for (unsigned i = 0; i < loads; ++i)
        end = stpcpy(end, exe) + 1;
    note(f, "CORE", NT_FILE, desc, end - desc);
    if (with_layout) {
        const struct layout records[] = {
            {2, 256, 576, 0}, {OPMASK, 64, at.opmask, 0}, {APX, 128, at.apx, 0}};
        note(f, "LINUX", NT_XSAVE_LAYOUT, records, sizeof(records));
    }
    ph[0].p_filesz = ftell(f) - ph[0].p_offset;
    ph[loads + 1] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R, .p_offset = ftell(f),
                                 .p_vaddr = STACK, .p_filesz = sizeof(stack),
                                 .p_memsz = sizeof(stack), .p_align = 1};
    emit(f, stack, sizeof(stack));
    rewind(f);
    emit(f, &eh, sizeof(eh));
    emit(f, ph, sizeof(ph));
    assert(fclose(f) == 0);
    struct UCD_info *core = _UCD_create(path);
    assert(core && _UCD_get_num_threads(core) == 3 && unlink(path) == 0);
    return core;
}

static void select_pid(struct UCD_info *core, int pid)
{
    for (int i = 0; i < _UCD_get_num_threads(core); ++i) {
        _UCD_select_thread(core, i);
        if (_UCD_get_pid(core) == pid)
            return;
    }
    assert(!"no such thread");
}

static void check_synthesized(void)
{
    /* Intel processors place the APX registers in the area of the retired MPX state. */
    const struct offsets layouts[] = {{1088, 960, 1152}, {832, 2752, 2880}};
    unw_accessors_t foreign = _UCD_accessors;
    foreign.access_reg = public_reg;
    for (int apx = MASK_CHAIN; apx <= APX_CHAIN; ++apx) {
        const char *const *chain = chains[apx];
        for (unsigned i = 0; i < 2; ++i) {
            struct UCD_info *core = synthesize(apx, layouts[i], 1);
            select_pid(core, 100);
            assert(walk(&_UCD_accessors, core, chain) == 4);
            if (!apx)
                check_moved_rbx(&_UCD_accessors, core);
            assert(walk(&foreign, core, chain) == 2);
            select_pid(core, 101); /* the return address is zero */
            assert(walk(&_UCD_accessors, core, chain) == 2);
            select_pid(core, 102); /* only the last component is incomplete */
            assert(walk(&_UCD_accessors, core, chain) == (apx == (int)i ? 2 : 4));
            _UCD_destroy(core);
        }
        struct UCD_info *core = synthesize(apx, layouts[0], 0);
        select_pid(core, 100);
        assert(walk(&_UCD_accessors, core, chain) == 2);
        _UCD_destroy(core);
    }
    /* The values at the signal are unknown, so the current ones must not stand in. */
    struct UCD_info *core = synthesize(SIGNAL_CHAIN, layouts[0], 1);
    select_pid(core, 100);
    assert(walk(&_UCD_accessors, core, signal_chain) == 2);
    _UCD_destroy(core);
    puts("PASS: opmask and APX registers from synthesized cores");
}

static int has_opmasks(void)
{
    unsigned a, b, c, d, lo, hi;
    /* Intel SDM Vol. 1 §15.4: OSXSAVE, the opmask and ZMM state in XCR0, and AVX512BW. */
    if (!__get_cpuid(1, &a, &b, &c, &d) || !(c & bit_OSXSAVE))
        return 0;
    __asm__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return (lo & 0xe6) == 0xe6 && __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & bit_AVX512BW);
}

static void check_live(void)
{
    if (!has_opmasks()) {
        puts("SKIP: live opmask registers (no AVX-512BW)");
        return;
    }
    char dir[] = "./extended-live-XXXXXX";
    int status;
    assert(mkdtemp(dir));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        const struct rlimit unlimited = {RLIM_INFINITY, RLIM_INFINITY};
        if (chdir(dir) || ptrace(PTRACE_TRACEME, 0, 0, 0))
            _exit(1);
        setrlimit(RLIMIT_CORE, &unlimited);
        mask_enter();
        _exit(2);
    }
    assert(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
    void *upt = _UPT_create(pid);
    assert(upt && walk(&_UPT_accessors, upt, mask_chain) == 4);
    check_moved_rbx(&_UPT_accessors, upt);
    _UPT_destroy(upt);
    puts("PASS: opmask registers of a stopped process");

    assert(ptrace(PTRACE_CONT, pid, 0, SIGTRAP) == 0);
    assert(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGTRAP);
    char pattern[128] = "", core_path[sizeof(dir) + 32];
    FILE *f = fopen("/proc/sys/kernel/core_pattern", "r");
    assert(f && fgets(pattern, sizeof(pattern), f));
    fclose(f);
    snprintf(core_path, sizeof(core_path), "%s/core", dir);
    if (access(core_path, R_OK))
        snprintf(core_path, sizeof(core_path), "%s/core.%d", dir, pid);
    struct UCD_info *core = WCOREDUMP(status) && !strcmp(pattern, "core\n") ? _UCD_create(core_path) : NULL;
    if (!core) {
        puts("SKIP: opmask registers from a kernel core (core_pattern is not \"core\")");
    } else {
        assert(walk(&_UCD_accessors, core, mask_chain) == 4);
        check_moved_rbx(&_UCD_accessors, core);
        _UCD_destroy(core);
        puts("PASS: opmask registers from a kernel core");
    }
    unlink(core_path);
    assert(rmdir(dir) == 0);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--reference")) {
        for (int apx = MASK_CHAIN; apx <= APX_CHAIN; ++apx) {
            struct UCD_info *core = synthesize(apx, (struct offsets){1088, 960, 1152}, 1);
            select_pid(core, 100);
            assert(walk(&_UCD_accessors, core, chains[apx]) == 2);
            _UCD_destroy(core);
        }
        puts("PASS: walks that need an opmask or APX register end there");
        return 0;
    }
    assert(argc == 1);
    check_synthesized();
    check_live();
}
