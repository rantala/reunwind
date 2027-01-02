/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* libunwind-coredump.so.0 on files with one thing wrong, for x86-64. The
 * fixture writes a small core with two threads and the ELF file that its
 * NT_FILE note names, then opens, walks and closes the core after changing each
 * byte of either file and with each length either can be cut to. _UCD_create
 * may reject the core. Otherwise every thread must end its walk with a
 * documented code before the step limit, except when the outer frame explicitly
 * preserves RIP. A failed step must leave the cursor alone and names must be
 * terminated. No mapping or descriptor may outlive its core.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <libunwind-coredump.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/procfs.h>
#include <sys/user.h>
#include <unistd.h>

enum {
    TEXT = 0x400000, CODE = 0x200, FUNCTION = 0x20, STACK = 0x7f0000, STACK_SIZE = 0x80,
    FILE_SIZE = 0x400, CORE_SIZE = 0x800, THREADS = 2, MAX_STEPS = 64,
};

struct file {
    uint8_t bytes[CORE_SIZE];
    size_t size;
    char path[PATH_MAX];
};

static void store(const struct file *f) {
    int fd = open(f->path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(fd >= 0 && write(fd, f->bytes, f->size) == (ssize_t)f->size && !close(fd));
}

static void store_byte(const struct file *f, size_t at, uint8_t value) {
    int fd = open(f->path, O_WRONLY | O_CLOEXEC);
    assert(fd >= 0 && pwrite(fd, &value, 1, at) == 1 && !close(fd));
}

/* ELF gABI chapter 4, with the program headers after the ELF header. */
static void elf_header(struct file *f, int type, int segments, size_t sections, int count) {
    Elf64_Ehdr ehdr = {
        .e_ident = {0x7f, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT},
        .e_type = type, .e_machine = EM_X86_64, .e_version = EV_CURRENT,
        .e_phoff = sizeof(ehdr), .e_ehsize = sizeof(ehdr), .e_phentsize = sizeof(Elf64_Phdr),
        .e_phnum = segments, .e_shoff = sections, .e_shentsize = sizeof(Elf64_Shdr),
        .e_shnum = count,
    };
    memcpy(f->bytes, &ehdr, sizeof(ehdr));
}

static void put32(uint8_t *at, uint32_t value) { memcpy(at, &value, sizeof(value)); }

/* A PIE with two functions: inner at CODE, called by outer after it. */
static size_t build_binary(struct file *f) {
    enum { HEADER = 0x100, FRAMES = 0x120, SYMBOLS = 0x260, STRINGS = 0x2c0, SECTIONS = 0x300 };
    uint8_t *m = f->bytes;
    elf_header(f, ET_DYN, 2, SECTIONS, 3);
    const Elf64_Phdr phdrs[] = {
        {.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_filesz = FILE_SIZE,
         .p_memsz = FILE_SIZE, .p_align = 0x1000},
        {.p_type = PT_GNU_EH_FRAME, .p_flags = PF_R, .p_offset = HEADER, .p_vaddr = HEADER,
         .p_filesz = 0x1c, .p_memsz = 0x1c, .p_align = 4},
    };
    memcpy(m + sizeof(Elf64_Ehdr), phdrs, sizeof(phdrs));

    /* LSB Core 5.0 section 10.6. The CIE is "zR" with pcrel | sdata4 pointers,
       CFA = rsp + 8 and RIP at CFA - 8. */
    static const uint8_t cie[] = {
        20, 0, 0, 0, 0, 0, 0, 0, 1, 'z', 'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0,
    };
    memcpy(m + FRAMES, cie, sizeof(cie));
    memcpy(m + HEADER, (const uint8_t[]){1, 0x1b, 0x03, 0x3b}, 4);
    put32(m + HEADER + 4, FRAMES - HEADER - 4);
    put32(m + HEADER + 8, 2);
    size_t outer_rule = 0;
    for (int i = 0; i < 2; ++i) {
        uint32_t at = FRAMES + sizeof(cie) + i * 20, start = CODE + i * FUNCTION;
        put32(m + at, 16);
        put32(m + at + 4, at + 4 - FRAMES);
        put32(m + at + 8, start - (at + 8));
        put32(m + at + 12, FUNCTION);
        /* DWARF 5 section 6.4.2: def_cfa_offset 16, and undefined RIP. */
        memcpy(m + at + 16, i ? "\0\x07\x10" : "\0\x0e\x10", 3);
        if (i)
            outer_rule = at + 17;
        put32(m + HEADER + 12 + 8 * i, start - HEADER);
        put32(m + HEADER + 16 + 8 * i, at - HEADER);
    }
    memset(m + CODE, 0x90, 2 * FUNCTION);

    const char strings[] = "\0inner\0outer";
    memcpy(m + STRINGS, strings, sizeof(strings));
    const Elf64_Sym symbols[] = {
        {0},
        {.st_name = 1, .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC), .st_shndx = 1,
         .st_value = CODE, .st_size = FUNCTION},
        {.st_name = 7, .st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC), .st_shndx = 1,
         .st_value = CODE + FUNCTION, .st_size = FUNCTION},
    };
    memcpy(m + SYMBOLS, symbols, sizeof(symbols));
    const Elf64_Shdr sections[] = {
        {0},
        {.sh_type = SHT_SYMTAB, .sh_offset = SYMBOLS, .sh_size = sizeof(symbols), .sh_link = 2,
         .sh_entsize = sizeof(*symbols), .sh_addralign = 8},
        {.sh_type = SHT_STRTAB, .sh_offset = STRINGS, .sh_size = sizeof(strings)},
    };
    memcpy(m + SECTIONS, sections, sizeof(sections));
    f->size = FILE_SIZE;
    return outer_rule;
}

static uint8_t *note(uint8_t *at, unsigned kind, const void *data, size_t size) {
    const Elf64_Nhdr header = {.n_namesz = 5, .n_descsz = size, .n_type = kind};
    memcpy(at, &header, sizeof(header));
    memcpy(at + sizeof(header), "CORE", 5);
    memcpy(at + sizeof(header) + 8, data, size);
    return at + sizeof(header) + 8 + ((size + 3) & ~(size_t)3);
}

/* Linux elfcore.h and the NT_FILE layout of fs/binfmt_elf.c. */
static void build_core(struct file *f, const char *binary) {
    const size_t start = sizeof(Elf64_Ehdr) + 3 * sizeof(Elf64_Phdr);
    uint8_t *m = f->bytes, *at = m + start;
    elf_header(f, ET_CORE, 3, 0, 0);
    for (int i = 0; i < THREADS; ++i) {
        struct elf_prstatus status = {.pr_pid = 100 + i, .pr_cursig = 11};
        struct user_regs_struct regs = {.rip = TEXT + CODE + i * FUNCTION + 4, .rsp = STACK};
        assert(sizeof(regs) == sizeof(status.pr_reg));
        memcpy(&status.pr_reg, &regs, sizeof(regs));
        at = note(at, NT_PRSTATUS, &status, sizeof(status));
    }
    struct {
        uint64_t count, page, start, end, offset;
        char path[256];
    } files = {1, 0x1000, TEXT, TEXT + 0x1000, 0, ""};
    assert(strlen(binary) < sizeof(files.path));
    strcpy(files.path, binary);
    at = note(at, NT_FILE, &files, 5 * 8 + strlen(binary) + 1);

    size_t stack = at - m;
    const uint64_t caller = TEXT + CODE + FUNCTION + 4;
    memcpy(at + 8, &caller, sizeof(caller));
    const Elf64_Phdr phdrs[] = {
        {.p_type = PT_NOTE, .p_offset = start, .p_filesz = stack - start, .p_align = 4},
        {.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = stack, .p_vaddr = TEXT,
         .p_memsz = 0x1000, .p_align = 1},
        {.p_type = PT_LOAD, .p_flags = PF_R | PF_W, .p_offset = stack, .p_vaddr = STACK,
         .p_filesz = STACK_SIZE, .p_memsz = STACK_SIZE, .p_align = 1},
    };
    memcpy(m + sizeof(Elf64_Ehdr), phdrs, sizeof(phdrs));
    f->size = stack + STACK_SIZE;
    assert(f->size <= sizeof(f->bytes));
}

struct result {
    int threads, steps[THREADS], named;
};

static struct result walk(unw_addr_space_t as, const char *path, bool repeat) {
    struct result result = {0};
    struct UCD_info *core = _UCD_create(path);
    assert(core || !repeat);
    if (!core)
        return result;
    result.threads = _UCD_get_num_threads(core);
    assert(!repeat || result.threads == THREADS);
    assert(result.threads >= 0 && result.threads <= THREADS);
    for (int i = 0; i < result.threads; ++i) {
        _UCD_select_thread(core, i);
        (void)_UCD_get_pid(core);
        (void)_UCD_get_cursig(core);
        unw_cursor_t cursor;
        int rc = unw_init_remote(&cursor, as, core);
        assert(rc <= 0 && rc >= -UNW_ENOINFO);
        while (rc >= 0 && result.steps[i] < MAX_STEPS) {
            unw_word_t ip, sp, next_ip, next_sp, offset;
            char name[8];
            memset(name, 'x', sizeof(name));
            assert(!unw_get_reg(&cursor, UNW_REG_IP, &ip));
            int has_sp = !unw_get_reg(&cursor, UNW_REG_SP, &sp);
            if (!unw_get_proc_name(&cursor, name, sizeof(name), &offset)) {
                assert(memchr(name, 0, sizeof(name)));
                result.named += !strcmp(name, i || result.steps[i] ? "outer" : "inner");
            }
            rc = unw_step(&cursor);
            assert(rc >= -UNW_ENOINFO);
            if (repeat && (i || result.steps[i])) {
                assert(ip == TEXT + CODE + FUNCTION + 4);
                assert(!unw_get_reg(&cursor, UNW_REG_IP, &next_ip) && next_ip == ip);
                assert(has_sp && !unw_get_reg(&cursor, UNW_REG_SP, &next_sp) && next_sp == sp + 8);
            }
            if (rc < 0) {
                assert(!unw_get_reg(&cursor, UNW_REG_IP, &next_ip) && ip == next_ip);
                assert(has_sp == !unw_get_reg(&cursor, UNW_REG_SP, &next_sp));
                assert(!has_sp || sp == next_sp);
            }
            if (rc <= 0)
                break;
            ++result.steps[i];
        }
        assert((result.steps[i] == MAX_STEPS) == repeat);
    }
    _UCD_destroy(core);
    return result;
}

static int entries(const char *path) {
    int count = 0;
    DIR *dir = opendir(path);
    assert(dir);
    while (readdir(dir))
        ++count;
    closedir(dir);
    return count;
}

static int intact(const struct result *r) {
    return r->threads == THREADS && r->steps[0] == 1 && r->steps[1] == 0 && r->named == 3;
}

int main(void) {
    static struct file binary, core;
    const char *tmp = getenv("TMPDIR");
    char dir[PATH_MAX / 2];
    snprintf(dir, sizeof(dir), "%s/damaged.XXXXXX", tmp ? tmp : "/tmp");
    assert(mkdtemp(dir));
    snprintf(binary.path, sizeof(binary.path), "%s/binary", dir);
    snprintf(core.path, sizeof(core.path), "%s/core", dir);
    const size_t outer_rule = build_binary(&binary);
    build_core(&core, binary.path);
    store(&binary);
    store(&core);

    unw_addr_space_t as = unw_create_addr_space(&_UCD_accessors, 0);
    assert(as && !unw_set_caching_policy(as, UNW_CACHE_NONE));
    struct result result = walk(as, core.path, false);
    assert(intact(&result));
    const int descriptors = entries("/proc/self/fd"), maps = entries("/proc/self/map_files");

    struct file *const files[] = {&core, &binary};
    for (int i = 0; i < 2; ++i) {
        struct file *f = files[i];
        unsigned walks = 0, rejected = 0, differ = 0;
        for (size_t at = 0; at < f->size; ++at) {
            const uint8_t original = f->bytes[at];
            const uint8_t values[] = {0xff, original + 1, original - 1, original ^ 0x80};
            for (size_t v = 0; v < sizeof(values); ++v) {
                store_byte(f, at, values[v]);
                /* DWARF 5 section 6.4.2.3: same_value instead of undefined RIP
                   makes outer its own caller, with CFA = rsp + 8. */
                bool repeat = f == &binary && at == outer_rule && values[v] == 0x08;
                result = walk(as, core.path, repeat);
                ++walks;
                rejected += !result.threads;
                differ += !intact(&result);
            }
            store_byte(f, at, original);
        }
        assert(differ > rejected && differ < walks);
        const size_t size = f->size;
        unsigned short_walks = 0;
        for (f->size = 0; f->size < size; ++f->size) {
            store(f);
            result = walk(as, core.path, false);
            short_walks += intact(&result);
        }
        /* Only the unused end of a file can go missing without a difference. */
        assert(short_walks < size / 4);
        store(f);
        result = walk(as, core.path, false);
        assert(intact(&result));
        printf("PASS: %s with one of %zu bytes changed: %u walks, %u differ, %u cores rejected\n",
               i ? "backing file" : "core", size, walks, differ, rejected);
    }
    assert(entries("/proc/self/fd") == descriptors);
    assert(entries("/proc/self/map_files") == maps);
    unw_destroy_addr_space(as);
    assert(!unlink(core.path) && !unlink(binary.path) && !rmdir(dir));
    return 0;
}
