// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

/*
 * A small stand-in for `perf record --call-graph dwarf` and `perf script` on x86-64, so
 * that scripts/verify-container-replay.sh can check container recordings without a perf
 * that is linked with libunwind.
 *
 *   container_replay record PID FILE
 *       Sample the registers and 16 KiB of stack of a process in another mount and PID
 *       namespace, and save them with its mappings and their build IDs.
 *   container_replay replay FILE ROOT
 *       Unwind the samples with the ELF files below ROOT and print one callchain per
 *       line, "name < name < ...". Like perf, use a file only if its build ID matches,
 *       and take the names of a stripped library from ROOT/usr/lib/debug/.build-id.
 *       Frames without a name are printed as "?".
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <libunwind-x86_64.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int _Ux86_64_dwarf_search_unwind_table(unw_addr_space_t as, unw_word_t ip, unw_dyn_info_t *di,
                                       unw_proc_info_t *pi, int need_unwind_info, void *arg);

enum { STACK = 16384, REGS = 17, SAMPLES = 200, MAPS = 64, ID = 20, DATA_PAGES = 256 };

/* AMD64 psABI v1.0 Figure 3.36 order, as perf register numbers (asm/perf_regs.h). */
static const int perf_regs[REGS] = {0, 3, 2, 1, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23, 8};

struct file {
    const uint8_t *data;
    size_t size;
};

struct map {
    uint64_t start, end, offset;
    uint8_t id[ID];
    char path[256];
    struct file file, debug; /* replay only */
};

struct sample {
    uint64_t regs[REGS];
    uint64_t size;
    uint8_t stack[STACK];
};

static struct {
    uint64_t maps, samples;
    struct map map[MAPS];
} head;
static struct sample samples[SAMPLES];

static void fail(const char *what)
{
    fprintf(stderr, "container_replay: %s: %s\n", what, strerror(errno));
    exit(1);
}

static struct file load(const char *path)
{
    struct file f = {NULL, 0};
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return f;
    if (!fstat(fd, &st) && st.st_size > (off_t)sizeof(Elf64_Ehdr)) {
        void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);

        if (p != MAP_FAILED && !memcmp(p, ELFMAG, SELFMAG))
            f = (struct file){p, (size_t)st.st_size};
    }
    close(fd);
    return f;
}

static const Elf64_Phdr *phdrs(const struct file *f, int *count)
{
    const Elf64_Ehdr *eh = (const void *)f->data;

    *count = f->data ? eh->e_phnum : 0;
    return f->data ? (const void *)(f->data + eh->e_phoff) : NULL;
}

static int build_id(const struct file *f, uint8_t out[ID])
{
    int n;
    const Elf64_Phdr *ph = phdrs(f, &n);

    for (int i = 0; i < n; i++) {
        if (ph[i].p_type != PT_NOTE)
            continue;
        for (uint64_t at = 0; at + sizeof(Elf64_Nhdr) <= ph[i].p_filesz;) {
            const Elf64_Nhdr *note = (const void *)(f->data + ph[i].p_offset + at);
            const uint8_t *name = (const uint8_t *)(note + 1);
            uint64_t desc = (note->n_namesz + 3) & ~3u;

            if (note->n_type == NT_GNU_BUILD_ID && note->n_namesz == 4 && !memcmp(name, "GNU", 4) &&
                note->n_descsz == ID) {
                memcpy(out, name + desc, ID);
                return 1;
            }
            at += sizeof(*note) + desc + ((note->n_descsz + 3) & ~3u);
        }
    }
    return 0;
}

static void record_maps(int pid)
{
    char path[512], line[1024];
    FILE *f;

    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f)
        fail(path);
    while (fgets(line, sizeof(line), f)) {
        struct map *m = &head.map[head.maps];

        if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %255s", &m->start, &m->end, &m->offset, m->path) != 4 ||
            m->path[0] != '/')
            continue;
        snprintf(path, sizeof(path), "/proc/%d/root%s", pid, m->path);
        struct file elf = load(path);

        if (!build_id(&elf, m->id)) {
            fprintf(stderr, "container_replay: %s has no build ID\n", path);
            exit(1);
        }
        if (++head.maps == MAPS)
            fail("too many mappings");
    }
    fclose(f);
}

static void copy_ring(const uint8_t *ring, uint64_t at, void *out, size_t size)
{
    for (size_t i = 0; i < size; i++)
        ((uint8_t *)out)[i] = ring[(at + i) % (DATA_PAGES * 4096)];
}

static void record_samples(int pid)
{
    struct perf_event_attr attr = {
        .type = PERF_TYPE_SOFTWARE,
        .size = sizeof(attr),
        .config = PERF_COUNT_SW_CPU_CLOCK,
        .sample_freq = 499,
        .freq = 1,
        .sample_type = PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER,
        .exclude_kernel = 1,
        .exclude_hv = 1,
        .sample_stack_user = STACK,
        .watermark = 1,
        .wakeup_watermark = 4 * STACK,
    };

    for (int i = 0; i < REGS; i++)
        attr.sample_regs_user |= 1ull << perf_regs[i];

    int fd = (int)syscall(SYS_perf_event_open, &attr, pid, -1, -1, PERF_FLAG_FD_CLOEXEC);

    if (fd < 0)
        fail("perf_event_open");
    struct perf_event_mmap_page *page =
        mmap(NULL, (DATA_PAGES + 1) * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);

    if (page == MAP_FAILED)
        fail("mmap of the ring buffer");
    const uint8_t *ring = (const uint8_t *)page + 4096;
    uint64_t tail = 0;

    for (int idle = 0; head.samples < SAMPLES && idle < 20;) {
        struct pollfd p = {.fd = fd, .events = POLLIN};

        poll(&p, 1, 100);
        uint64_t end = __atomic_load_n(&page->data_head, __ATOMIC_ACQUIRE);

        idle = end == tail ? idle + 1 : 0;
        while (tail < end && head.samples < SAMPLES) {
            struct perf_event_header h;
            /* perf_event_open(2): abi, the registers in bit order, then the stack's
             * size, its bytes, and the number of bytes that are valid. */
            uint64_t abi, regs[REGS], size, dyn;

            copy_ring(ring, tail, &h, sizeof(h));
            uint64_t at = tail + sizeof(h);

            tail += h.size;
            if (h.type != PERF_RECORD_SAMPLE)
                continue;
            copy_ring(ring, at, &abi, 8);
            if (abi != PERF_SAMPLE_REGS_ABI_64)
                continue;
            copy_ring(ring, at + 8, regs, sizeof(regs));
            at += 8 + sizeof(regs);
            copy_ring(ring, at, &size, 8);
            if (!size || size > STACK)
                continue;
            copy_ring(ring, at + 8 + size, &dyn, 8);
            struct sample *s = &samples[head.samples++];

            for (int i = 0; i < REGS; i++)
                s->regs[i] = regs[__builtin_popcountll(attr.sample_regs_user &
                                                       ((1ull << perf_regs[i]) - 1))];
            s->size = dyn < size ? dyn : size;
            copy_ring(ring, at + 8, s->stack, s->size);
        }
        __atomic_store_n(&page->data_tail, tail, __ATOMIC_RELEASE);
    }
    close(fd);
}

static struct map *find_map(uint64_t addr)
{
    for (uint64_t i = 0; i < head.maps; i++)
        if (addr >= head.map[i].start && addr < head.map[i].end)
            return &head.map[i];
    return NULL;
}

/* The ELF address of a mapped address: gABI Ch. 5, "Program Loading". */
static int elf_address(const struct map *m, uint64_t addr, uint64_t *out)
{
    uint64_t offset = addr - m->start + m->offset;
    int n;
    const Elf64_Phdr *ph = phdrs(&m->file, &n);

    for (int i = 0; i < n; i++) {
        if (ph[i].p_type == PT_LOAD && offset >= (ph[i].p_offset & ~4095ull) &&
            offset < ph[i].p_offset + ph[i].p_filesz) {
            *out = offset - ph[i].p_offset + ph[i].p_vaddr;
            return 1;
        }
    }
    return 0;
}

static int find_proc_info(unw_addr_space_t as, unw_word_t ip, unw_proc_info_t *pi, int need, void *arg)
{
    const struct map *m = find_map(ip);
    uint64_t vaddr;
    int n;

    if (!m || !elf_address(m, ip, &vaddr))
        return -UNW_ENOINFO;
    const Elf64_Phdr *ph = phdrs(&m->file, &n);

    for (int i = 0; i < n; i++) {
        if (ph[i].p_type != PT_GNU_EH_FRAME)
            continue;
        /* LSB Core 5.0 §10.6.2: version, encodings of the pointer, count and table. */
        const uint8_t *hdr = m->file.data + ph[i].p_offset;
        uint32_t count;

        if (hdr[0] != 1 || hdr[1] != 0x1b || hdr[2] != 0x03 || hdr[3] != 0x3b)
            return -UNW_ENOINFO;
        memcpy(&count, hdr + 8, 4);
        uint64_t base = ip - vaddr + ph[i].p_vaddr;
        /* An entry has 8 bytes and table_len counts 8-byte words. */
        unw_dyn_info_t di = {
            .start_ip = m->start,
            .end_ip = m->end,
            .format = UNW_INFO_FORMAT_REMOTE_TABLE,
            .u.rti = {.segbase = base, .table_data = base + 12, .table_len = count},
        };
        return _Ux86_64_dwarf_search_unwind_table(as, ip, &di, pi, need, arg);
    }
    return -UNW_ENOINFO;
}

static void put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
    (void)as, (void)pi, (void)arg;
}

static int get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
    (void)as, (void)addr, (void)arg;
    return -UNW_ENOINFO;
}

static int access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *value, int write, void *arg)
{
    const struct sample *s = arg;
    uint64_t sp = s->regs[UNW_X86_64_RSP];

    (void)as;
    if (write)
        return -UNW_EINVAL;
    if (addr >= sp && addr - sp + 8 <= s->size) {
        memcpy(value, s->stack + (addr - sp), 8);
        return 0;
    }
    const struct map *m = find_map(addr);
    uint64_t offset = m ? addr - m->start + m->offset : 0;

    if (!m || !m->file.data || offset + 8 > m->file.size)
        return -UNW_EINVAL;
    memcpy(value, m->file.data + offset, 8);
    return 0;
}

static int access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *value, int write, void *arg)
{
    (void)as;
    if (write || reg < 0 || reg >= REGS)
        return -UNW_EBADREG;
    *value = ((const struct sample *)arg)->regs[reg];
    return 0;
}

static int access_fpreg(unw_addr_space_t as, unw_regnum_t reg, unw_fpreg_t *value, int write, void *arg)
{
    (void)as, (void)reg, (void)value, (void)write, (void)arg;
    return -UNW_EINVAL;
}

static int resume(unw_addr_space_t as, unw_cursor_t *c, void *arg)
{
    (void)as, (void)c, (void)arg;
    return -UNW_EINVAL;
}

static int get_proc_name(unw_addr_space_t as, unw_word_t addr, char *buf, size_t size, unw_word_t *off,
                         void *arg)
{
    (void)as, (void)addr, (void)buf, (void)size, (void)off, (void)arg;
    return -UNW_ENOINFO;
}

static const char *function_name(const struct file *f, uint64_t vaddr)
{
    const Elf64_Ehdr *eh = (const void *)f->data;

    if (!eh)
        return NULL;
    const Elf64_Shdr *sh = (const void *)(f->data + eh->e_shoff);

    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB)
            continue;
        const Elf64_Sym *sym = (const void *)(f->data + sh[i].sh_offset);
        const char *strings = (const char *)f->data + sh[sh[i].sh_link].sh_offset;

        for (uint64_t j = 0; j < sh[i].sh_size / sizeof(*sym); j++)
            if (ELF64_ST_TYPE(sym[j].st_info) == STT_FUNC && vaddr - sym[j].st_value < sym[j].st_size)
                return strings + sym[j].st_name;
    }
    return NULL;
}

static void open_files(const char *root)
{
    for (uint64_t i = 0; i < head.maps; i++) {
        struct map *m = &head.map[i];
        char path[1024], hex[2 * ID + 1];
        uint8_t id[ID];

        snprintf(path, sizeof(path), "%s%s", root, m->path);
        m->file = load(path);
        if (m->file.data && (!build_id(&m->file, id) || memcmp(id, m->id, ID)))
            m->file = (struct file){NULL, 0};
        for (int j = 0; j < ID; j++)
            snprintf(hex + 2 * j, 3, "%02x", m->id[j]);
        snprintf(path, sizeof(path), "%s/usr/lib/debug/.build-id/%.2s/%s.debug", root, hex, hex + 2);
        m->debug = load(path);
    }
}

static void replay(void)
{
    unw_accessors_t accessors = {
        .find_proc_info = find_proc_info,
        .put_unwind_info = put_unwind_info,
        .get_dyn_info_list_addr = get_dyn_info_list_addr,
        .access_mem = access_mem,
        .access_reg = access_reg,
        .access_fpreg = access_fpreg,
        .resume = resume,
        .get_proc_name = get_proc_name,
    };
    unw_addr_space_t as = unw_create_addr_space(&accessors, 0);

    if (!as)
        fail("unw_create_addr_space");
    for (uint64_t i = 0; i < head.samples; i++) {
        unw_cursor_t cursor;
        int more = unw_init_remote(&cursor, as, &samples[i]);

        for (int depth = 0; depth < 64 && more >= 0; depth++) {
            unw_word_t ip = 0;
            uint64_t vaddr;

            unw_get_reg(&cursor, UNW_REG_IP, &ip);
            /* A return address can be the first byte after the calling function. */
            if (depth && unw_is_signal_frame(&cursor) <= 0)
                ip--;
            const struct map *m = find_map(ip);
            const char *name = NULL;

            if (m && elf_address(m, ip, &vaddr)) {
                name = function_name(&m->file, vaddr);
                if (!name)
                    name = function_name(&m->debug, vaddr);
            }
            printf("%s%s", depth ? " < " : "", name ? name : "?");
            more = unw_step(&cursor);
            if (!more)
                break;
        }
        putchar('\n');
    }
    unw_destroy_addr_space(as);
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "record")) {
        int pid = atoi(argv[2]);

        record_maps(pid);
        record_samples(pid);
        FILE *f = fopen(argv[3], "wb");

        if (!f || fwrite(&head, sizeof(head), 1, f) != 1 ||
            fwrite(samples, sizeof(samples[0]), head.samples, f) != head.samples || fclose(f))
            fail(argv[3]);
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "replay")) {
        FILE *f = fopen(argv[2], "rb");

        if (!f || fread(&head, sizeof(head), 1, f) != 1 || head.maps > MAPS || head.samples > SAMPLES ||
            fread(samples, sizeof(samples[0]), head.samples, f) != head.samples)
            fail(argv[2]);
        fclose(f);
        open_files(argv[3]);
        replay();
        return 0;
    }
    fprintf(stderr, "Usage: %s record PID FILE | replay FILE ROOT\n", argv[0]);
    return 2;
}
