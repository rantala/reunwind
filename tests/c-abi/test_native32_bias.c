/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */

/* Native ELF32 load-bias fixture for libunwind.so.11 and libunwind-<arch>.so.11 on i386
   and Arm under QEMU, and on FreeBSD armv7. It maps a synthetic image below its link address and checks the
   procedure bounds and that gp is the relocated DT_PLTGOT.
   - Raw and retained .debug_frame lookups relocate both endpoints under a
     negative bias and a high positive bias.
   - File-backed and iterator lookups both find the GOT. The iterator lookup is repeated
     with a live DT_PLTGOT already relocated by the loader, which must not be biased twice.
   - A data-relative FDE initial location resolves against that GOT, which is distinct
     from the .eh_frame_hdr address (`arm-dwarf-got` on Arm).
   - An excessive .eh_frame_hdr FDE count leaves the complete pair usable for both forms
     of ELF discovery, while unw_get_proc_info_in_range() fails with -UNW_EBADFRAME.
   With an argument (`--pinned`) only the relocated-GOT iterator lookup runs, because the
   pin sees the synthetic object only through the iterator. */

#define _GNU_SOURCE
#include <assert.h>
#include <libunwind.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

/* System V gABI Ch. 4–5. Map a synthetic ELF32 image below its link
   address. The file and the iterator describe the same runtime bytes. */
enum { SHIFT = 0x10000, CODE = 0x200, GOT = 0x300, SIZE = 0x400 };
struct image {
    Elf32_Ehdr eh;
    Elf32_Phdr ph[3];
    Elf32_Dyn dyn[2];
    uint32_t header[5];
    uint32_t frame[11];
};
#define OFF(member) offsetof(struct image, member)
static const struct image *mapped;

static int iterate(unw_iterate_phdr_callback_t visit, void *arg)
{
    struct dl_phdr_info info = {
        .dlpi_name = "bias",
        .dlpi_addr = -SHIFT,
        .dlpi_phdr = mapped->ph,
        .dlpi_phnum = 3,
    };
    return visit(&info, sizeof(info), arg);
}

/* GNU/Linux i386 and Arm libunwind.abi, struct elf_dyn_info. */
struct elf_dyn_info {
    struct { void *image; size_t size; } ei;
    unw_dyn_info_t di_cache, di_debug;
#ifdef __arm__
    unw_dyn_info_t di_arm;
#endif
};
extern int UNW_OBJ(dwarf_find_unwind_table)(struct elf_dyn_info *, unw_addr_space_t,
                                             const char *, unw_word_t, unw_word_t, unw_word_t);
extern int UNW_OBJ(dwarf_search_unwind_table)(unw_addr_space_t, unw_word_t, unw_dyn_info_t *,
                                              unw_proc_info_t *, int, void *);

static void check_debug_bias(Elf32_Ehdr eh, uint32_t bias)
{
    /* System V gABI Ch. 4–5 and DWARF 5 §6.4.1. The FDE describes
       [0x1000,0x1010) and the image is supplied in host memory. */
    struct debug_elf {
        Elf32_Ehdr eh;
        Elf32_Phdr load;
        Elf32_Shdr sections[3];
        char names[32];
        uint32_t frame[8];
    } file = {
        .eh = eh,
        .load = {PT_LOAD, 0, 0x1000, 0, sizeof(file), sizeof(file), PF_R | PF_X, 1},
        .names = "\0.shstrtab\0.debug_frame",
        .sections = {
            {0},
            {.sh_name = 1, .sh_type = SHT_STRTAB, .sh_offset = offsetof(struct debug_elf, names),
             .sh_size = sizeof(file.names)},
            {.sh_name = 11, .sh_type = SHT_PROGBITS, .sh_offset = offsetof(struct debug_elf, frame),
             .sh_size = sizeof(file.frame)},
        },
        .frame = {12, UINT32_MAX, 0x7c010001,
#ifdef __arm__
                  14, /* AADWARF32 §3.1, LR */
#else
                  8, /* Intel386 psABI §2.4.2, EIP */
#endif
                  12, 0, 0x1000, 16},
    };
    file.eh.e_phnum = 1;
    file.eh.e_shoff = offsetof(struct debug_elf, sections);
    file.eh.e_shentsize = sizeof(Elf32_Shdr);
    file.eh.e_shnum = 3;
    file.eh.e_shstrndx = 1;
    unw_word_t ip = 0x1000 + bias;
    struct elf_dyn_info image = {.ei = {&file, sizeof(file)}, .di_debug.format = -1};
    unw_addr_space_t as = unw_local_addr_space;
    assert(UNW_OBJ(dwarf_find_unwind_table)(&image, as, NULL, ip, 0, ip) == 1);
    assert(image.di_debug.format == UNW_INFO_FORMAT_TABLE && image.di_debug.u.ti.segbase == bias);
    unw_dyn_info_t raw = {.format = UNW_INFO_FORMAT_TABLE, .start_ip = ip, .end_ip = ip + 32,
        .u.ti = {.segbase = bias, .table_len = sizeof(file.frame), .table_data = file.frame}};
    unw_dyn_info_t *tables[] = {&raw, &image.di_debug};
    for (unsigned i = 0; i < 2; ++i) {
        unw_proc_info_t pi = {0};
        assert(UNW_OBJ(dwarf_search_unwind_table)(as, ip + 15, tables[i], &pi, 1, NULL) == 0);
        assert(pi.start_ip == ip && pi.end_ip == ip + 16);
        assert(UNW_OBJ(dwarf_search_unwind_table)(as, ip + 16, tables[i], &pi, 0, NULL) == -UNW_ENOINFO);
    }
}

static void check_info(void)
{
    unw_word_t base = (unw_word_t)mapped;
    unw_proc_info_t pi = {0};
    assert(unw_get_proc_info_by_ip(unw_local_addr_space, base + CODE, &pi, NULL) == 0);
    assert(pi.start_ip == base + CODE && pi.end_ip == base + CODE + 16);
    assert(pi.gp == base + GOT);
}

int main(int argc, char **argv)
{
    (void)argv;
    char path[] = "/tmp/ru-bias-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && ftruncate(fd, SIZE) == 0);
    mapped = mmap(NULL, SIZE, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    assert(mapped != MAP_FAILED && (uintptr_t)mapped <= UINT32_MAX - SHIFT - SIZE);
    uint32_t linked = (uintptr_t)mapped + SHIFT;
    struct image image = {
        .eh = {
            .e_ident = {ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3, ELFCLASS32, ELFDATA2LSB, EV_CURRENT},
            .e_type = ET_DYN, .e_version = EV_CURRENT, .e_ehsize = sizeof(Elf32_Ehdr),
            .e_phoff = OFF(ph), .e_phnum = 3, .e_phentsize = sizeof(Elf32_Phdr),
#ifdef __arm__
            .e_machine = EM_ARM,
#else
            .e_machine = EM_386,
#endif
        },
        .ph = {
            {PT_LOAD, 0, linked, 0, SIZE, SIZE, PF_R | PF_X, 1},
            {PT_DYNAMIC, OFF(dyn), linked + OFF(dyn), 0, sizeof(image.dyn), sizeof(image.dyn), PF_R, 4},
            {PT_GNU_EH_FRAME, OFF(header), linked + OFF(header), 0,
             sizeof(image.header), sizeof(image.header), PF_R, 4},
        },
        .dyn = {{DT_PLTGOT, {.d_ptr = linked + GOT}}, {DT_NULL, {0}}},
        /* LSB Core 5.0 §10.6.2: pcrel header pointer, one datarel sdata4 pair. */
        .header = {0x3b031b01, OFF(frame) - OFF(header) - 4, 1,
                   CODE - OFF(header), OFF(frame) + 20 - OFF(header)},
        /* DWARF 5 §6.4 and LSB §10.5: zR, pcrel sdata4 and a 16-byte range.
           AADWARF32 §3.1 uses LR (14), Intel386 psABI §2.4.2 uses EIP (8). */
        .frame = {16, 0, 0x00527a01,
#ifdef __arm__
                  0x010e7c01,
#else
                  0x01087c01,
#endif
                  0x1b, 16, 24, CODE - OFF(frame) - 28, 16, 0, 0},
    };
    assert(pwrite(fd, &image, sizeof(image), 0) == sizeof(image));

    /* Only the iterator exposes a synthetic object to the pinned loader. */
    if (argc == 1) {
        check_debug_bias(image.eh, 0xffffff00U);
        check_debug_bias(image.eh, 0xf7000000U);
        check_info();
        /* LSB Core 5.0 §10.5.1. The FDE's datarel | sdata4 initial PC
           uses the relocated GOT (arm-dwarf-got), not the header. */
        struct elf_dyn_info edi = {.ei = {(void *)mapped, SIZE}};
        unw_word_t base = (uintptr_t)mapped;
        assert(UNW_OBJ(dwarf_find_unwind_table)(&edi, unw_local_addr_space, NULL,
                                                base, 0, base + CODE) == 1);
        assert(edi.di_cache.gp == base + GOT && edi.di_cache.u.rti.segbase == base + OFF(header));
        image.frame[4] = 0x3b;
        image.frame[7] = CODE - GOT;
        assert(pwrite(fd, image.frame, sizeof(image.frame), OFF(frame)) == sizeof(image.frame));
        unw_proc_info_t indexed = {0};
        assert(UNW_OBJ(dwarf_search_unwind_table)(unw_local_addr_space, base + CODE,
                                                  &edi.di_cache, &indexed, 1, NULL) == 0);
        assert(indexed.start_ip == base + CODE && indexed.gp == base + GOT);
        /* LSB Core 5.0 §10.6.2. The single pair fits PT_GNU_EH_FRAME.
           ELF discovery and the explicit range API use it despite an
           excessive count. */
        image.header[2] = 2;
        assert(pwrite(fd, image.header, sizeof(image.header), OFF(header)) == sizeof(image.header));
        unw_flush_cache(unw_local_addr_space, 0, 0);
        check_info();
        /* The range API has no GOT, so give the FDE its pcrel encoding back. */
        image.frame[4] = 0x1b;
        image.frame[7] = CODE - OFF(frame) - 28;
        assert(pwrite(fd, image.frame, sizeof(image.frame), OFF(frame)) == sizeof(image.frame));
        unw_word_t ip = (uintptr_t)mapped + CODE;
        unw_proc_info_t pi;
        assert(unw_get_proc_info_in_range(ip, ip + 16, (uintptr_t)mapped->header,
                                          sizeof(image.header), 0, 0, unw_local_addr_space,
                                          ip, &pi, 0, NULL) == 0);
        assert(pi.start_ip == ip);
    }
    unw_set_iterate_phdr_function(unw_local_addr_space, iterate);
    if (argc == 1)
        check_info();
    /* The pinned glibc iterator expects the loader to have relocated
       DT_PLTGOT already. Also check that we do not apply the bias twice.
       The loader of FreeBSD never relocates it. */
#ifndef __FreeBSD__
    image.dyn[0].d_un.d_ptr = (uintptr_t)mapped + GOT;
    assert(pwrite(fd, image.dyn, sizeof(image.dyn), OFF(dyn)) == sizeof(image.dyn));
    assert(close(fd) == 0);
    unw_flush_cache(unw_local_addr_space, 0, 0);
    check_info();
#else
    assert(close(fd) == 0);
#endif
    assert(munmap((void *)mapped, SIZE) == 0 && unlink(path) == 0);
    return 0;
}
