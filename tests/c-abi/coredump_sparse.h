/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> */
/* Sparse-core helpers for coredump_frames.c, coredump_registers.c and
   test_coredump.c: map a shared file page, then check no PT_LOAD dumped it. */
#ifndef COREDUMP_SPARSE_H
#define COREDUMP_SPARSE_H

#include <assert.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

/* core(5): bit 3 selects file-backed shared mappings. Leave a readable
   shared page in the capture and save its address in the fixture oracle. */
static inline uintptr_t map_sparse_probe(int fd)
{
    char byte = 0;
    assert(write(fd, &byte, 1) == 1);
    void *p = mmap(NULL, 1, PROT_READ, MAP_SHARED, fd, 0);
    assert(p != MAP_FAILED && *(volatile const char *)p == byte);
    assert(lseek(fd, 0, SEEK_SET) == 0);
    return (uintptr_t)p;
}

static inline void check_sparse_probe(const char *core, uintptr_t address)
{
    /* ELF gABI program headers: only p_filesz bytes of a PT_LOAD are dumped.
       Some producers omit this program header entirely. */
    FILE *f = fopen(core, "rb");
    ElfW(Ehdr) eh;
    assert(address && f && fread(&eh, sizeof(eh), 1, f) == 1);
    assert(eh.e_phnum && eh.e_phnum < PN_XNUM && eh.e_phentsize == sizeof(ElfW(Phdr)));
    assert(fseek(f, (long)eh.e_phoff, SEEK_SET) == 0);
    for (unsigned i = 0; i < eh.e_phnum; ++i) {
        ElfW(Phdr) ph;
        assert(fread(&ph, sizeof(ph), 1, f) == 1);
        assert(ph.p_type != PT_LOAD || address < ph.p_vaddr ||
               address - ph.p_vaddr >= ph.p_filesz);
    }
    fclose(f);
}
#endif
