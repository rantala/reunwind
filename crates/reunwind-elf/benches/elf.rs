// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>

//! Criterion benchmarks for `reunwind-elf` and `CoreFile`.

use core::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use reunwind_elf::corefile::CoreFile;
use reunwind_elf::{
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELF64_SHDR_SIZE, ELF64_SYM_SIZE, ELFCLASS64, ELFDATA2LSB,
};

fn fail(msg: &str) -> ! {
    eprintln!("benchmark assertion failed: {msg}");
    std::process::exit(1);
}

fn check(cond: bool, msg: &str) {
    if !cond {
        fail(msg);
    }
}

// ET_CORE = 4, ET_DYN = 3 (System V gABI Ch. 4).
const ET_CORE: u16 = 4;
const EM_X86_64: u16 = 62;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const STB_GLOBAL: u8 = 1;
const STT_NOTYPE: u8 = 0;
const STT_FUNC: u8 = 2;
const DT_NULL: u64 = 0;
const DT_PLTGOT: u64 = 3;

struct ShdrSpec {
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

fn push_shdr(out: &mut Vec<u8>, spec: ShdrSpec) {
    let mut s = [0u8; ELF64_SHDR_SIZE];
    s[0..4].copy_from_slice(&spec.name.to_le_bytes());
    s[4..8].copy_from_slice(&spec.sh_type.to_le_bytes());
    s[8..16].copy_from_slice(&spec.flags.to_le_bytes());
    s[16..24].copy_from_slice(&spec.addr.to_le_bytes());
    s[24..32].copy_from_slice(&spec.offset.to_le_bytes());
    s[32..40].copy_from_slice(&spec.size.to_le_bytes());
    s[40..44].copy_from_slice(&spec.link.to_le_bytes());
    s[56..64].copy_from_slice(&spec.entsize.to_le_bytes());
    out.extend_from_slice(&s);
}

fn push_phdr(
    out: &mut Vec<u8>,
    p_type: u32,
    p_flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
) {
    let mut p = [0u8; ELF64_PHDR_SIZE];
    p[0..4].copy_from_slice(&p_type.to_le_bytes());
    p[4..8].copy_from_slice(&p_flags.to_le_bytes());
    p[8..16].copy_from_slice(&offset.to_le_bytes());
    p[16..24].copy_from_slice(&vaddr.to_le_bytes());
    p[32..40].copy_from_slice(&filesz.to_le_bytes());
    p[40..48].copy_from_slice(&memsz.to_le_bytes());
    out.extend_from_slice(&p);
}

fn build_elf_2048_syms() -> Vec<u8> {
    const SYMS: usize = 2048;
    let mut strtab = vec![0u8];
    let mut symtab = Vec::with_capacity(SYMS * ELF64_SYM_SIZE);
    let target_idx = SYMS - 17;
    for i in 0..SYMS {
        let mut entry = [0u8; ELF64_SYM_SIZE];
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(format!("fn_{i:04}").as_bytes());
        strtab.push(0);
        let st_type = if i % 2 == 0 || i == target_idx {
            STT_FUNC
        } else {
            STT_NOTYPE
        };
        let value = 0x10_000u64 + (i as u64) * 0x40;
        let size = 0x30u64;
        entry[0..4].copy_from_slice(&name_off.to_le_bytes());
        entry[4] = (STB_GLOBAL << 4) | st_type;
        entry[6..8].copy_from_slice(&1u16.to_le_bytes()); // shndx = .text
        entry[8..16].copy_from_slice(&value.to_le_bytes());
        entry[16..24].copy_from_slice(&size.to_le_bytes());
        symtab.extend_from_slice(&entry);
    }

    let mut shstrtab = vec![0u8];
    let text_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let symtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let strtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let shstr_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let mut dyn_bytes = Vec::with_capacity(32);
    dyn_bytes.extend_from_slice(&DT_PLTGOT.to_le_bytes());
    dyn_bytes.extend_from_slice(&0x200_000u64.to_le_bytes());
    dyn_bytes.extend_from_slice(&DT_NULL.to_le_bytes());
    dyn_bytes.extend_from_slice(&0u64.to_le_bytes());

    let ph_off = ELF64_EHDR_SIZE as u64;
    let ph_count = 3u16;
    let mut out = vec![0u8; ELF64_EHDR_SIZE];
    push_phdr(&mut out, PT_LOAD, 5, 0, 0x10_000, 0x20_000, 0x20_000);
    push_phdr(&mut out, PT_GNU_EH_FRAME, 4, 0x100, 0x10_100, 0x40, 0x40);
    let dyn_off = (out.len() + ELF64_PHDR_SIZE) as u64;
    push_phdr(
        &mut out,
        PT_DYNAMIC,
        6,
        dyn_off,
        0x10_000 + dyn_off,
        dyn_bytes.len() as u64,
        dyn_bytes.len() as u64,
    );
    out.extend_from_slice(&dyn_bytes);

    let sym_off = out.len() as u64;
    out.extend_from_slice(&symtab);
    let str_off = out.len() as u64;
    out.extend_from_slice(&strtab);
    let shstr_off = out.len() as u64;
    out.extend_from_slice(&shstrtab);

    let sh_off = out.len() as u64;
    push_shdr(
        &mut out,
        ShdrSpec {
            name: 0,
            sh_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: text_name,
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            addr: 0x10_000,
            offset: 0,
            size: 0x20_000,
            link: 0,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: symtab_name,
            sh_type: SHT_SYMTAB,
            flags: 0,
            addr: 0,
            offset: sym_off,
            size: symtab.len() as u64,
            link: 3,
            entsize: ELF64_SYM_SIZE as u64,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: strtab_name,
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: str_off,
            size: strtab.len() as u64,
            link: 0,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: shstr_name,
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: shstr_off,
            size: shstrtab.len() as u64,
            link: 0,
            entsize: 0,
        },
    );

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&ph_off.to_le_bytes());
    out[40..48].copy_from_slice(&sh_off.to_le_bytes());
    out[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    out[56..58].copy_from_slice(&ph_count.to_le_bytes());
    out[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
    out[60..62].copy_from_slice(&5u16.to_le_bytes());
    out[62..64].copy_from_slice(&4u16.to_le_bytes());
    out
}

fn build_elf_32_shdrs_debug_frame() -> Vec<u8> {
    const SHDRS: usize = 32;
    let mut shstrtab = vec![0u8];
    let mut names = Vec::with_capacity(SHDRS);
    names.push(0u32);
    for i in 1..(SHDRS - 2) {
        names.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(format!(".sec_{i:02}").as_bytes());
        shstrtab.push(0);
    }
    let dbg_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".debug_frame\0");
    names.push(dbg_name);
    let shstr_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    names.push(shstr_name);

    let mut out = vec![0u8; ELF64_EHDR_SIZE];
    let dbg_off = out.len() as u64;
    out.extend_from_slice(&[0u8; 64]);
    let shstr_off = out.len() as u64;
    out.extend_from_slice(&shstrtab);
    let sh_off = out.len() as u64;
    push_shdr(
        &mut out,
        ShdrSpec {
            name: 0,
            sh_type: 0,
            flags: 0,
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            entsize: 0,
        },
    );
    for &name in &names[1..SHDRS - 2] {
        push_shdr(
            &mut out,
            ShdrSpec {
                name,
                sh_type: SHT_PROGBITS,
                flags: SHF_ALLOC,
                addr: 0,
                offset: 0,
                size: 0,
                link: 0,
                entsize: 0,
            },
        );
    }
    push_shdr(
        &mut out,
        ShdrSpec {
            name: dbg_name,
            sh_type: SHT_PROGBITS,
            flags: 0,
            addr: 0,
            offset: dbg_off,
            size: 64,
            link: 0,
            entsize: 0,
        },
    );
    push_shdr(
        &mut out,
        ShdrSpec {
            name: shstr_name,
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: shstr_off,
            size: shstrtab.len() as u64,
            link: 0,
            entsize: 0,
        },
    );

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1;
    out[16..18].copy_from_slice(&3u16.to_le_bytes());
    out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&sh_off.to_le_bytes());
    out[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    out[58..60].copy_from_slice(&(ELF64_SHDR_SIZE as u16).to_le_bytes());
    out[60..62].copy_from_slice(&(SHDRS as u16).to_le_bytes());
    out[62..64].copy_from_slice(&((SHDRS - 1) as u16).to_le_bytes());
    out
}

fn build_core_256_loads() -> Vec<u8> {
    const LOADS: usize = 256;
    const SEG_SIZE: usize = 64;
    let ph_count = LOADS + 1;
    let payload_off = ELF64_EHDR_SIZE + ph_count * ELF64_PHDR_SIZE;
    let mut out = vec![0u8; ELF64_EHDR_SIZE];
    push_phdr(&mut out, PT_NOTE, 0, 0, 0, 0, 0);
    for i in 0..LOADS {
        let off = (payload_off + i * SEG_SIZE) as u64;
        let vaddr = 0x100_000u64 + (i as u64) * 0x1000;
        push_phdr(&mut out, PT_LOAD, 4, off, vaddr, SEG_SIZE as u64, 0x1000);
    }
    let mut payload = vec![0u8; LOADS * SEG_SIZE];
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    out.extend_from_slice(&payload);

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1;
    out[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
    out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    out[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    out[56..58].copy_from_slice(&(ph_count as u16).to_le_bytes());
    out
}

fn bench_elf64(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-elf/elf64");

    let sym_bytes = build_elf_2048_syms();
    let sym_elf = match reunwind_elf::Elf64File::parse(&sym_bytes) {
        Some(e) => e,
        None => fail("failed to parse synthetic 2048-symbol ELF64"),
    };
    let target_ip = 0x10_000u64 + (2031 * 0x40) + 0x10;
    group.bench_function("lookup_proc_name_2048_syms", |b| {
        b.iter(|| {
            let found = sym_elf.lookup_proc_name(black_box(target_ip), 0);
            check(found.is_some(), "lookup_proc_name missed target");
            found
        });
    });

    let dbg_bytes = build_elf_32_shdrs_debug_frame();
    let dbg_elf = match reunwind_elf::Elf64File::parse(&dbg_bytes) {
        Some(e) => e,
        None => fail("failed to parse synthetic 32-shdr ELF64"),
    };
    group.bench_function("debug_frame_single_pass_32_shdrs", |b| {
        b.iter(|| {
            let found = dbg_elf.debug_frame();
            check(found.is_some(), "debug_frame missed section");
            found
        });
    });

    group.bench_function("eh_frame_hdr_and_pltgot", |b| {
        b.iter(|| {
            let hdr = sym_elf.eh_frame_hdr_range();
            let got = sym_elf.pltgot();
            let bounds = sym_elf.runtime_load_bounds(black_box(0x5000));
            check(
                hdr.is_some() && got.is_some() && bounds.is_some(),
                "metadata missing",
            );
            black_box((hdr, got, bounds))
        });
    });

    group.finish();
}

fn bench_corefile(c: &mut Criterion) {
    let mut group = c.benchmark_group("reunwind-elf/corefile");

    let core_bytes = build_core_256_loads();
    let core = match CoreFile::parse(&core_bytes) {
        Some(c) => c,
        None => fail("failed to parse synthetic 256-PT_LOAD core"),
    };
    let mut seg_idx = 0u64;
    group.bench_function("dumped_segment_256_loads", |b| {
        b.iter(|| {
            let addr = 0x100_000u64 + ((seg_idx & 255) * 0x1000) + 16;
            seg_idx = seg_idx.wrapping_add(29);
            let found = core.dumped_segment(black_box(addr));
            check(found.is_some(), "dumped_segment missed");
            found
        });
    });

    let high_addr = 0x100_000u64 + (240 * 0x1000);
    group.bench_function("read_memory_256_loads", |b| {
        b.iter(|| {
            let mut out = [0u8; 64];
            let res = core.read_memory(black_box(high_addr), &mut out, |_, _| None);
            check(res.is_some(), "read_memory failed");
            black_box(out)
        });
    });

    group.finish();
}

fn bench_config() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(1))
        .sample_size(50)
}

criterion_group! {
    name = benches;
    config = bench_config();
    targets = bench_elf64, bench_corefile
}
criterion_main!(benches);
