// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Async-signal-safe symbol lookup in another loaded ELF shared object.
//!
//! Scans `/proc/self/maps` via raw syscalls and probes live ELF headers,
//! `PT_DYNAMIC` entries and dynamic symbol tables via [`crate::mem_validate`]
//! without acquiring the dynamic linker lock or allocating from the heap.

use core::ffi::{c_int, c_void};
use core::ops::Range;

use crate::errno::{ErrnoGuard, errno};
use crate::{mem_validate, sys};

// System V gABI Ch. 4: ELF identification and object type.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS: u8 = if cfg!(target_pointer_width = "64") {
    2
} else {
    1
};
const ELFDATA: u8 = if cfg!(target_endian = "big") { 2 } else { 1 };
const EV_CURRENT: u8 = 1;
const ET_DYN: u16 = 3;

const WORD: usize = size_of::<usize>();
const EHDR_SIZE: usize = if WORD == 8 { 64 } else { 52 };
const PHDR_SIZE: usize = if WORD == 8 { 56 } else { 32 };
const SYM_SIZE: usize = if WORD == 8 { 24 } else { 16 };

// System V gABI Ch. 5: program header types and permission flags.
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;
const PF_R: u32 = 4;

// System V gABI Ch. 4: symbol type values (`ELF_ST_TYPE`).
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;

// System V gABI Ch. 5: dynamic section tags.
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_SONAME: u64 = 14;
// GNU extension (`<elf.h>` DT_GNU_HASH).
const DT_GNU_HASH: u64 = 0x6fff_fef5;

// Cap per-DSO scans so a malformed mapping cannot spin in a signal handler.
const MAX_PHDRS: u16 = 128;
const MAX_DYN_ENTRIES: usize = 512;
const MAX_HASH_CHAIN: usize = 4096;
const MAX_NAME_LEN: usize = 64;
const MAX_CANDIDATES: usize = 16;

/// Visit every loaded ELF shared object (other than the one containing `self_addr`) whose
/// `DT_SONAME` equals `soname` and that defines executable function `func_sym` and readable
/// data symbol `data_sym`.
///
/// Only objects whose `func_sym` lies inside both an executable `PT_LOAD` (`PF_X`) and a
/// mapped executable (`x`) segment of the same file (`dev`, `inode`) in `/proc/self/maps`,
/// and whose `data_sym` lies inside a readable `PT_LOAD` (`PF_R`, which may be file-backed
/// `.data` or anonymous `.bss`) and is readable via [`mem_validate`], are reported. Plain
/// read-only `mmap`s of a shared library file are therefore rejected.
///
/// Async-signal-safe: uses raw syscalls on `/proc/self/maps`, preserves `errno`, performs
/// no heap allocation, and reads live memory only through [`mem_validate`].
pub fn for_each_dso_symbol_pair(
    self_addr: usize,
    soname: &[u8],
    func_sym: &[u8],
    data_sym: &[u8],
    mut visit: impl FnMut(u64, u64),
) {
    if soname.is_empty()
        || soname.len() >= MAX_NAME_LEN
        || func_sym.is_empty()
        || func_sym.len() >= MAX_NAME_LEN
        || data_sym.is_empty()
        || data_sym.len() >= MAX_NAME_LEN
    {
        return;
    }
    let _errno = ErrnoGuard::save();
    let mut candidates = [Candidate::EMPTY; MAX_CANDIDATES];
    let mut count = 0usize;
    scan_local_maps(|entry| {
        if entry.readable
            && entry.offset == 0
            && entry.end.saturating_sub(entry.start) >= EHDR_SIZE as u64
            && count < MAX_CANDIDATES
            && let Some((func_addr, data_addr)) = inspect_dso(
                entry.start,
                entry.end,
                self_addr as u64,
                soname,
                func_sym,
                data_sym,
            )
        {
            let check_func = clear_thumb_bit(func_addr);
            candidates[count] = Candidate {
                dev_major: entry.dev_major,
                dev_minor: entry.dev_minor,
                inode: entry.inode,
                func_addr,
                check_func,
                data_addr,
                exec_mapped: entry.executable && (entry.start..entry.end).contains(&check_func),
            };
            count += 1;
        }
        // Verify resolved code addresses against actual live executable mappings of the same file.
        for cand in &mut candidates[..count] {
            if cand.dev_major == entry.dev_major
                && cand.dev_minor == entry.dev_minor
                && cand.inode == entry.inode
                && entry.executable
                && (entry.start..entry.end).contains(&cand.check_func)
            {
                cand.exec_mapped = true;
            }
        }
    });

    for cand in &candidates[..count] {
        if cand.exec_mapped {
            visit(cand.func_addr, cand.data_addr);
        }
    }
}

#[derive(Clone, Copy)]
struct Candidate {
    dev_major: u64,
    dev_minor: u64,
    inode: u64,
    func_addr: u64,
    check_func: u64,
    data_addr: u64,
    exec_mapped: bool,
}

impl Candidate {
    const EMPTY: Self = Self {
        dev_major: 0,
        dev_minor: 0,
        inode: 0,
        func_addr: 0,
        check_func: 0,
        data_addr: 0,
        exec_mapped: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MapEntry {
    start: u64,
    end: u64,
    readable: bool,
    executable: bool,
    offset: u64,
    dev_major: u64,
    dev_minor: u64,
    inode: u64,
}

#[inline]
const fn clear_thumb_bit(addr: u64) -> u64 {
    if cfg!(target_arch = "arm") {
        addr & !1
    } else {
        addr
    }
}

fn open_maps(path: &core::ffi::CStr) -> Option<c_int> {
    loop {
        let fd = sys::open(path, libc::O_RDONLY | libc::O_CLOEXEC);
        if fd >= 0 {
            return Some(fd);
        }
        if errno() != libc::EINTR {
            return None;
        }
    }
}

/// Scan `/proc/self/maps` lines, falling back to `/proc/thread-self/maps` when
/// `/proc/self/maps` cannot be opened or is empty after the thread-group leader exits.
fn scan_local_maps(mut visit: impl FnMut(MapEntry)) {
    // DEVIATION(proc-thread-self-fallback, unw_get_proc_name man page): Fall back to
    // /proc/thread-self/{maps,exe,root} for local lookups when /proc/self/maps is
    // empty or /proc/self/{exe,root} cannot be opened after the thread-group leader
    // exits via pthread_exit(3). libunwind reads only /proc/self/maps and fails local
    // symbol and filename lookups in surviving threads with -UNW_ENOINFO.
    // Why: libunwind's Linux map scanner (commit 80cf9885) formats only /proc/self/maps
    // for local lookups, which resolves to the zombie leader's torn-down mm.
    let saw_bytes = open_maps(c"/proc/self/maps").is_some_and(|fd| {
        let saw = scan_maps(fd, &mut visit);
        // SAFETY: `fd` was returned by `open_maps`.
        unsafe { sys::close(fd) };
        saw
    });
    if !saw_bytes && let Some(fd) = open_maps(c"/proc/thread-self/maps") {
        scan_maps(fd, &mut visit);
        // SAFETY: `fd` was returned by `open_maps`.
        unsafe { sys::close(fd) };
    }
}

/// Scan a maps descriptor, invoking `visit` on every file-backed mapping line.
/// Returns `true` if at least one byte was read.
fn scan_maps(fd: c_int, mut visit: impl FnMut(MapEntry)) -> bool {
    let mut chunk = [0u8; 512];
    let mut line = [0u8; 256];
    let mut line_len = 0usize;
    let mut overflow = false;
    let mut saw_bytes = false;

    loop {
        // SAFETY: `fd` is open and `chunk` is valid writable stack storage.
        let n = unsafe { sys::read(fd, chunk.as_mut_ptr().cast::<c_void>(), chunk.len()) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return saw_bytes;
        }
        if n == 0 {
            if line_len > 0
                && !overflow
                && let Some(entry) = parse_file_mapping(&line[..line_len])
            {
                visit(entry);
            }
            return saw_bytes;
        }
        saw_bytes = true;
        for &byte in &chunk[..n as usize] {
            if byte == b'\n' {
                if !overflow && let Some(entry) = parse_file_mapping(&line[..line_len]) {
                    visit(entry);
                }
                line_len = 0;
                overflow = false;
            } else if line_len < line.len() {
                line[line_len] = byte;
                line_len += 1;
            } else {
                // Only the prefix through the path start matters; keep the captured prefix
                // if we already saw the leading '/' of the pathname.
                if !line[..line_len].contains(&b'/') {
                    overflow = true;
                }
            }
        }
    }
}

/// Parse `start-end perms offset dev_maj:dev_min inode path...` for a file-backed mapping.
fn parse_file_mapping(line: &[u8]) -> Option<MapEntry> {
    let dash = line.iter().position(|&b| b == b'-')?;
    let start = parse_hex(&line[..dash])?;
    let rest = line.get(dash + 1..)?;
    let sp1 = rest.iter().position(|&b| b == b' ')?;
    let end = parse_hex(&rest[..sp1])?;
    if end <= start {
        return None;
    }
    let rest = rest.get(sp1 + 1..)?;
    let sp2 = rest.iter().position(|&b| b == b' ')?;
    let perms = &rest[..sp2];
    if perms.len() < 4 {
        return None;
    }
    let readable = perms[0] == b'r';
    let executable = perms[2] == b'x';
    if !readable && !executable {
        return None;
    }
    let rest = rest.get(sp2 + 1..)?;
    let sp3 = rest.iter().position(|&b| b == b' ')?;
    let offset = parse_hex(&rest[..sp3])?;
    let rest = rest.get(sp3 + 1..)?;
    let sp4 = rest.iter().position(|&b| b == b' ')?;
    let dev = &rest[..sp4];
    let colon = dev.iter().position(|&b| b == b':')?;
    let dev_major = parse_hex(&dev[..colon])?;
    let dev_minor = parse_hex(&dev[colon + 1..])?;
    let rest = rest.get(sp4 + 1..)?;
    let sp5 = rest.iter().position(|&b| b == b' ')?;
    let inode = parse_dec(&rest[..sp5])?;
    if inode == 0 {
        return None;
    }
    let path = rest.get(sp5 + 1..)?;
    let first_non_space = path.iter().position(|&b| b != b' ')?;
    (path[first_non_space] == b'/').then_some(MapEntry {
        start,
        end,
        readable,
        executable,
        offset,
        dev_major,
        dev_minor,
        inode,
    })
}

fn parse_hex(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return None,
        };
        val = val.checked_mul(16)?.checked_add(digit)?;
    }
    Some(val)
}

fn parse_dec(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

fn read_u16_ne(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(*bytes.get(off..)?.first_chunk::<2>()?))
}

fn read_u32_ne(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*bytes.get(off..)?.first_chunk::<4>()?))
}

fn read_word_ne(bytes: &[u8], off: usize) -> Option<u64> {
    if WORD == 8 {
        Some(u64::from_ne_bytes(*bytes.get(off..)?.first_chunk::<8>()?))
    } else {
        read_u32_ne(bytes, off).map(u64::from)
    }
}

fn has_load_segment(ph_start: u64, phnum: u16, vaddr: u64, required_flag: u32) -> bool {
    let mut ph_buf = [0u8; PHDR_SIZE];
    for i in 0..u64::from(phnum) {
        let Some(at) = ph_start.checked_add(i * PHDR_SIZE as u64) else {
            return false;
        };
        if !mem_validate::read(at, &mut ph_buf) {
            return false;
        }
        let Some(p_type) = read_u32_ne(&ph_buf, 0) else {
            return false;
        };
        if p_type != PT_LOAD {
            continue;
        }
        let (p_flags, p_vaddr, p_memsz) = if WORD == 8 {
            let (Some(f), Some(v), Some(m)) = (
                read_u32_ne(&ph_buf, 4),
                read_word_ne(&ph_buf, 16),
                read_word_ne(&ph_buf, 40),
            ) else {
                return false;
            };
            (f, v, m)
        } else {
            let (Some(f), Some(v), Some(m)) = (
                read_u32_ne(&ph_buf, 24),
                read_word_ne(&ph_buf, 8),
                read_word_ne(&ph_buf, 20),
            ) else {
                return false;
            };
            (f, v, m)
        };
        if p_memsz == 0 {
            continue;
        }
        if let Some(seg_end) = p_vaddr.checked_add(p_memsz)
            && (p_flags & required_flag) != 0
            && (p_vaddr..seg_end).contains(&vaddr)
        {
            return true;
        }
    }
    false
}

fn inspect_dso(
    base: u64,
    end: u64,
    self_addr: u64,
    soname: &[u8],
    func_sym: &[u8],
    data_sym: &[u8],
) -> Option<(u64, u64)> {
    let mut ehdr = [0u8; EHDR_SIZE];
    if base.checked_add(EHDR_SIZE as u64)? > end || !mem_validate::read(base, &mut ehdr) {
        return None;
    }
    if ehdr[..4] != ELF_MAGIC
        || ehdr[4] != ELFCLASS
        || ehdr[5] != ELFDATA
        || ehdr[6] != EV_CURRENT
        || read_u16_ne(&ehdr, 16)? != ET_DYN
    {
        return None;
    }
    let (phoff, phentsize, phnum) = if WORD == 8 {
        (
            read_word_ne(&ehdr, 32)?,
            read_u16_ne(&ehdr, 54)?,
            read_u16_ne(&ehdr, 56)?,
        )
    } else {
        (
            read_word_ne(&ehdr, 28)?,
            read_u16_ne(&ehdr, 42)?,
            read_u16_ne(&ehdr, 44)?,
        )
    };
    if usize::from(phentsize) != PHDR_SIZE
        || phnum == 0
        || phnum > MAX_PHDRS
        || phoff < EHDR_SIZE as u64
    {
        return None;
    }
    let ph_start = base.checked_add(phoff)?;
    let ph_size = u64::from(phnum) * PHDR_SIZE as u64;
    let ph_end = ph_start.checked_add(ph_size)?;
    if ph_end > end {
        return None;
    }

    let mut bias: Option<i64> = None;
    let mut load_start = u64::MAX;
    let mut load_end = 0u64;
    let mut dyn_vaddr = None;
    let mut dyn_memsz = 0u64;
    let mut ph_buf = [0u8; PHDR_SIZE];
    for i in 0..u64::from(phnum) {
        let at = ph_start.checked_add(i * PHDR_SIZE as u64)?;
        if !mem_validate::read(at, &mut ph_buf) {
            return None;
        }
        let p_type = read_u32_ne(&ph_buf, 0)?;
        let (p_offset, p_vaddr, p_filesz, p_memsz) = if WORD == 8 {
            (
                read_word_ne(&ph_buf, 8)?,
                read_word_ne(&ph_buf, 16)?,
                read_word_ne(&ph_buf, 32)?,
                read_word_ne(&ph_buf, 40)?,
            )
        } else {
            (
                read_word_ne(&ph_buf, 4)?,
                read_word_ne(&ph_buf, 8)?,
                read_word_ne(&ph_buf, 16)?,
                read_word_ne(&ph_buf, 20)?,
            )
        };
        match p_type {
            PT_LOAD if p_memsz > 0 => {
                if bias.is_none() && p_offset == 0 && p_filesz >= EHDR_SIZE as u64 {
                    bias = Some(i64::try_from(i128::from(base) - i128::from(p_vaddr)).ok()?);
                }
                let seg_end = p_vaddr.checked_add(p_memsz)?;
                load_start = load_start.min(p_vaddr);
                load_end = load_end.max(seg_end);
            }
            PT_DYNAMIC => {
                dyn_vaddr = Some(p_vaddr);
                dyn_memsz = p_memsz;
            }
            _ => {}
        }
    }
    let bias = bias?;
    let runtime_start = load_start.checked_add_signed(bias)?;
    let runtime_end = load_end.checked_add_signed(bias)?;
    // Never resolve into our own shared object.
    if (runtime_start..runtime_end).contains(&self_addr) {
        return None;
    }

    let dyn_addr = dyn_vaddr?.checked_add_signed(bias)?;
    let dyn_count = (dyn_memsz as usize / (2 * WORD)).min(MAX_DYN_ENTRIES);
    let mut dt_soname = None;
    let mut dt_strtab = None;
    let mut dt_strsz = None;
    let mut dt_symtab = None;
    let mut dt_syment = None;
    let mut dt_hash = None;
    let mut dt_gnu_hash = None;

    let mut dyn_buf = [0u8; 2 * WORD];
    for i in 0..dyn_count {
        let at = dyn_addr.checked_add((i * 2 * WORD) as u64)?;
        if !mem_validate::read(at, &mut dyn_buf) {
            return None;
        }
        let tag = read_word_ne(&dyn_buf, 0)?;
        let val = read_word_ne(&dyn_buf, WORD)?;
        match tag {
            DT_NULL => break,
            DT_SONAME => dt_soname = Some(val),
            DT_STRTAB => dt_strtab = Some(val),
            DT_STRSZ => dt_strsz = Some(val),
            DT_SYMTAB => dt_symtab = Some(val),
            DT_SYMENT => dt_syment = Some(val),
            DT_HASH => dt_hash = Some(val),
            DT_GNU_HASH => dt_gnu_hash = Some(val),
            _ => {}
        }
    }
    if dt_syment? != SYM_SIZE as u64 {
        return None;
    }

    let relocate = |val: u64| relocate_dynamic(val, bias, runtime_start..runtime_end);
    let strtab = relocate(dt_strtab?)?;
    let strsz = dt_strsz?;
    let symtab = relocate(dt_symtab?)?;

    if !cstr_equals(strtab, strsz, dt_soname?, soname) {
        return None;
    }

    let ctx = DynSymbols {
        bias,
        runtime_start,
        runtime_end,
        strtab,
        strsz,
        symtab,
        gnu_hash: dt_gnu_hash.and_then(relocate),
        sysv_hash: dt_hash.and_then(relocate),
    };
    let (func_addr, func_type) = ctx.lookup(func_sym)?;
    let (data_addr, data_type) = ctx.lookup(data_sym)?;
    if func_type != STT_FUNC || data_type != STT_OBJECT {
        return None;
    }
    // Require ELF PT_LOAD permissions matching a function (PF_X) and readable object (PF_R).
    let func_vaddr = clear_thumb_bit(func_addr).checked_add_signed(bias.checked_neg()?)?;
    let data_vaddr = data_addr.checked_add_signed(bias.checked_neg()?)?;
    let func_in_exec = has_load_segment(ph_start, phnum, func_vaddr, PF_X);
    let data_in_read = has_load_segment(ph_start, phnum, data_vaddr, PF_R);
    (func_in_exec && data_in_read).then_some((func_addr, data_addr))
}

/// The runtime address of a `DT_STRTAB`, `DT_SYMTAB` or hash table value.
///
/// glibc usually relocates these pointers in place. It leaves them as link-time addresses on
/// RISC-V and in objects with a read-only dynamic section, and musl always does. An object that
/// is only mapped as a file has link-time addresses too, so the caller must check that the
/// function it finds is in an executable mapping.
fn relocate_dynamic_with(
    val: u64,
    bias: i64,
    runtime: Range<u64>,
    loader_relocates: bool,
) -> Option<u64> {
    if loader_relocates && runtime.contains(&val) {
        return Some(val);
    }
    val.checked_add_signed(bias)
        .filter(|addr| runtime.contains(addr))
}

fn relocate_dynamic(val: u64, bias: i64, runtime: Range<u64>) -> Option<u64> {
    // musl never relocates PT_DYNAMIC pointers in place, and glibc on RISC-V
    // sets DL_RO_DYN_SECTION so dynamic entries stay link-time addresses.
    let loader_relocates = !cfg!(any(target_env = "musl", target_arch = "riscv64"));
    relocate_dynamic_with(val, bias, runtime, loader_relocates)
}

struct DynSymbols {
    bias: i64,
    runtime_start: u64,
    runtime_end: u64,
    strtab: u64,
    strsz: u64,
    symtab: u64,
    gnu_hash: Option<u64>,
    sysv_hash: Option<u64>,
}

impl DynSymbols {
    fn lookup(&self, name: &[u8]) -> Option<(u64, u8)> {
        self.gnu_hash
            .and_then(|table| self.lookup_gnu(table, name))
            .or_else(|| {
                self.sysv_hash
                    .and_then(|table| self.lookup_sysv(table, name))
            })
    }

    fn read_matching_symbol(&self, sym_idx: u64, name: &[u8]) -> Option<(u64, u8)> {
        let sym_addr = self
            .symtab
            .checked_add(sym_idx.checked_mul(SYM_SIZE as u64)?)?;
        let mut sym = [0u8; SYM_SIZE];
        if !mem_validate::read(sym_addr, &mut sym) {
            return None;
        }
        let (st_name, st_info, st_shndx, st_value) = if WORD == 8 {
            (
                u64::from(read_u32_ne(&sym, 0)?),
                sym[4],
                read_u16_ne(&sym, 6)?,
                read_word_ne(&sym, 8)?,
            )
        } else {
            (
                u64::from(read_u32_ne(&sym, 0)?),
                sym[12],
                read_u16_ne(&sym, 14)?,
                read_word_ne(&sym, 4)?,
            )
        };
        if st_shndx == 0 || !cstr_equals(self.strtab, self.strsz, st_name, name) {
            return None;
        }
        let resolved = st_value.checked_add_signed(self.bias)?;
        let check_addr = clear_thumb_bit(resolved);
        (self.runtime_start..self.runtime_end)
            .contains(&check_addr)
            .then_some((resolved, st_info & 0xf))
    }

    fn lookup_gnu(&self, table: u64, name: &[u8]) -> Option<(u64, u8)> {
        let mut hdr = [0u8; 16];
        if !mem_validate::read(table, &mut hdr) {
            return None;
        }
        let nbuckets = u64::from(read_u32_ne(&hdr, 0)?);
        let symoffset = u64::from(read_u32_ne(&hdr, 4)?);
        let bloom_size = u64::from(read_u32_ne(&hdr, 8)?);
        if nbuckets == 0 || bloom_size == 0 {
            return None;
        }
        let hash = gnu_hash(name);
        let buckets = table
            .checked_add(16)?
            .checked_add(bloom_size.checked_mul(WORD as u64)?)?;
        let bucket_addr = buckets.checked_add((u64::from(hash) % nbuckets) * 4)?;
        let mut sym_idx = u64::from(mem_validate::read_u32(bucket_addr)?);
        if sym_idx == 0 || sym_idx < symoffset {
            return None;
        }
        let chains = buckets.checked_add(nbuckets.checked_mul(4)?)?;
        for _ in 0..MAX_HASH_CHAIN {
            let chain_addr = chains.checked_add(sym_idx.checked_sub(symoffset)?.checked_mul(4)?)?;
            let chain_val = mem_validate::read_u32(chain_addr)?;
            if (chain_val | 1) == (hash | 1)
                && let Some(sym) = self.read_matching_symbol(sym_idx, name)
            {
                return Some(sym);
            }
            if chain_val & 1 != 0 {
                return None;
            }
            sym_idx = sym_idx.checked_add(1)?;
        }
        None
    }

    fn lookup_sysv(&self, table: u64, name: &[u8]) -> Option<(u64, u8)> {
        // z/Architecture ELF ABI §3.2.5: s390x uses 64-bit hash table entries.
        let wide = cfg!(target_arch = "s390x");
        let entry_size: u64 = if wide { 8 } else { 4 };
        let read_entry = |addr: u64| -> Option<u64> {
            if wide {
                mem_validate::read_u64(addr)
            } else {
                mem_validate::read_u32(addr).map(u64::from)
            }
        };
        let nbucket = read_entry(table)?;
        let nchain = read_entry(table.checked_add(entry_size)?)?;
        if nbucket == 0 || nchain == 0 {
            return None;
        }
        let buckets = table.checked_add(2 * entry_size)?;
        let chains = buckets.checked_add(nbucket.checked_mul(entry_size)?)?;
        let hash = u64::from(elf_hash(name));
        let mut sym_idx = read_entry(buckets.checked_add((hash % nbucket) * entry_size)?)?;
        for _ in 0..MAX_HASH_CHAIN {
            if sym_idx == 0 || sym_idx >= nchain {
                return None;
            }
            if let Some(sym) = self.read_matching_symbol(sym_idx, name) {
                return Some(sym);
            }
            sym_idx = read_entry(chains.checked_add(sym_idx.checked_mul(entry_size)?)?)?;
        }
        None
    }
}

fn cstr_equals(strtab: u64, strsz: u64, offset: u64, expected: &[u8]) -> bool {
    let Some(end) = offset.checked_add(expected.len() as u64 + 1) else {
        return false;
    };
    if end > strsz || expected.len() >= MAX_NAME_LEN {
        return false;
    }
    let Some(addr) = strtab.checked_add(offset) else {
        return false;
    };
    let mut buf = [0u8; MAX_NAME_LEN];
    let slice = &mut buf[..expected.len() + 1];
    mem_validate::read(addr, slice)
        && &slice[..expected.len()] == expected
        && slice[expected.len()] == 0
}

// GNU_HASH djb2 hash.
fn gnu_hash(name: &[u8]) -> u32 {
    let mut h = 5381u32;
    for &b in name {
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    h
}

// System V gABI Ch. 5, Hash Table.
fn elf_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_functions_match_specifications() {
        assert_eq!(gnu_hash(b""), 5381);
        assert_eq!(gnu_hash(b"printf"), 0x156b_2bb8);
        assert_eq!(elf_hash(b""), 0);
        assert_eq!(elf_hash(b"printf"), 0x0779_05a6);
    }

    #[test]
    fn dynamic_pointers_resolve_with_and_without_relocation() {
        let bias = 0x7f00_0000;
        let runtime = 0x7f00_0000..0x7f10_0000;
        let expect_relocated = !cfg!(any(target_env = "musl", target_arch = "riscv64"));
        // Relocated in place by glibc (non-RISC-V), or still the link-time address.
        assert_eq!(
            relocate_dynamic_with(0x7f01_6580, bias, runtime.clone(), true),
            Some(0x7f01_6580)
        );
        assert_eq!(
            relocate_dynamic_with(0x7f01_6580, bias, runtime.clone(), false),
            None
        );
        assert_eq!(
            relocate_dynamic_with(0x1_6580, bias, runtime.clone(), true),
            Some(0x7f01_6580)
        );
        assert_eq!(
            relocate_dynamic_with(0x1_6580, bias, runtime.clone(), false),
            Some(0x7f01_6580)
        );
        assert_eq!(
            relocate_dynamic(0x7f01_6580, bias, runtime.clone()),
            expect_relocated.then_some(0x7f01_6580)
        );
        assert_eq!(
            relocate_dynamic(0x1_6580, bias, runtime.clone()),
            Some(0x7f01_6580)
        );
        // Outside the object, with and without the bias.
        for val in [0x10_0000, 0x7f10_0000, u64::MAX] {
            assert_eq!(relocate_dynamic(val, bias, runtime.clone()), None);
        }
        // A prelinked object loaded below its link-time address.
        assert_eq!(
            relocate_dynamic(0x9001_0000, -0x1000_0000, 0x8000_0000..0x8010_0000),
            Some(0x8001_0000)
        );
        // Small nonzero load bias where a link-time value already falls inside runtime range.
        let small_bias = 0x1_0000;
        let small_runtime = 0x1_0000..0x11_0000;
        assert_eq!(
            relocate_dynamic_with(0x2_0000, small_bias, small_runtime.clone(), true),
            Some(0x2_0000)
        );
        assert_eq!(
            relocate_dynamic_with(0x2_0000, small_bias, small_runtime.clone(), false),
            Some(0x3_0000)
        );
        assert_eq!(
            relocate_dynamic(0x2_0000, small_bias, small_runtime),
            Some(if expect_relocated { 0x2_0000 } else { 0x3_0000 })
        );
    }

    #[test]
    fn maps_line_parser_extracts_file_mappings_and_permissions() {
        assert_eq!(
            parse_file_mapping(
                b"7f001000-7f005000 r--p 00000000 08:02 123 /usr/lib/libunwind.so.11"
            ),
            Some(MapEntry {
                start: 0x7f00_1000,
                end: 0x7f00_5000,
                readable: true,
                executable: false,
                offset: 0,
                dev_major: 0x08,
                dev_minor: 0x02,
                inode: 123,
            })
        );
        assert_eq!(
            parse_file_mapping(
                b"7f005000-7f009000 r-xp 00004000 08:02 123 /usr/lib/libunwind.so.11"
            ),
            Some(MapEntry {
                start: 0x7f00_5000,
                end: 0x7f00_9000,
                readable: true,
                executable: true,
                offset: 0x4000,
                dev_major: 0x08,
                dev_minor: 0x02,
                inode: 123,
            })
        );
        // Non-readable, non-executable rejected.
        assert_eq!(
            parse_file_mapping(
                b"7f001000-7f005000 ---p 00000000 08:02 123 /usr/lib/libunwind.so.11"
            ),
            None
        );
        // Special/anonymous mappings (inode 0 or non-'/' path) rejected.
        assert_eq!(
            parse_file_mapping(b"7f001000-7f005000 r-xp 00000000 00:00 0 [vdso]"),
            None
        );
        assert_eq!(
            parse_file_mapping(b"7f001000-7f005000 r--p 00000000 00:00 0"),
            None
        );
    }

    #[cfg(target_env = "gnu")]
    #[test]
    fn resolves_live_libc_and_ignores_read_only_duplicate_mapping() {
        extern crate std;
        use std::ffi::CString;
        use std::vec::Vec;

        // Find the path of the loaded libc.so.6 so we can mmap a read-only duplicate of it.
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let libc_path = maps
            .lines()
            .filter_map(|l| l.split_whitespace().nth(5))
            .find(|p| p.contains("libc.so.6"))
            .unwrap();
        let c_path = CString::new(libc_path).unwrap();
        // SAFETY: Valid NUL-terminated path for read-only open.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY) };
        assert!(fd >= 0);
        // SAFETY: `libc::stat` is a plain C struct valid when zero-initialized.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: Valid fd and stat buffer.
        assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
        let map_len = st.st_size as usize;
        // SAFETY: Read-only private mapping of an existing shared library file.
        let ro_map = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                map_len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                0,
            )
        };
        // SAFETY: Valid fd.
        unsafe { libc::close(fd) };
        assert_ne!(ro_map, libc::MAP_FAILED);
        let ro_start = ro_map as usize as u64;
        let ro_end = ro_start + map_len as u64;

        let self_addr =
            resolves_live_libc_and_ignores_read_only_duplicate_mapping as *const () as usize;
        let mut found = Vec::new();
        for_each_dso_symbol_pair(self_addr, b"libc.so.6", b"getpid", b"environ", |f, d| {
            found.push((f, d));
        });

        // SAFETY: Valid mapping returned by mmap above.
        unsafe { libc::munmap(ro_map, map_len) };

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0 as usize, libc::getpid as *const () as usize);
        assert!(!(ro_start..ro_end).contains(&found[0].0));
        // Unknown SONAME yields nothing.
        let mut missing = 0usize;
        for_each_dso_symbol_pair(
            self_addr,
            b"libnonexistent.so.99",
            b"getpid",
            b"environ",
            |_, _| missing += 1,
        );
        assert_eq!(missing, 0);
    }
}
