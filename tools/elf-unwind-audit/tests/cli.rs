// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Runs the audit binary on small ELF files that real toolchains do not produce.

#![cfg(test)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PT_LOAD: u32 = 1;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("elf-audit-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One program header: type, file offset, address, file size and memory size.
type Segment = (u32, u64, u64, u64, u64);

/// An x86-64 shared object without section headers (System V gABI ch. 4 and 5). `data` follows
/// the program headers at the returned offset.
fn elf64(segments: impl FnOnce(u64) -> Vec<Segment>, count: usize, data: &[u8]) -> Vec<u8> {
    let at = 64 + 56 * count as u64;
    let segments = segments(at);
    assert_eq!(segments.len(), count);
    let mut out = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    for half in [3u16, 62] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    out.extend_from_slice(&1u32.to_le_bytes());
    for word in [0u64, 64, 0] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    for half in [64u16, 56, count as u16, 0, 0, 0] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    for (kind, offset, vaddr, filesz, memsz) in segments {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        for word in [offset, vaddr, vaddr, filesz, memsz, 1] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    }
    assert_eq!(out.len() as u64, at);
    out.extend_from_slice(data);
    out
}

/// An x86-64 shared object with the given sections: name, `sh_type` and contents.
fn elf64_sections(sections: &[(&[u8], u32, &[u8])]) -> Vec<u8> {
    let mut out = elf64(|_| Vec::new(), 0, &[]);
    let mut names = vec![0u8];
    let mut headers = vec![0u8; 64];
    let mut add = |out: &mut Vec<u8>, name: u32, kind: u32, data: &[u8]| {
        let mut header = Vec::new();
        header.extend_from_slice(&name.to_le_bytes());
        header.extend_from_slice(&kind.to_le_bytes());
        for word in [0, 0, out.len() as u64, data.len() as u64, 0, 1, 0] {
            header.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(header.len(), 64);
        out.extend_from_slice(data);
        headers.extend_from_slice(&header);
    };
    for (name, kind, data) in sections {
        let at = names.len() as u32;
        names.extend_from_slice(name);
        names.push(0);
        add(&mut out, at, *kind, data);
    }
    add(&mut out, 0, 3, &names);
    let shoff = out.len() as u64;
    out.extend_from_slice(&headers);
    out[40..48].copy_from_slice(&shoff.to_le_bytes());
    let count = sections.len() as u16 + 2;
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&count.to_le_bytes());
    out[62..64].copy_from_slice(&(count - 1).to_le_bytes());
    out
}

/// A little-endian Arm shared object. One segment at address 0 holds `.text` (32 bytes at
/// 0x100), `.ARM.exidx` at 0x120 and, if given, `.ARM.extab` at 0x160.
fn arm_elf(exidx: &[u32], extab: Option<&[u32]>) -> Vec<u8> {
    arm_elf_with_extra(exidx, extab, None)
}

fn arm_elf_with_extra(exidx: &[u32], extab: Option<&[u32]>, extra: Option<(u32, u32)>) -> Vec<u8> {
    let words = |words: &[u32]| {
        words
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>()
    };
    let names = b"\0.text\0.ARM.exidx\0.ARM.extab\0.shstrtab\0.ARM.extab__lcxx_override\0";
    let extab = extab.map(words);
    let end = 0x160 + extab.as_ref().map_or(0, Vec::len) as u32;
    let mut out = b"\x7fELF\x01\x01\x01".to_vec();
    out.resize(0x200, 0);
    let mut put = |at: usize, data: &[u8]| {
        out.resize(out.len().max(at + data.len()), 0);
        out[at..at + data.len()].copy_from_slice(data);
    };
    put(16, &words(&[3 | 40 << 16, 1, 0, 52, 0x300, 0x0500_0000]));
    let count = if extra.is_some() { 6 } else { 5 };
    put(40, &words(&[52 | 32 << 16, 1 | 40 << 16, count | 4 << 16]));
    // PT_LOAD: offset, vaddr, paddr, filesz, memsz, flags. The code ends the RX segment.
    put(52, &words(&[PT_LOAD, 0, 0, 0, 0x200, 0x200, 4, 4]));
    let exidx = words(exidx);
    put(0x120, &exidx);
    put(0x160, extab.as_deref().unwrap_or(&[]));
    put(0x200, names);
    let extab_type = if extab.is_some() { 1 } else { 0 };
    let extab_name = if extab.is_some() { 18 } else { 0 };
    for (i, header) in [
        [0; 6],
        [1, 1, 6, 0x100, 0x100, 0x20],
        [7, 0x7000_0001, 2, 0x120, 0x120, exidx.len() as u32],
        [extab_name, extab_type, 2, 0x160, 0x160, end - 0x160],
        [29, 3, 0, 0, 0x200, names.len() as u32],
    ]
    .iter()
    .enumerate()
    {
        put(0x300 + 40 * i, &words(header));
        put(0x300 + 40 * i + 24, &[0; 16]);
    }
    if let Some((flags, kind)) = extra {
        put(end as usize, &words(&[0x80b0_b0b0]));
        put(
            0x300 + 40 * 5,
            &words(&[39, kind, flags, end, end, 4, 0, 0, 4, 0]),
        );
    }
    out
}

fn audit(args: &[&str], paths: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
        .args(args)
        .args(["--no-readelf", "--no-llvm"])
        .args(paths)
        .output()
        .unwrap()
}

/// Records printed for one file, after checking that the analysis finished.
fn records(path: &Path) -> String {
    let out = audit(&["file"], &[path]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// `readelf` translates its headings, so the oracles must run in the C locale. Output that the
/// parser does not recognize is an error and not a clean comparison.
#[test]
fn oracles_use_the_c_locale_and_must_print_known_headings() {
    let dir = TempDir::new("oracle");
    // This test binary has its own unwind tables and section headers.
    let exe = std::env::current_exe().unwrap();
    for (name, script, error) in [
        ("readelf-c", "test \"$LC_ALL\" = C || exit 9", true),
        (
            "readelf-real",
            "test \"$LC_ALL\" = C && exec readelf \"$@\"",
            false,
        ),
    ] {
        let tool = dir.write(name, format!("#!/bin/sh\n{script}\n").as_bytes());
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
            .env("LC_ALL", "fi_FI.UTF-8")
            .args(["file", "--no-llvm", "--readelf"])
            .arg(&tool)
            .arg(&exe)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(!text.contains("nonzero-exit"), "{text}");
        assert_eq!(
            text.contains("no FDE recognized for eh_frame"),
            error,
            "{text}"
        );
    }
}

/// Without a worker, every file still gets a record and the scan fails.
#[test]
fn scan_accounts_for_files_without_a_worker() {
    let dir = TempDir::new("spawn");
    let input = dir.0.join("in");
    fs::create_dir(&input).unwrap();
    for name in ["a", "b", "c"] {
        let file = elf64(|at| vec![(PT_LOAD, at, 0x1000, 16, 16)], 1, &[0; 16]);
        fs::write(input.join(name), file).unwrap();
    }
    for blocked in [0usize, 1, 2] {
        let out_dir = dir.0.join(format!("out{blocked}"));
        // The worker's stderr file cannot be opened when its name is a directory.
        for idx in 0..blocked {
            fs::create_dir_all(out_dir.join(format!("worker-{idx}.stderr"))).unwrap();
        }
        let out = out_dir.to_str().unwrap();
        let result = audit(&["scan", "--jobs", "2", "--out", out], &[&input]);
        let records = fs::read_to_string(out_dir.join("records.tsv")).unwrap();
        let failed = records.matches("cannot spawn a worker").count();
        assert_eq!(failed, if blocked == 2 { 3 } else { 0 }, "{records}");
        assert_eq!(result.status.code(), Some(i32::from(blocked == 2)));
        for name in ["/a", "/b", "/c"] {
            assert!(records.contains(name), "{name}: {records}");
        }
    }
}

/// Text that a file controls must not make a record line longer than the supervisor accepts.
#[test]
fn long_names_do_not_stop_the_worker() {
    let dir = TempDir::new("long");
    let input = dir.0.join("in");
    fs::create_dir(&input).unwrap();
    // One producer string of 2 MiB.
    let mut comment = "ä".repeat(1 << 20).into_bytes();
    comment.push(0);
    fs::write(
        input.join("a"),
        elf64_sections(&[(b".comment", 1, &comment)]),
    )
    .unwrap();
    let out_dir = dir.0.join("out");
    let result = audit(
        &["scan", "--jobs", "1", "--out", out_dir.to_str().unwrap()],
        &[&input],
    );
    assert!(result.status.success());
    let records = fs::read_to_string(out_dir.join("records.tsv")).unwrap();
    assert!(!records.contains("worker-crash"));
    assert!(records.contains("producer:ää"));
    assert!(records.lines().all(|line| line.len() < 64 << 10));
}

/// Damaged metadata is reported, and does not look like a file that has none.
#[test]
fn malformed_metadata_is_reported() {
    let dir = TempDir::new("metadata");
    let set = |mut file: Vec<u8>, at: usize, bytes: &[u8]| {
        file[at..at + bytes.len()].copy_from_slice(bytes);
        file
    };
    let sections = |list: &[(&[u8], u32, &[u8])]| elf64_sections(list);
    // Section header `index` of a file made by `elf64_sections`.
    let header = |file: &[u8], index: usize| {
        u64::from_le_bytes(file[40..48].try_into().unwrap()) as usize + 64 * index
    };
    let plain = elf64(|_| Vec::new(), 0, &[]);
    let symtab = sections(&[(b".symtab", 2, &[0; 24])]);
    let at = header(&symtab, 1);
    let names = header(&symtab, 2);
    // A note with a 20-byte description that is not there.
    let mut note = [4u32, 20, 3].map(u32::to_le_bytes).concat();
    note.extend_from_slice(b"GNU\0");
    let phdr = |filesz| elf64(|at| vec![(4, at, 0, filesz, filesz)], 1, &note);
    for (name, file, expected) in [
        (
            "shnum",
            set(plain.clone(), 60, &[3]),
            "3 section headers without a table",
        ),
        (
            "phnum",
            set(set(plain.clone(), 56, &[2]), 32, &[0]),
            "2 program headers without a table",
        ),
        (
            "xnum",
            set(plain, 56, &[0xff, 0xff]),
            "PN_XNUM without section header 0",
        ),
        (
            "name",
            set(symtab.clone(), at, &[0xff]),
            "1 section names outside",
        ),
        (
            "packed",
            set(symtab.clone(), names + 9, &[8]),
            "section name string table unreadable",
        ),
        (
            "symoff",
            set(symtab.clone(), at + 30, &[0xff]),
            ".symtab: contents unreadable",
        ),
        (
            "entsize",
            set(symtab.clone(), at + 56, &[7]),
            ".symtab: sh_entsize 7 is not 24",
        ),
        (
            "partial",
            sections(&[(b".symtab", 2, &[0; 25])]),
            ".symtab: partial last entry",
        ),
        (
            "strtab",
            set(symtab, at + 40, &[9]),
            ".symtab: string table unreadable",
        ),
        (
            "note",
            sections(&[(b".note", 7, &note)]),
            ".note: truncated note",
        ),
        ("phnote", phdr(16), "truncated note"),
        ("noteoff", phdr(1 << 20), "contents unreadable"),
    ] {
        let text = records(&dir.write(name, &file));
        assert!(text.contains(expected), "{name}: {text}");
    }
}

/// Problems with the arguments, the input and the output all show in the exit status.
#[test]
fn failures_show_in_the_exit_status() {
    let dir = TempDir::new("status");
    let run = |args: &[&str], paths: &[&Path], stdout: Stdio| {
        Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
            .args(args)
            .args(paths)
            .stdout(stdout)
            .status()
            .unwrap()
            .code()
    };
    let elf = dir.write("elf", &elf64(|_| Vec::new(), 0, &[]));
    let quiet = ["--no-readelf", "--no-llvm"];
    let file = |more: &[&'static str]| [&["file"], more, &quiet].concat();
    let full = || {
        Stdio::from(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
    };
    assert_eq!(run(&file(&[]), &[&elf], Stdio::null()), Some(0));
    assert_eq!(run(&file(&[]), &[&elf], full()), Some(1));
    for option in ["--timeout", "--file-timeout", "--oracle-max-size"] {
        assert_eq!(run(&file(&[option, "0"]), &[&elf], Stdio::null()), Some(2));
    }

    let good = dir.write("good", b"C\t/a\tn:rows\t2\n");
    let summarize = |path: &Path, out| run(&["summarize"], &[path], out);
    assert_eq!(summarize(&good, Stdio::null()), Some(0));
    assert_eq!(summarize(&good, full()), Some(1));
    // A line that is not UTF-8 does not end the input.
    let bad = dir.write("bad", b"C\t/\xff\tn:rows\t2\nC\t/a\tn:rows\t3\nX\n");
    assert_eq!(summarize(&bad, Stdio::null()), Some(1));
    let out = audit(&["summarize"], &[&bad]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("n:rows = 3"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("2 malformed lines"));

    // The records of a scan go to a full device.
    let results = dir.0.join("results");
    fs::create_dir(&results).unwrap();
    std::os::unix::fs::symlink("/dev/full", results.join("records.tsv")).unwrap();
    let args = [&["scan", "--out", results.to_str().unwrap()][..], &quiet].concat();
    assert_eq!(run(&args, &[&elf], Stdio::null()), Some(1));
}

/// EHABI32: function addresses without the Thumb bit, a terminal entry, and `.ARM.extab`
/// entries that end inside the section.
#[test]
fn arm_exidx_entries_are_checked() {
    let dir = TempDir::new("exidx");
    let prel31 = |place: u32, target: u32| target.wrapping_sub(place) & 0x7fff_ffff;
    // Entry `i` for `function`, with an inline "finish" program or a pointer to extab.
    let entry = |i: u32, function: u32, extab: Option<u32>| {
        let place = 0x120 + 8 * i;
        let second = extab.map_or(0x80b0_b0b0, |target| prel31(place + 4, target));
        [prel31(place, function), second]
    };
    let end = [prel31(0x130, 0x120), 1];
    let table = |first, second| [first, second, end].concat();
    let inline = table(entry(0, 0x101, None), entry(1, 0x110, None));
    let unsorted = table(entry(0, 0x110, None), entry(1, 0x101, None));
    let same = table(entry(0, 0x110, None), entry(1, 0x111, None));
    let extab = table(entry(0, 0x100, None), entry(1, 0x110, Some(0x160)));
    let one_more = Some(&[0x8101_b0b0, 0xb0b0_b0b0][..]);
    // Put the second compact entry in a separate section immediately after the first.
    // The entire range is readable in the segment even when a record crosses sections.
    let split = |target, flags, kind| {
        let index = table(entry(0, 0x100, None), entry(1, 0x110, Some(target)));
        arm_elf_with_extra(&index, Some(&[0x8101_b0b0]), Some((flags, kind)))
    };
    // The extra section covers just the middle word of the larger one.
    // Its start must not hide either a two-word entry or the final word.
    let nested = |target| {
        let index = table(entry(0, 0x100, None), entry(1, 0x110, Some(target)));
        let words = [0x80b0_b0b0, 0x8101_b0b0, 0x80b0_b0b0];
        let mut file = arm_elf_with_extra(&index, Some(&words), Some((2, 1)));
        // System V gABI §4, Elf32_Shdr sh_addr and sh_offset.
        let extra = 0x300 + 40 * 5;
        file[extra + 12..extra + 16].copy_from_slice(&0x164u32.to_le_bytes());
        file[extra + 16..extra + 20].copy_from_slice(&0x164u32.to_le_bytes());
        file
    };
    for (name, file, expected) in [
        ("inline", arm_elf(&inline, None), None),
        (
            "unsorted",
            arm_elf(&unsorted, None),
            Some("anom:arm-exidx-unsorted"),
        ),
        (
            "same",
            arm_elf(&same, None),
            Some("anom:arm-exidx-duplicate-fn"),
        ),
        ("extab", arm_elf(&extab, one_more), None),
        ("split", split(0x164, 2, 1), None),
        ("nested", nested(0x164), None),
        ("after-nested", nested(0x168), None),
        (
            "crosses",
            split(0x160, 2, 1),
            Some("anom:arm-extab-entry-truncated"),
        ),
        (
            "nonalloc",
            split(0x164, 0, 1),
            Some("anom:arm-exidx-extab-pointer-outside-extab"),
        ),
        (
            "nobits",
            split(0x164, 2, 8),
            Some("anom:arm-exidx-extab-pointer-outside-extab"),
        ),
        (
            "short",
            arm_elf(&extab, one_more.map(|words| &words[..1])),
            Some("anom:arm-extab-entry-truncated"),
        ),
        (
            "missing",
            arm_elf(&extab, None),
            Some("anom:arm-exidx-extab-pointer-without-extab"),
        ),
    ] {
        let text = records(&dir.write(name, &file));
        assert!(
            text.contains("arm:exidx-terminal-sentinel\t1"),
            "{name}: {text}"
        );
        let found: Vec<_> = text
            .lines()
            .filter_map(|line| {
                line.split('\t')
                    .find(|field| field.starts_with("anom:arm-ex"))
            })
            .filter(|&class| class != "anom:arm-exidx-without-pt-arm-exidx")
            .collect();
        assert_eq!(found, Vec::from_iter(expected), "{name}: {text}");
    }
}

#[test]
fn machines_have_one_class() {
    let dir = TempDir::new("class");
    let mut file = elf64(|_| Vec::new(), 0, &[]);
    file[18] = 40; // EM_ARM
    assert!(records(&dir.write("arm", &file)).contains("arm cannot be ELF64"));
}

/// `.debug_frame` records in either order. A forward reference to a CIE is valid, and one to
/// a CIE that cannot be decoded is not a dangling pointer.
#[test]
fn debug_frame_cie_references_are_told_apart() {
    let dir = TempDir::new("cie");
    let cie = |version: u8| {
        let mut record = [12u32, u32::MAX].map(u32::to_le_bytes).concat();
        record.extend_from_slice(&[version, 0, 1, 0x78, 16, 0, 0, 0]);
        record
    };
    let fde = |cie: u32| {
        let mut record = [20, cie].map(u32::to_le_bytes).concat();
        record.extend_from_slice(&[0x1000u64, 16].map(u64::to_le_bytes).concat());
        record
    };
    for (name, frame, expected) in [
        (
            "forward",
            [fde(24), cie(1)].concat(),
            "debug_frame:fde-cie-pointer-forward",
        ),
        // Version 4 with address_size 1.
        (
            "bad",
            [cie(4), fde(0)].concat(),
            "debug_frame:fde-with-undecodable-cie",
        ),
        (
            "dangling",
            [cie(1), fde(4)].concat(),
            "anom:fde-cie-pointer-not-a-cie",
        ),
    ] {
        let file = elf64_sections(&[(b".debug_frame", 1, &frame)]);
        let text = records(&dir.write(name, &file));
        let dangling = text.contains("fde-cie-pointer-not-a-cie");
        assert_eq!(dangling, name == "dangling", "{name}: {text}");
        assert!(text.contains(&format!("{expected}\t1")), "{name}: {text}");
    }
}

/// Segments that cannot be loaded are reported, and do not hide the ones that can.
#[test]
fn skipped_load_segments_are_reported() {
    let dir = TempDir::new("load");
    for (name, offset, vaddr, size, why) in [
        ("eof", 0, 0x9000, 1 << 30, "past the end of the file"),
        ("wrap", u64::MAX, 0x9000, 2, "past the end of the file"),
        ("overlap", 0, 0x1008, 16, "overlaps another segment"),
        ("fits", 0, 0x9000, 16, ""),
    ] {
        let file = elf64(
            |at| {
                vec![
                    (PT_LOAD, at, 0x1000, 16, 16),
                    (PT_LOAD, offset, vaddr, size, size),
                ]
            },
            2,
            &[0; 16],
        );
        let text = records(&dir.write(name, &file));
        let count = text.matches("anom:load-segment-skipped\t1").count();
        assert_eq!(count, usize::from(!why.is_empty()), "{name}: {text}");
        assert!(text.contains(why), "{name}: {text}");
    }
    // A sparse file larger than the limit of 2 GiB is not read.
    let size = (1 << 31) + 1;
    let file = elf64(|_| vec![(PT_LOAD, 0, 0x1000, size, size)], 1, &[]);
    let path = dir.write("large", &file);
    let sparse = fs::OpenOptions::new().write(true).open(&path).unwrap();
    sparse.set_len(size).unwrap();
    assert!(records(&path).contains("too large"));
}

/// Without section headers, `.eh_frame` is found only through a complete header.
#[test]
fn eh_frame_discovery_stays_inside_the_header() {
    let dir = TempDir::new("discovery");
    // LSB Core 5.0 §10.6.2: version 1, eh_frame_ptr as pcrel sdata4 and no table. The
    // pointer at +4 leads to the empty .eh_frame at +8.
    let data = [1, 0x1b, 0xff, 0xff, 4, 0, 0, 0, 0, 0, 0, 0];
    for (filesz, memsz, found) in [(8, 8, true), (4, 4, false), (2, 8, false)] {
        let file = elf64(
            |at| {
                vec![
                    (PT_LOAD, at, 0x1000, 12, 12),
                    (PT_GNU_EH_FRAME, at, 0x1000, filesz, memsz),
                ]
            },
            2,
            &data,
        );
        let text = records(&dir.write("a", &file));
        assert_eq!(text.contains("located-via-hdr"), found, "{filesz}: {text}");
        assert_eq!(text.contains("filesz-not-memsz"), filesz != memsz);
    }
}

/// FDEs printed before a timeout are compared, and a skipped comparison is counted.
#[test]
fn incomplete_and_skipped_oracles_are_counted() {
    let dir = TempDir::new("incomplete");
    let exe = std::env::current_exe().unwrap();
    // End after a known heading and a few FDEs, then hang.
    let script = concat!(
        "#!/bin/sh\n",
        "readelf \"$@\" | awk '/^Contents of the \\.eh_frame section:/ { on = 1 } ",
        "on { print; if (++n == 200) exit }'\n",
        "exec sleep 60\n",
    );
    let tool = dir.write("readelf", script.as_bytes());
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
            .args(["file", "--no-llvm", "--readelf"])
            .arg(&tool)
            .args(args)
            .arg(&exe)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let text = run(&["--timeout", "2"]);
    assert!(text.contains("timed out after 2s"), "{text}");
    assert!(text.contains("oracle:readelf:incomplete\t1"));
    assert!(text.contains("oracle:readelf:fdes-compared"));
    assert!(
        !text.contains("oracle:readelf:fdes-compared\t0\n"),
        "{text}"
    );
    assert!(!text.contains("diff:"), "{text}");
    let text = run(&["--oracle-max-size", "100"]);
    assert!(text.contains("oracle:skipped-large-file\t1"), "{text}");
}

/// A header at the top of the address space, or with a size that reaches past it.
#[test]
fn eh_frame_hdr_bounds_do_not_overflow() {
    let dir = TempDir::new("hdr");
    let data = [1, 0x1b, 3, 0x3b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let top = u64::MAX - 16;
    for (name, vaddr, hdr, size) in [
        ("top", top, top + 13, 2),
        ("size", 0x1000, 0x1000, u64::MAX),
    ] {
        let file = elf64(
            |at| {
                vec![
                    (PT_LOAD, at, vaddr, 16, 16),
                    (PT_GNU_EH_FRAME, at + (hdr - vaddr), hdr, size, size),
                ]
            },
            2,
            &data,
        );
        let text = records(&dir.write(name, &file));
        assert!(text.contains("anom:eh-frame-hdr-"), "{name}: {text}");
    }
}

/// Extended section numbering without a `.shstrtab`, a `SHT_NOBITS` `.shstrtab`,
/// and symbols resolving `SHN_XINDEX` through `SHT_SYMTAB_SHNDX`.
#[test]
fn extended_section_numbering_and_shstrtab_handling() {
    let dir = TempDir::new("xindex");

    // Helper: build an ELF64 with .text (idx 1, SHF_ALLOC|SHF_EXECINSTR at vaddr 0x1000),
    // .symtab (idx 2, linked to .strtab idx 3), .strtab (idx 3), optional SHT_SYMTAB_SHNDX (idx 4),
    // and optional .shstrtab (last).
    let build = |with_xindex_table: bool, with_shstrtab: bool, nobits_shstrtab: bool| -> Vec<u8> {
        let mut out = elf64(|_| Vec::new(), 0, &[]);
        let text_data = [0xc3u8; 16];
        let strtab = b"\0xfunc\0xinner\0";
        // Three 24-byte ELF64 symbols: null sym 0, and two overlapping STT_FUNC symbols in
        // section 1 (.text) via SHN_XINDEX so coverage_checks exercises them without needing CFI.
        let mut symtab = vec![0u8; 72];
        for (idx, (name_off, value, size)) in [(1u32, 0x1000u64, 16u64), (7, 0x1004, 4)]
            .into_iter()
            .enumerate()
        {
            let base = (idx + 1) * 24;
            symtab[base..base + 4].copy_from_slice(&name_off.to_le_bytes());
            symtab[base + 4] = 0x12; // STB_GLOBAL | STT_FUNC
            symtab[base + 6..base + 8].copy_from_slice(&0xffffu16.to_le_bytes()); // SHN_XINDEX
            symtab[base + 8..base + 16].copy_from_slice(&value.to_le_bytes());
            symtab[base + 16..base + 24].copy_from_slice(&size.to_le_bytes());
        }
        // SHT_SYMTAB_SHNDX: [0, 1, 1] -> syms 1 and 2 live in section 1 (.text).
        let mut shndx = Vec::new();
        for idx in [0u32, 1, 1] {
            shndx.extend_from_slice(&idx.to_le_bytes());
        }
        let shstrtab = b"\0.text\0.symtab\0.strtab\0.symtab_shndx\0.shstrtab\0";

        let mut headers = vec![0u8; 64]; // section 0 (SHT_NULL)
        let mut add = |out: &mut Vec<u8>,
                       name: u32,
                       sh_type: u32,
                       flags: u64,
                       addr: u64,
                       link: u32,
                       entsize: u64,
                       data: &[u8]| {
            let off = out.len() as u64;
            out.extend_from_slice(data);
            headers.extend_from_slice(&name.to_le_bytes());
            headers.extend_from_slice(&sh_type.to_le_bytes());
            headers.extend_from_slice(&flags.to_le_bytes());
            headers.extend_from_slice(&addr.to_le_bytes());
            headers.extend_from_slice(&off.to_le_bytes());
            headers.extend_from_slice(&(data.len() as u64).to_le_bytes());
            headers.extend_from_slice(&link.to_le_bytes());
            headers.extend_from_slice(&0u32.to_le_bytes()); // sh_info
            headers.extend_from_slice(&1u64.to_le_bytes()); // sh_addralign
            headers.extend_from_slice(&entsize.to_le_bytes());
        };
        // 1: .text (SHF_ALLOC | SHF_EXECINSTR = 6)
        add(&mut out, 1, 1, 6, 0x1000, 0, 0, &text_data);
        // 2: .symtab (SHT_SYMTAB = 2, link = 3)
        add(&mut out, 7, 2, 0, 0, 3, 24, &symtab);
        // 3: .strtab (SHT_STRTAB = 3)
        add(&mut out, 15, 3, 0, 0, 0, 0, strtab);
        let mut count = 4u64;
        if with_xindex_table {
            // 4: .symtab_shndx (SHT_SYMTAB_SHNDX = 18, link = 2)
            add(&mut out, 23, 18, 0, 0, 2, 4, &shndx);
            count += 1;
        }
        let shstrndx = if with_shstrtab {
            let idx = count as u16;
            let ty = if nobits_shstrtab { 8 } else { 3 };
            add(&mut out, 37, ty, 0, 0, 0, 0, shstrtab);
            count += 1;
            idx
        } else {
            0
        };
        // Use extended section numbering (e_shnum == 0 -> shdr[0].sh_size = count).
        headers[32..40].copy_from_slice(&count.to_le_bytes());
        let shoff = out.len() as u64;
        out.extend_from_slice(&headers);
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 (extended)
        out[62..64].copy_from_slice(&shstrndx.to_le_bytes());
        out
    };

    // Valid SHN_XINDEX + no .shstrtab: no header problem and both xfunc symbols are resolved.
    let no_shstr = records(&dir.write("xindex_no_shstr", &build(true, false, false)));
    assert!(
        !no_shstr.contains("section name string table unreadable"),
        "{no_shstr}"
    );
    assert!(
        !no_shstr.contains("SHN_XINDEX entries without"),
        "{no_shstr}"
    );
    assert!(
        no_shstr.contains("sym-func-overlap")
            && no_shstr.contains("xinner")
            && no_shstr.contains("xfunc"),
        "{no_shstr}"
    );

    // Valid SHN_XINDEX + valid .shstrtab: symbols are resolved.
    let with_shstr = records(&dir.write("xindex_with_shstr", &build(true, true, false)));
    assert!(
        with_shstr.contains("sym-func-overlap") && with_shstr.contains("xfunc"),
        "{with_shstr}"
    );

    // SHT_NOBITS .shstrtab must be rejected as unreadable.
    let nobits = records(&dir.write("nobits_shstr", &build(true, true, true)));
    assert!(
        nobits.contains("section name string table unreadable"),
        "{nobits}"
    );

    // Missing SHT_SYMTAB_SHNDX must report a symbol-table problem and drop both symbols.
    let missing = records(&dir.write("xindex_missing", &build(false, true, false)));
    assert!(
        missing.contains("2 SHN_XINDEX entries without SHT_SYMTAB_SHNDX data"),
        "{missing}"
    );
    assert!(!missing.contains("sym-func-overlap"), "{missing}");
}

/// An Arm Thumb function (odd `st_value`) immediately followed by an Arm function must not
/// report a false overlap, and a `.debug_frame` FDE at the even Thumb start matches its symbol.
#[test]
fn arm_thumb_symbol_tag_is_cleared_for_coverage_and_overlap() {
    let dir = TempDir::new("arm-thumb");
    let words = |w: &[u32]| w.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>();
    // Minimal .debug_frame (DWARF v1, 4-byte addrs): 1 CIE + 2 FDEs covering
    // [0x1000, 0x1010) (Thumb fn) and [0x1010, 0x1020) (Arm fn).
    let mut debug_frame = Vec::new();
    // CIE at 0: len=12, id=0xffff_ffff, ver=1, aug="", code_align=2, data_align=-4 (0x7c),
    // ra=14, DW_CFA_def_cfa r13, 0 (0x0c, 13, 0), pad 0.
    debug_frame.extend_from_slice(&12u32.to_le_bytes());
    debug_frame.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    debug_frame.extend_from_slice(&[1, 0, 2, 0x7c, 14, 0x0c, 13, 0]);
    assert_eq!(debug_frame.len(), 16);
    for (start, len) in [(0x1000u32, 0x10u32), (0x1010u32, 0x10u32)] {
        // FDE: len=12, cie_ptr=0, initial_loc=start, range=len.
        debug_frame.extend_from_slice(&12u32.to_le_bytes());
        debug_frame.extend_from_slice(&0u32.to_le_bytes());
        debug_frame.extend_from_slice(&start.to_le_bytes());
        debug_frame.extend_from_slice(&len.to_le_bytes());
    }

    let strtab = b"\0$t\0thumb_fn\0arm_fn\0";
    // ELF32 symbols (16 bytes each): null, $t at 0x1000, thumb_fn at 0x1001 size 0x10,
    // arm_fn at 0x1010 size 0x10.
    let mut symtab = vec![0u8; 64];
    let put_sym = |buf: &mut [u8], idx: usize, name: u32, val: u32, sz: u32, info: u8, sh: u16| {
        let b = idx * 16;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&val.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&sz.to_le_bytes());
        buf[b + 12] = info;
        buf[b + 14..b + 16].copy_from_slice(&sh.to_le_bytes());
    };
    put_sym(&mut symtab, 1, 1, 0x1000, 0, 0x00, 1); // $t mapping symbol
    put_sym(&mut symtab, 2, 4, 0x1001, 0x10, 0x12, 1); // thumb_fn (Thumb bit set)
    put_sym(&mut symtab, 3, 13, 0x1010, 0x10, 0x12, 1); // arm_fn immediately after

    let shstrtab = b"\0.text\0.debug_frame\0.symtab\0.strtab\0.shstrtab\0";
    let mut out = b"\x7fELF\x01\x01\x01".to_vec();
    out.resize(0x200, 0);
    let mut put = |at: usize, data: &[u8]| {
        out.resize(out.len().max(at + data.len()), 0);
        out[at..at + data.len()].copy_from_slice(data);
    };
    // ELF32 header: ET_DYN, EM_ARM (40), 1 phdr at 52, 6 shdrs at 0x300, shstrndx=5.
    put(16, &words(&[3 | 40 << 16, 1, 0, 52, 0x300, 0x0500_0000]));
    put(40, &words(&[52 | 32 << 16, 1 | 40 << 16, 6 | 5 << 16]));
    // PT_LOAD covering [0x1000, 0x1020) with PF_R|PF_X (5) at file offset 0x100.
    put(
        52,
        &words(&[PT_LOAD, 0x100, 0x1000, 0x1000, 0x20, 0x20, 5, 4]),
    );
    put(0x100, &[0u8; 0x20]); // .text
    put(0x140, &debug_frame);
    put(0x1c0, &symtab);
    put(0x220, strtab);
    put(0x260, shstrtab);
    // Section headers (40 bytes each at 0x300):
    // [name, type, flags, addr, offset, size, link, info, addralign, entsize]
    let shdrs: [[u32; 10]; 6] = [
        [0; 10],
        [1, 1, 6, 0x1000, 0x100, 0x20, 0, 0, 4, 0], // 1: .text
        [7, 1, 0, 0, 0x140, debug_frame.len() as u32, 0, 0, 4, 0], // 2: .debug_frame
        [20, 2, 0, 0, 0x1c0, symtab.len() as u32, 4, 2, 4, 16], // 3: .symtab -> .strtab (4)
        [28, 3, 0, 0, 0x220, strtab.len() as u32, 0, 0, 1, 0], // 4: .strtab
        [36, 3, 0, 0, 0x260, shstrtab.len() as u32, 0, 0, 1, 0], // 5: .shstrtab
    ];
    for (i, h) in shdrs.iter().enumerate() {
        put(0x300 + i * 40, &words(h));
    }

    let text = records(&dir.write("arm_thumb", &out));
    assert!(!text.contains("sym-func-overlap"), "{text}");
    assert!(!text.contains("func-without-fde"), "{text}");
    assert!(!text.contains("fde-start-without-symbol"), "{text}");
    assert!(text.contains("funcs-checked\t2\n"), "{text}");
}

/// External oracles receive `--` and raw `OsStr` paths so leading-dash and non-UTF-8
/// filenames work without flag injection or lossy UTF-8 replacement.
#[test]
fn oracles_handle_leading_dash_and_non_utf8_filenames() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = TempDir::new("weird-paths");
    let exe = fs::read(env!("CARGO_BIN_EXE_elf-unwind-audit")).unwrap();

    // 1. Relative filename starting with `-` (invoked with cwd = dir so the path starts with `-`).
    let dash_name = "-dash.elf";
    fs::write(dir.0.join(dash_name), &exe).unwrap();

    // 2. Non-UTF-8 filename.
    let non_utf8_name = OsStr::from_bytes(b"bad\xffname.elf");
    let non_utf8_path = dir.0.join(non_utf8_name);
    fs::write(&non_utf8_path, &exe).unwrap();

    // Fake readelf that checks `--` precedes the filename and that the path actually opens.
    let script = concat!(
        "#!/bin/sh\n",
        "seen_sep=0\n",
        "for a in \"$@\"; do\n",
        "  if [ \"$seen_sep\" = 1 ]; then\n",
        "    test -r \"$a\" || { echo \"missing:$a\" >&2; exit 2; }\n",
        "    exec readelf -wN --debug-dump=frames-interp -- \"$a\"\n",
        "  fi\n",
        "  if [ \"$a\" = \"--\" ]; then seen_sep=1; fi\n",
        "done\n",
        "echo 'no -- separator' >&2\n",
        "exit 3\n",
    );
    let tool = dir.write("fake-readelf", script.as_bytes());
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

    // Relative leading-dash path with `--` to elf-unwind-audit.
    let out = Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
        .current_dir(&dir.0)
        .args(["file", "--no-llvm", "--readelf"])
        .arg(&tool)
        .arg("--")
        .arg(dash_name)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{text}");
    assert!(!text.contains("nonzero-exit"), "{text}");
    assert!(text.contains("oracle:fake-readelf:fdes-compared"), "{text}");
    assert!(
        !text.contains("oracle:fake-readelf:fdes-compared\t0\n"),
        "{text}"
    );

    // Non-UTF-8 path.
    let out = Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
        .args(["file", "--no-llvm", "--readelf"])
        .arg(&tool)
        .arg(&non_utf8_path)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{text}");
    assert!(!text.contains("nonzero-exit"), "{text}");
    assert!(text.contains("oracle:fake-readelf:fdes-compared"), "{text}");
    assert!(
        !text.contains("oracle:fake-readelf:fdes-compared\t0\n"),
        "{text}"
    );
}

#[test]
fn eh_frame_hdr_rejects_non_scalar_and_negative_fde_counts() {
    let dir = TempDir::new("fde-count");
    for (name, cnt_enc, cnt_bytes) in [
        ("indirect", 0x83u8, 0u32.to_le_bytes()), // DW_EH_PE_indirect | udata4
        ("pcrel", 0x1b, 0u32.to_le_bytes()),      // DW_EH_PE_pcrel | sdata4
        ("negative", 0x0b, (-1i32).to_le_bytes()), // sdata4 = -1
    ] {
        // version=1, eh_frame_ptr=pcrel sdata4 (offset 4), fde_count=cnt_enc, table=omit
        let mut data = vec![1, 0x1b, cnt_enc, 0xff, 8, 0, 0, 0];
        data.extend_from_slice(&cnt_bytes);
        data.extend_from_slice(&[0u8; 4]);
        let file = elf64(
            |at| {
                vec![
                    (PT_LOAD, at, 0x1000, data.len() as u64, data.len() as u64),
                    (PT_GNU_EH_FRAME, at, 0x1000, 12, 12),
                ]
            },
            2,
            &data,
        );
        let text = records(&dir.write(name, &file));
        assert!(
            text.contains("anom:eh-frame-hdr-fde-count-undecodable"),
            "{name}: {text}"
        );
    }
}

#[test]
fn cie_omitted_personality_is_counted_as_omitted() {
    let dir = TempDir::new("pers-omit");
    // .eh_frame with a single CIE "zP" whose personality encoding is DW_EH_PE_omit (0xff),
    // mapped in a PT_LOAD segment with SHF_ALLOC.
    let mut cie = vec![
        0x10, 0, 0, 0, // length = 16
        0, 0, 0, 0, // CIE id = 0
        1, // version
        b'z', b'P', 0,    // augmentation
        1,    // code_align
        0x78, // data_align = -8
        16,   // ra = 16
        1,    // aug len = 1
        0xff, // DW_EH_PE_omit
    ];
    cie.resize(20, 0);
    // Build ELF64 with 1 PT_LOAD covering .eh_frame at vaddr 0x1000.
    let mut file = elf64(
        |at| vec![(PT_LOAD, at, 0x1000, cie.len() as u64, cie.len() as u64)],
        1,
        &cie,
    );
    let shstrtab = b"\0.eh_frame\0.shstrtab\0";
    let eh_off = 64u64 + 56;
    let str_off = file.len() as u64;
    file.extend_from_slice(shstrtab);
    let shoff = file.len() as u64;
    let mut shdrs = vec![0u8; 64]; // SHT_NULL
    let push_shdr =
        |out: &mut Vec<u8>, name: u32, ty: u32, flags: u64, addr: u64, off: u64, sz: u64| {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&sz.to_le_bytes());
            out.extend_from_slice(&[0u8; 24]); // link, info, addralign, entsize
        };
    push_shdr(&mut shdrs, 1, 1, 2, 0x1000, eh_off, cie.len() as u64); // SHF_ALLOC = 2
    push_shdr(&mut shdrs, 11, 3, 0, 0, str_off, shstrtab.len() as u64);
    file.extend_from_slice(&shdrs);
    file[40..48].copy_from_slice(&shoff.to_le_bytes());
    file[58..60].copy_from_slice(&64u16.to_le_bytes());
    file[60..62].copy_from_slice(&3u16.to_le_bytes());
    file[62..64].copy_from_slice(&2u16.to_le_bytes());

    let text = records(&dir.write("omit", &file));
    assert!(text.contains("personality:omitted\t1"), "{text}");
}

#[test]
fn nonzero_oracle_exit_does_not_flush_partial_fde_or_report_missing() {
    let dir = TempDir::new("oracle-nonzero");
    let exe = std::env::current_exe().unwrap();
    // Send real FDE headers without CIE defaults. The first FDE has no
    // rows, the second exceeds the row budget and the third is cut off.
    // Use readelf's `exp` CFA marker so the rows are valid on every test host.
    let script = r#"#!/bin/sh
readelf "$@" | awk '
    /^Contents of the \.eh_frame section:/ { on = 1; print }
    on && / FDE / {
        print
        if (++n == 3) exit
        if (n == 2) {
            print "   LOC CFA"
            for (i = 0; i < 4097; ++i) print "0000000000001000 exp"
        }
    }'
exit 2
"#;
    let tool = dir.write("readelf-fail", script.as_bytes());
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_elf-unwind-audit"))
        .args(["file", "--no-llvm", "--readelf"])
        .arg(&tool)
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("oracle:readelf-fail:nonzero-exit\t1"),
        "{text}"
    );
    for counter in [
        "fdes-recognized\t2",
        "fdes-compared\t0",
        "fde-without-rows\t1",
        "fde-rows-truncated\t1",
    ] {
        assert!(
            text.contains(&format!("oracle:readelf-fail:{counter}\n")),
            "missing {counter}"
        );
    }
    assert!(!text.contains("fde-missing-in-oracle-output"), "{text}");
    assert!(!text.contains("no FDE recognized"), "{text}");
}

#[test]
fn scan_fails_immediately_when_records_tsv_cannot_be_created() {
    let dir = TempDir::new("records-dir");
    let input = dir.0.join("in");
    let out_dir = dir.0.join("out");
    fs::create_dir(&input).unwrap();
    fs::create_dir_all(out_dir.join("records.tsv")).unwrap();
    let file = elf64(|at| vec![(PT_LOAD, at, 0x1000, 16, 16)], 1, &[0; 16]);
    fs::write(input.join("a"), file).unwrap();
    // Block worker spawn too; scan must still fail at records.tsv creation without spawning workers.
    let result = audit(
        &["scan", "--jobs", "2", "--out", out_dir.to_str().unwrap()],
        &[&input],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("records.tsv"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!out_dir.join("worker-0.stderr").exists());
}

#[test]
fn empty_gnu_build_id_note_is_ignored_in_section_and_phdr() {
    let dir = TempDir::new("empty-build-id");
    let mut note = [4u32, 0, 3].map(u32::to_le_bytes).concat();
    note.extend_from_slice(b"GNU\0");
    // SHT_NOTE = 7, PT_NOTE = 4.
    let sec_file = elf64_sections(&[(b".note.gnu.build-id", 7, &note)]);
    let sec_text = records(&dir.write("sec", &sec_file));
    assert!(!sec_text.contains("build_id:0"), "{sec_text}");
    let phdr_file = elf64(
        |at| vec![(4, at, 0, note.len() as u64, note.len() as u64)],
        1,
        &note,
    );
    let phdr_text = records(&dir.write("phdr", &phdr_file));
    assert!(!phdr_text.contains("build_id:0"), "{phdr_text}");
}

/// A post-link strip can change the unwind sections without replacing the GNU build ID.
#[test]
fn scan_only_deduplicates_identical_build_id_matches() {
    let dir = TempDir::new("build-id");
    let mut note = [4u32, 4, 3].map(u32::to_le_bytes).concat();
    note.extend_from_slice(b"GNU\0abcd");
    // gABI §4, section types SHT_NOTE and SHT_PROGBITS.
    let with_frame = |byte| {
        elf64_sections(&[
            (b".note.gnu.build-id", 7, &note),
            (b".debug_frame", 1, &[byte; 8]),
        ])
    };
    let first = dir.write("first", &with_frame(1));
    let second = dir.write("second", &with_frame(2));
    let copy = dir.write("copy", &with_frame(2));
    let stripped = dir.write(
        "stripped",
        &elf64_sections(&[(b".note.gnu.build-id", 7, &note)]),
    );
    for (name, dedup) in [("default", true), ("all", false)] {
        let out = dir.0.join(name);
        let mut args = vec!["scan", "--jobs", "3", "--out", out.to_str().unwrap()];
        if !dedup {
            args.push("--no-dedup");
        }
        let status = audit(&args, &[&first, &second, &copy, &stripped]);
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        let records = fs::read_to_string(out.join("records.tsv")).unwrap();
        assert_eq!(
            records.matches("dedup:skipped-same-build-id").count(),
            usize::from(dedup),
            "{records}"
        );
        assert_eq!(
            records.lines().filter(|s| s.starts_with("F\t")).count(),
            4 - usize::from(dedup),
            "{records}"
        );
    }
}

/// LSB Core 5.0 §§10.6.1–2. A nonempty record and an empty record share
/// a start. Only the first covers either endpoint of the function.
#[test]
fn search_audit_distinguishes_recovered_endpoints_from_misses() {
    let dir = TempDir::new("search");
    let sample = |key: u32, start: u32| {
        // Data-relative pairs and a PC-relative pointer to the adjacent frame section.
        let mut data = vec![1, 0x1b, 3, 0x3b];
        for word in [24, 2, key, 48, key, 68] {
            data.extend_from_slice(&word.to_le_bytes());
        }
        // DWARF 5 §6.4.1. zR, RIP return column and CFA = RSP + 8.
        data.extend_from_slice(&[
            16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8,
        ]);
        for len in [16, 0] {
            let at = data.len() as u32;
            for word in [16, at + 4 - 28, start - (at + 8), len, 0] {
                data.extend_from_slice(&word.to_le_bytes());
            }
        }
        data.resize(0x90, 0);
        let mut file = elf64(
            |at| {
                vec![
                    (PT_LOAD, at, 0x1000, 0x90, 0x90),
                    (PT_GNU_EH_FRAME, at, 0x1000, 28, 28),
                ]
            },
            2,
            &data,
        );
        file[68] = 5; // gABI §5, PF_R | PF_X.
        file
    };
    let recovered = records(&dir.write("duplicate", &sample(0x80, 0x80)));
    assert!(recovered.contains("hdr:search-recovered\t2"), "{recovered}");
    assert!(
        !recovered.contains("rust-search_unwind_table-miss"),
        "{recovered}"
    );
    for key in [0x70, 0x90] {
        let shifted = records(&dir.write(&format!("shifted-{key}"), &sample(key, 0x80)));
        assert!(shifted.contains("hdr:search-recovered\t2"), "{shifted}");
        assert!(shifted.contains("anom:eh-frame-hdr-entry-loc-mismatch\t2"));
        assert!(!shifted.contains("rust-search_unwind_table-miss"));
    }
    // A concrete error in the selected FDE must still be visible.
    let mut broken = sample(0x80, 0x80);
    let data = broken.last_chunk_mut::<0x90>().unwrap();
    data[24..28].copy_from_slice(&0x200u32.to_le_bytes());
    let missed = records(&dir.write("unreadable", &broken));
    assert!(
        missed.contains("anom:rust-search_unwind_table-miss\t2"),
        "{missed}"
    );
    let outside = records(&dir.write("outside", &sample(0x120, 0x100)));
    assert!(outside.contains("hdr:search-outside-exec\t2"), "{outside}");
    assert!(
        !outside.contains("rust-search_unwind_table-miss"),
        "{outside}"
    );
}

/// overlapping-fdes, eh-frame-hdr-scan-fallback. A predecessor or a
/// neighboring record can cover the PC with the outer function's rows.
#[test]
fn search_audit_rejects_an_outer_function_for_a_nested_endpoint() {
    let dir = TempDir::new("nested-search");
    let sample = |keys: [u32; 3], outer_len| {
        // LSB Core 5.0 §§10.6.1–2. Three data-relative pairs, a zR CIE
        // and three PC-relative FDEs (DWARF 5 §6.4.1).
        let mut data = vec![1, 0x1b, 3, 0x3b];
        for word in [32, 3, keys[0], 56, keys[1], 76, keys[2], 96] {
            data.extend(word.to_le_bytes());
        }
        data.extend([
            16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8,
        ]);
        for (start, len) in [(0x100, outer_len), (0x140, 16), (0x180, 16)] {
            let at = data.len() as u32;
            for word in [16, at + 4 - 36, start - (at + 8), len, 0] {
                data.extend(word.to_le_bytes());
            }
        }
        data.resize(0x200, 0);
        let mut file = elf64(
            |at| {
                vec![
                    (PT_LOAD, at, 0x1000, 0x200, 0x200),
                    (PT_GNU_EH_FRAME, at, 0x1000, 36, 36),
                ]
            },
            2,
            &data,
        );
        file[68] = 5; // gABI §5, PF_R | PF_X.
        file
    };
    // Both endpoints of the first nested function select the covering
    // outer FDE in the raw search. All six endpoints need recovery.
    let shifted = records(&dir.write("shifted", &sample([0x120, 0x160, 0x1a0], 0x100)));
    assert!(shifted.contains("hdr:search-recovered\t6"), "{shifted}");
    assert!(!shifted.contains("rust-search_unwind_table-"), "{shifted}");
    // With only the last key shifted, neither the predecessor nor
    // the enclosing neighbor reveals a displacement at the last start.
    let hidden = records(&dir.write("hidden", &sample([0x100, 0x140, 0x1a0], 0x100)));
    assert!(
        hidden.contains("anom:rust-search_unwind_table-wrong-fde\t2"),
        "{hidden}"
    );
    assert!(hidden.contains("hdr:search-recovered\t1"), "{hidden}");
    // At the last byte of the outer range a later start can be correct.
    let overlap = records(&dir.write("overlap", &sample([0x100, 0x140, 0x180], 0x88)));
    assert!(!overlap.contains("rust-search_unwind_table-"), "{overlap}");
    assert!(!overlap.contains("hdr:search-recovered"), "{overlap}");
}

/// loongarch64-implicit-pcrel. LSB Core 5.0 §§10.6.1–2 and LoongArch
/// DWARF ABI, "CIE". Only the corrected range lies in executable memory.
#[test]
fn search_audit_checks_both_implicit_relative_endpoints() {
    let dir = TempDir::new("implicit");
    let mut data = vec![1, 0x1b, 3, 0x3b];
    for word in [16u32, 1, 0x80, 36] {
        data.extend(word.to_le_bytes());
    }
    data.extend([12, 0, 0, 0, 0, 0, 0, 0, 3, 0, 1, 0x7c, 1, 0x0c, 3, 0]);
    data.extend(20u32.to_le_bytes());
    data.extend(20u32.to_le_bytes());
    data.extend((0x80u64 - 44).to_le_bytes());
    data.extend(16u64.to_le_bytes());
    data.resize(0x90, 0);
    let mut file = elf64(
        |at| {
            vec![
                (PT_LOAD, at, 0x1000, 0x90, 0x90),
                (PT_GNU_EH_FRAME, at, 0x1000, 20, 20),
            ]
        },
        2,
        &data,
    );
    // System V gABI §§4–5, e_machine = EM_LOONGARCH and PF_R | PF_X.
    file[18..20].copy_from_slice(&258u16.to_le_bytes());
    file[68] = 5;
    let out = records(&dir.write("relative", &file));
    assert!(out.contains("hdr:implicit-pcrel\t1"), "{out}");
    assert!(out.contains("anom:eh-frame-hdr-entry-loc-mismatch\t1"));
    assert!(out.contains("hdr:search-recovered\t2"), "{out}");
    assert!(!out.contains("hdr:search-outside-exec"));
    assert!(!out.contains("rust-search_unwind_table-miss"));
}

#[test]
fn distinguishes_large_unsigned_cfa_offsets_from_truncated_operands() {
    // DWARF 5 §§6.4.2.2, 7.6. Test the unsigned operand of def_cfa and
    // def_cfa_offset at the boundary of the evaluator's signed representation.
    let dir = TempDir::new("unsigned-cfa");
    let sample = |prefix: &[u8], operand: &[u8]| {
        let mut cie = [0u32, u32::MAX].map(u32::to_le_bytes).concat();
        cie.extend_from_slice(&[1, 0, 1, 0x78, 16, 0x0c, 7, 8]);
        cie.extend_from_slice(prefix);
        cie.extend_from_slice(operand);
        let len = (cie.len() - 4) as u32;
        cie[..4].copy_from_slice(&len.to_le_bytes());
        records(&dir.write("offset", &elf64_sections(&[(b".debug_frame", 1, &cie)])))
    };
    for op in [&[0x0c, 7][..], &[0x0e]] {
        let max = [0xff; 9];
        let mut fitting = max;
        fitting[8] = 0x7f;
        let ok = sample(op, &fitting);
        assert!(!ok.contains("cfa-offset-out-of-range"), "{ok}");
        let short = sample(op, &max);
        assert!(short.contains("cfa-truncated-operand"), "{short}");
        assert!(!short.contains("cfa-offset-out-of-range"), "{short}");
        let wrapped = sample(op, &[&max[..], &[1]].concat());
        assert!(
            wrapped.contains("anom:cfa-offset-out-of-range\t1"),
            "{wrapped}"
        );
        assert!(wrapped.contains("0xffffffffffffffff"), "{wrapped}");
    }
}
