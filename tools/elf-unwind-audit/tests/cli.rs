// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Runs the audit binary on small ELF files that real toolchains do not produce.

#![cfg(test)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
