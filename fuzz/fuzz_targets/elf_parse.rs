// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_elf::corefile::{CoreFile, FileMappings, NT_FILE, NT_PRSTATUS};
use reunwind_elf::{
    gnu_debuglink_crc32, Compression, Elf32File, Elf64File, Elf64Header, ElfRange, SymbolMatch,
    PT_LOAD,
};

const MAX_INPUT: usize = 65536;
// Header counts are clamped to readable entries. This bounds the time per input.
const MAX_ITEMS: usize = 8192;

/// What the unwinder takes from a file.
#[derive(Debug, Default, PartialEq)]
struct Summary {
    /// File offset and size of `.eh_frame_hdr`, `.eh_frame` and `.debug_frame`.
    header: Option<(u64, u64)>,
    frame: Option<(u64, u64)>,
    debug: Option<(u64, u64)>,
    /// The stated size of a compressed `.debug_frame`.
    compressed: Option<(Compression, u64)>,
    /// The size of `.gnu_debugdata`.
    embedded: Option<usize>,
    build_id: Option<Vec<u8>>,
    link: Option<String>,
    got: Option<u64>,
    /// The symbol at the raw address of the trailer, moved by its load bias.
    symbol: Option<(String, u64)>,
}

/// What the unwinder takes from a core.
#[derive(Debug, Default, PartialEq)]
struct Core {
    segments: usize,
    notes: usize,
    mappings: usize,
    /// The bytes at the raw address of the trailer.
    memory: Option<[u8; 8]>,
}

#[derive(Debug, Default, PartialEq)]
struct Outcome {
    elf: Option<Summary>,
    core: Option<Core>,
}

fn in_file(range: Option<ElfRange>, data: &[u8]) -> Option<(u64, u64)> {
    let range = range?;
    let end = range.file_offset.checked_add(range.size);
    assert!(end.is_some_and(|end| end <= data.len() as u64), "{range:?}");
    Some((range.file_offset, range.size))
}

fn symbol(found: Option<SymbolMatch<'_>>) -> Option<(String, u64)> {
    let found = found?;
    assert!(!found.name.is_empty() && !found.name.contains(&0));
    assert!(
        found.st_size == 0 || found.offset < found.st_size,
        "{found:?}"
    );
    let name = String::from_utf8_lossy(found.name).into_owned();
    Some((name, found.offset))
}

macro_rules! summary {
    ($elf:expr, $data:expr, $raw:expr, $bias:expr) => {
        Summary {
            header: in_file($elf.eh_frame_hdr_range(), $data),
            frame: in_file($elf.eh_frame_range(), $data),
            debug: in_file($elf.debug_frame_range(), $data),
            compressed: $elf
                .compressed_debug_frame()
                .map(|section| (section.format, section.size)),
            embedded: $elf.gnu_debugdata().map(<[u8]>::len),
            build_id: $elf.gnu_build_id().map(<[u8]>::to_vec),
            link: $elf
                .gnu_debuglink()
                .map(|link| String::from_utf8_lossy(link.filename).into_owned()),
            got: $elf.pltgot().map(Into::into),
            symbol: symbol($elf.lookup_symbol($raw.wrapping_add($bias), $bias)),
        }
    };
}

/// Two words from the end of the input, where no ELF header points by default.
/// They select the addresses to look up.
fn trailer(data: &[u8]) -> (u64, u64) {
    let word = |back: usize| {
        data.len()
            .checked_sub(back)
            .and_then(|at| data.get(at..at + 8))
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    };
    (word(16), word(8))
}

/// The raw address, one near `base`, and the ends of a range.
fn addresses(raw: u64, base: u64, size: u64) -> [u64; 5] {
    let near = base.wrapping_add(raw & 0xffff);
    let end = base.wrapping_add(size);
    [raw, near, base, end.wrapping_sub(1), end]
}

fn fuzz_elf64(data: &[u8], elf: &Elf64File, raw: u64, bias: u64) -> Summary {
    for shdr in elf.section_headers().take(MAX_ITEMS) {
        let _ = elf.section_name(&shdr);
        let _ = elf.section_bytes(&shdr);
        let _ = elf.loaded_section_bytes(&shdr);
    }
    let load = elf
        .program_headers()
        .take(MAX_ITEMS)
        .find(|phdr| phdr.p_type == PT_LOAD);
    let (vaddr, offset, size) = load.map_or((0, 0, 0), |p| (p.p_vaddr, p.p_offset, p.p_memsz));
    for bias in [0, bias] {
        let _ = elf.runtime_load_bounds(bias);
        for address in addresses(raw, vaddr, size) {
            let ip = address.wrapping_add(bias);
            let _ = elf.load_offset(vaddr.wrapping_add(bias), offset, ip);
            let _ = elf.load_offset(bias, raw, ip);
            let _ = elf.is_in_plt(ip, bias);
            let symbol = elf.lookup_symbol(ip, bias);
            let _ = elf.lookup_proc_name(ip, bias);
            if let Some(symbol) = symbol {
                assert!(symbol.name.len() <= elf.bytes().len());
            }
        }
    }
    summary!(elf, data, raw, bias)
}

fn fuzz_elf32(data: &[u8], elf: &Elf32File, raw: u32, bias: u32) -> Summary {
    for index in 0..elf.section_header_count().min(MAX_ITEMS) {
        if let Some(shdr) = elf.shdr(index) {
            let _ = elf.section_name(&shdr);
        }
    }
    in_file(elf.arm_exidx_range(), data);
    let load = (0..elf.program_header_count().min(MAX_ITEMS))
        .filter_map(|index| elf.phdr(index))
        .find(|phdr| phdr.kind == PT_LOAD);
    let (vaddr, offset, size) = load.map_or((0, 0, 0), |p| (p.vaddr, p.file_offset, p.mem_size));
    for bias in [0, bias] {
        let _ = elf.runtime_load_bounds(bias);
        for address in addresses(raw.into(), vaddr.into(), size.into()) {
            let ip = (address as u32).wrapping_add(bias);
            let _ = elf.load_offset(vaddr.wrapping_add(bias), offset, ip);
            let _ = elf.load_offset(bias, raw, ip);
            // AAELF32 "Symbol Values": a Thumb function has bit 0 set. The native name
            // lookup counts offsets from the tagged value, so it can find one name less.
            for ip in [ip & !1, ip | 1] {
                let plain = elf.lookup_symbol(ip, bias);
                let tagged = elf.lookup_proc_name(ip, bias);
                assert!(plain.is_some() || tagged.is_none());
            }
        }
    }
    summary!(elf, data, raw, bias)
}

fn fuzz_core(core: CoreFile, raw: u64) -> Core {
    let mut found = Core::default();
    let mut out = [0; 256];
    let load = core.segments().find(|seg| seg.kind == PT_LOAD);
    let (base, size) = load.map_or((0, 0), |seg| (seg.address, seg.mem_size));
    for address in addresses(raw, base, size) {
        if let Some((segment, bytes)) = core.dumped_segment(address) {
            assert!(segment.contains(address));
            assert!(address - segment.address < bytes.len() as u64);
        }
        for len in [1, 8, out.len()] {
            // The backing file supplies part of a request, as at the end of a mapping.
            let _ = core.read_memory(address, &mut out[..len], |_, part| {
                part.fill(0);
                Some(part.len().div_ceil(2))
            });
        }
    }
    found.segments = core.segments().take(MAX_ITEMS).count();
    let mut word = [0; 8];
    found.memory = core.read_memory(raw, &mut word, |_, _| None).map(|()| word);
    for note in core.notes().take(MAX_ITEMS) {
        found.notes += 1;
        for width in [4, 8] {
            if note.kind != NT_FILE {
                break;
            }
            if let Some(mappings) = FileMappings::parse(note.data, width, core.order) {
                for mapping in mappings {
                    assert!(mapping.start < mapping.end && !mapping.path.contains(&0));
                    found.mappings += 1;
                }
            }
        }
    }
    for kind in [NT_FILE, NT_PRSTATUS] {
        assert!(core.linux_notes(kind).take(MAX_ITEMS).count() <= found.notes);
    }
    found
}

fn exercise(data: &[u8]) -> Outcome {
    let mut outcome = Outcome::default();
    if data.len() > MAX_INPUT {
        return outcome;
    }
    let _ = gnu_debuglink_crc32(data);
    let (raw, bias) = trailer(data);
    if let Some((header, _)) = Elf64Header::parse_live(data) {
        // Section counts are not in a live image, so only the header agrees.
        assert!(Elf64File::parse(data).is_none_or(|elf| elf.header() == header));
    }
    if let Some(elf) = Elf64File::parse(data) {
        outcome.elf = Some(fuzz_elf64(data, &elf, raw, bias));
    }
    if let Some(elf) = Elf32File::parse(data) {
        // EI_CLASS makes the two parsers exclusive.
        assert_eq!(outcome.elf, None);
        outcome.elf = Some(fuzz_elf32(data, &elf, raw as u32, bias as u32));
    }
    if let Some(core) = CoreFile::parse(data) {
        outcome.core = Some(fuzz_core(core, raw));
    }
    outcome
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(summary: Summary) -> Outcome {
        Outcome {
            elf: Some(summary),
            core: None,
        }
    }

    fn core(segments: usize, notes: usize, mappings: usize, memory: Option<[u8; 8]>) -> Outcome {
        Outcome {
            elf: Some(Summary::default()),
            core: Some(Core {
                segments,
                notes,
                mappings,
                memory,
            }),
        }
    }

    /// The sections that most of the seeds share.
    fn metadata() -> Summary {
        Summary {
            header: Some((0x110, 0xc)),
            frame: Some((0x120, 4)),
            compressed: Some((Compression::Zstd, 0x1000)),
            embedded: Some(5),
            build_id: Some(vec![0xde, 0xad, 0xbe, 0xef]),
            link: Some("lib.debug".into()),
            symbol: Some(("first".into(), 4)),
            ..Summary::default()
        }
    }

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("core32-load-crosses-4-gib", core(1, 0, 0, None)),
            (
                "core32-load-ends-at-4-gib",
                core(
                    2,
                    1,
                    1,
                    Some([0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f]),
                ),
            ),
            (
                "arm-thumb-symbol",
                elf(Summary {
                    symbol: Some(("thumb_function".into(), 2)),
                    ..Summary::default()
                }),
            ),
            ("bad-magic", Outcome::default()),
            (
                "core-file-note-count-wraps",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-file-note-missing-name",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-file-note-offset-wraps",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-file-note-page-zero",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-file-note-reversed-range",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            ("core-load-ends-at-top", core(1, 0, 0, None)),
            ("core-load-file-range-wraps", core(1, 0, 0, None)),
            ("core-load-larger-in-file", core(1, 0, 0, None)),
            ("core-load-wraps", core(1, 0, 0, None)),
            (
                "core-note-data-past-end",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-note-name-huge",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-note-segment-past-end",
                core(
                    2,
                    1,
                    0,
                    Some([0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b]),
                ),
            ),
            (
                "core-overlapping-loads",
                core(
                    3,
                    1,
                    0,
                    Some([0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23]),
                ),
            ),
            (
                "core64-notes",
                core(
                    2,
                    2,
                    2,
                    Some([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]),
                ),
            ),
            ("elf32-load", elf(Summary::default())),
            (
                "elf32-metadata",
                elf(Summary {
                    header: Some((0xd4, 0xc)),
                    frame: Some((0xe4, 4)),
                    ..metadata()
                }),
            ),
            (
                "elf64-address-past-sized-symbol",
                elf(Summary {
                    symbol: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-compression-header-truncated",
                elf(Summary {
                    compressed: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-compression-reserved",
                elf(Summary {
                    compressed: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-debuglink-parent",
                elf(Summary {
                    link: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-debuglink-traversal",
                elf(Summary {
                    link: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-dynamic-gnu-buckets-huge",
                elf(Summary {
                    got: Some(0x1234),
                    ..Summary::default()
                }),
            ),
            (
                "elf64-dynamic-gnu-chain-unterminated",
                elf(Summary {
                    got: Some(0x1234),
                    ..Summary::default()
                }),
            ),
            (
                "elf64-dynamic-gnu-hash",
                elf(Summary {
                    got: Some(0x1234),
                    symbol: Some(("first".into(), 3)),
                    ..Summary::default()
                }),
            ),
            (
                "elf64-dynamic-strings-past-end",
                elf(Summary {
                    got: Some(0x1234),
                    ..Summary::default()
                }),
            ),
            (
                "elf64-dynamic-sysv-buckets-huge",
                elf(Summary {
                    got: Some(0x1234),
                    ..Summary::default()
                }),
            ),
            (
                "elf64-dynamic-sysv-hash",
                elf(Summary {
                    got: Some(0x1234),
                    symbol: Some(("first".into(), 3)),
                    ..Summary::default()
                }),
            ),
            ("elf64-extended-numbering", elf(metadata())),
            ("elf64-extended-numbering-huge", elf(metadata())),
            ("elf64-load", elf(Summary::default())),
            ("elf64-load-wraps", elf(metadata())),
            ("elf64-metadata", elf(metadata())),
            (
                "elf64-metadata-be",
                elf(Summary {
                    symbol: Some(("second".into(), 4)),
                    ..metadata()
                }),
            ),
            (
                "elf64-note-align-huge",
                elf(Summary {
                    build_id: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-note-align-odd",
                elf(Summary {
                    build_id: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-section-range-wraps",
                elf(Summary {
                    header: None,
                    ..metadata()
                }),
            ),
            ("elf64-shentsize-overlapping", elf(Summary::default())),
            ("elf64-shentsize-zero", elf(Summary::default())),
            ("elf64-shoff-wraps", elf(Summary::default())),
            (
                "elf64-shstrndx-reserved",
                elf(Summary {
                    build_id: Some(vec![0xde, 0xad, 0xbe, 0xef]),
                    symbol: Some(("first".into(), 4)),
                    ..Summary::default()
                }),
            ),
            (
                "elf64-symbol-entsize-huge",
                elf(Summary {
                    symbol: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-symbol-entsize-zero",
                elf(Summary {
                    symbol: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-symbol-strings-link",
                elf(Summary {
                    symbol: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-symbol-strings-unterminated",
                elf(Summary {
                    header: Some((0x108, 0xc)),
                    frame: Some((0x118, 4)),
                    symbol: None,
                    ..metadata()
                }),
            ),
            (
                "elf64-zdebug-frame",
                elf(Summary {
                    compressed: Some((Compression::Zlib, 0x200)),
                    ..Summary::default()
                }),
            ),
            ("huge-phnum", Outcome::default()),
            ("truncated-ehdr", Outcome::default()),
        ];
        reunwind_fuzz::check_seeds("elf_parse", &expected, exercise);
    }
}
