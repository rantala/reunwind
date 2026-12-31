<!--
SPDX-License-Identifier: MIT OR Apache-2.0
Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
-->

# reunwind-elf

Look up unwind sections, load segments, symbols, and separate debuginfo
identifiers in ELF images. The `no_std` parser borrows its input slice and
checks bounds as each record is accessed. `Elf64File` reads little- and
big-endian images. `Elf32File` reads little-endian images, including Arm
exception index tables.

Without section headers, both readers locate exported symbols through
`PT_DYNAMIC`. They use the SysV or GNU hash table to bound the symbol
count and translate link addresses through file-backed load segments.
The SysV reader handles s390x 64-bit hash entries. An unusable SysV
table still allows lookup through a valid GNU table.
Local symbols omitted from the dynamic table still need separate debug
information.

Both readers follow `p_align` in note segments and `sh_addralign` in note
sections when locating GNU build IDs. Like GNU readelf and GDB, they
use four-byte padding for descriptors and subsequent notes when the
declared alignment is less than four. Larger alignments must be powers
of two.

This example reads the GNU build ID from an executable when the linker has
included one. The caller owns the file bytes for the lifetime of the result.

```rust
use reunwind_elf::{Elf32File, Elf64File};

fn build_id(image: &[u8]) -> Option<&[u8]> {
    if let Some(elf) = Elf64File::parse(image) {
        elf.gnu_build_id()
    } else {
        Elf32File::parse(image)?.gnu_build_id()
    }
}

let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
if let Some(id) = build_id(&image) {
    for byte in id {
        print!("{byte:02x}");
    }
    println!();
}
```

For a loaded object, use `load_offset` with its mapping start, file offset,
and sampled instruction pointer before looking up a symbol. When a separate
debug file reuses the file offset of an empty executable segment for data,
`load_offset` uses the segment's memory extent to locate the original code.
Symbol and string table reads still require file-backed bytes.

`lookup_symbol` prefers in-bounds sized symbols over unsized labels, resolves `SHN_XINDEX`
through `SHT_SYMTAB_SHNDX`, bounds unsized labels to their own `SHF_ALLOC`
section and at or after preceding sized symbols in that section, matches
unresolved reserved section indices (`>= SHN_LORESERVE`) only at exact
addresses, and breaks equal-offset ties by symbol type, tighter `st_size`,
and ELF binding (`STB_GLOBAL`/`STB_GNU_UNIQUE > STB_WEAK > STB_LOCAL`).
An `ElfRange` provides both a file offset for slicing the image and a
virtual address for decoding relative pointers in the unwind tables. The
field layouts follow System V gABI chapters 4–5 and LSB Core 5.0 §10.

## Inspect ELF files

The `readelf` example runs on the host and reads i386, Arm, x86-64,
AArch64, RV64, LoongArch64 and big-endian s390x files. With no arguments
it prints its own ELF header summary, build ID (when present) and unwind
metadata. From the workspace root, run

```sh
cargo run --locked -p reunwind-elf --example readelf
cargo run --locked -p reunwind-elf --example readelf -- -hlS /path/to/arm.elf /path/to/s390x.elf
```

From an unpacked crate, use `cargo run --example readelf -- -hlS /path/to/elf`.
Pass `-h` for the header summary, `-l` for program headers or `-S` for
section headers. Combine flags to request several views.

A sectionless executable can still advertise its unwind header through
the `PT_GNU_EH_FRAME` program header.
