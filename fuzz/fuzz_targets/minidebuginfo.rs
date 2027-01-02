// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![cfg_attr(not(test), no_main)]

use reunwind_core::UnwindError;
use reunwind_os::maps::open_embedded_debuginfo;

const MAX_INPUT: usize = 16384;

/// Decompress the input as a `.gnu_debugdata` section (GDB Manual §18.4) and
/// return the size and the class of the ELF file in it.
fn exercise(data: &[u8]) -> Result<(usize, u8), UnwindError> {
    if data.len() > MAX_INPUT {
        return Err(UnwindError::Invalid);
    }
    let file = open_embedded_debuginfo(data)?;
    assert!(file.is_embedded());
    let class = if let Some(elf) = file.elf() {
        let _ = elf.debug_frame_range();
        let _ = elf.lookup_symbol(0x1000, 0);
        2
    } else {
        // Only an ELF file of either class is accepted.
        let elf = file.elf32().unwrap();
        let _ = elf.debug_frame_range();
        let _ = elf.lookup_symbol(0x1000, 0);
        1
    };
    Ok((file.as_slice().len(), class))
}

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = exercise(data);
});

#[cfg(test)]
mod tests {
    use super::*;
    use reunwind_core::UnwindError::*;

    #[test]
    fn seeds_have_their_outcomes() {
        let expected = [
            ("crc32-x86-filter", Ok((0x40, 2))),
            ("crc64", Ok((0x40, 2))),
            ("delta-filter", Err(Invalid)),
            ("dictionary-4-gib", Err(Invalid)),
            ("dictionary-64-mib", Ok((0x40, 2))),
            ("empty", Err(Invalid)),
            ("footer-backward-size-huge", Err(Invalid)),
            ("index-records-huge", Err(Invalid)),
            ("index-size-larger", Err(Invalid)),
            ("index-size-one-tib", Err(Invalid)),
            ("index-size-smaller", Err(Invalid)),
            ("index-size-zero", Err(Invalid)),
            ("stored-elf32", Ok((0x34, 1))),
            ("stored-elf64", Ok((0x40, 2))),
            ("stored-other-file", Err(Invalid)),
            ("stream-padding", Err(Invalid)),
            ("two-blocks-without-check", Ok((0x40, 2))),
            ("two-streams", Err(Invalid)),
        ];
        reunwind_fuzz::check_seeds("minidebuginfo", &expected, exercise);
    }
}
