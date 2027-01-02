// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Helpers shared by the fuzz targets.

use std::cell::Cell;
use std::fmt::Debug;
use std::path::Path;

use reunwind_core::{ByteOrder, MemoryAccess, SliceMemory, UnwindError};

/// Target memory that counts its reads and can mark a byte where the
/// accessor asks to stop the walk (`-UNW_ESTOPUNWIND`, unw_create_addr_space(3)).
pub struct Probe<'a> {
    inner: SliceMemory<'a>,
    stop: Option<u64>,
    stopped: Cell<bool>,
    reads: Cell<usize>,
}

impl<'a> Probe<'a> {
    pub fn new(inner: SliceMemory<'a>, stop: Option<u64>) -> Self {
        Self {
            inner,
            stop,
            stopped: Cell::new(false),
            reads: Cell::new(0),
        }
    }

    /// Whether a read hit the stop byte and how many reads occurred since the last call.
    pub fn take(&self) -> (bool, usize) {
        (self.stopped.take(), self.reads.take())
    }

    fn check(&self, addr: u64, len: usize) -> Result<(), UnwindError> {
        self.reads.set(self.reads.get() + 1);
        // The last byte of a read can be u64::MAX, with no representable end.
        if self
            .stop
            .and_then(|stop| stop.checked_sub(addr))
            .is_some_and(|offset| offset < len as u64)
        {
            self.stopped.set(true);
            return Err(UnwindError::StopUnwind);
        }
        Ok(())
    }
}

impl MemoryAccess for Probe<'_> {
    fn byte_order(&self) -> ByteOrder {
        self.inner.byte_order()
    }

    fn read_u8(&self, addr: u64) -> Result<u8, UnwindError> {
        self.check(addr, 1)?;
        self.inner.read_u8(addr)
    }

    fn read_u16(&self, addr: u64) -> Result<u16, UnwindError> {
        self.check(addr, 2)?;
        self.inner.read_u16(addr)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, UnwindError> {
        self.check(addr, 4)?;
        self.inner.read_u32(addr)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, UnwindError> {
        self.check(addr, 8)?;
        self.inner.read_u64(addr)
    }

    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), UnwindError> {
        self.check(addr, buf.len())?;
        self.inner.read_bytes(addr, buf)
    }
}

/// Run `exercise` on every seed of `target` and compare the outcome with the
/// one listed for it. A seed without an entry, or an entry without a seed, fails.
pub fn check_seeds<T: Debug + PartialEq>(
    target: &str,
    expected: &[(&str, T)],
    exercise: impl Fn(&[u8]) -> T,
) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    let mut names: Vec<String> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let mut listed: Vec<&str> = expected.iter().map(|&(name, _)| name).collect();
    listed.sort_unstable();
    assert_eq!(names, listed, "{target}: seeds and expectations differ");
    let mut wrong = Vec::new();
    for (name, want) in expected {
        let got = exercise(&std::fs::read(directory.join(name)).unwrap());
        if got != *want {
            wrong.push(format!("{name}:\n  got  {got:?}\n  want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{target}:\n{}", wrong.join("\n"));
}
