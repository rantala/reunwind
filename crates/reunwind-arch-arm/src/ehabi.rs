// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Arm EHABI exception index tables and frame unwinding instructions (EHABI32 §6, §7, §10).
//!
//! The cursor is independent of the operating system: callers supply the loaded `.ARM.exidx`
//! table (for example from the `PT_ARM_EXIDX` program header, AAELF32 §6.1) and the address
//! spaces holding the tables and the stack. EHABI tables describe a frame only at the points
//! where unwinding can start, the call sites (EHABI32 §10.3), so an activation sampled inside a
//! prologue or epilogue may unwind incorrectly; DWARF CFI does not have that limitation.

use reunwind_core::{MemoryAccess, UnwindError};
use reunwind_dwarf::{RegisterLocation, RegisterReader};

use crate::{Cursor, LR, NUM_REGS, PC, SP, THUMB_BIT, WORD_MASK, read_location};

/// Second index table word of a function whose frames cannot be unwound (EHABI32 §6).
pub const EXIDX_CANTUNWIND: u32 = 0x1;
/// Bit 31 marks an inline index entry (EHABI32 §6) and a compact model table entry (§7.3).
const COMPACT: u32 = 1 << 31;
/// Index table entries are two words (EHABI32 §6).
const INDEX_ENTRY_SIZE: u64 = 8;
const WORD_SIZE: u64 = 4;
/// Bits 24-27 of a compact model entry select the personality routine (EHABI32 §7.3).
const PERSONALITY_SHIFT: u32 = 24;
const PERSONALITY_MASK: u32 = 0xf;
/// `__aeabi_unwind_cpp_pr0` (Su16), `pr1` (Lu16), and `pr2` (Lu32) (EHABI32 §10.2).
const SU16: u8 = 0;
const LU16: u8 = 1;
const LU32: u8 = 2;
/// Core registers r0-r3 and r12 are not preserved across a call (AAPCS32 §6.1.1).
const SCRATCH: u16 = 0b0001_0000_0000_1111;

/// A loaded `.ARM.exidx` index table (EHABI32 §5.2, §6): `len` bytes at `addr`, such as the
/// segment of a `PT_ARM_EXIDX` program header (AAELF32 §6.1).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IndexTable {
    pub addr: u64,
    pub len: u64,
}

/// One index table entry (EHABI32 §6).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IndexEntry {
    /// Address of the entry in the index table.
    pub addr: u64,
    /// Start of the function, with the Thumb bit cleared.
    pub start_ip: u64,
    /// Start of the next function in the table, which ends this one; `None` for the last entry.
    pub end_ip: Option<u64>,
    pub content: EntryContent,
}

/// The second word of an index table entry (EHABI32 §6).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EntryContent {
    /// `EXIDX_CANTUNWIND`.
    CantUnwind,
    /// A compact model table entry stored in the index table itself (bit 31 set).
    Inline(u32),
    /// The address of the function's `.ARM.extab` entry.
    Table(u64),
}

/// The personality routine of an exception-handling table entry (EHABI32 §7).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Personality {
    /// `__aeabi_unwind_cpp_pr<index>` of the Arm-defined compact model (EHABI32 §7.3, §10.2).
    Compact(u8),
    /// The address of a generic model personality routine (EHABI32 §7.2).
    Generic(u64),
}

/// A decoded exception-handling table entry: its personality routine and the location of its
/// frame unwinding instructions.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct UnwindEntry {
    pub personality: Personality,
    /// Address of the personality routine's data after the unwinding instructions: the
    /// descriptors of the compact model or the language-specific data of the generic model.
    /// `None` for an entry stored inline in the index table.
    pub handler_data: Option<u64>,
    instructions: Instructions,
}

/// Where an entry's unwinding instructions are: the low `first_len` bytes of `first`, then
/// `words` more words at `words_addr`, each most significant byte first (EHABI32 §10.2).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct Instructions {
    first: u32,
    first_len: u8,
    words_addr: u64,
    words: u32,
}

impl IndexTable {
    /// Binary search the table, which is sorted by function start (EHABI32 §5.2 and §5.4.1),
    /// for the entry of the function containing `ip`. Function starts are compared with bit 0
    /// cleared, so `ip` should be a [`Cursor::lookup_ip`].
    pub fn lookup(
        &self,
        unwind_data: &dyn MemoryAccess,
        ip: u64,
    ) -> Result<IndexEntry, UnwindError> {
        if self.len == 0 {
            return Err(UnwindError::NoInfo);
        }
        let in_address_space = self
            .addr
            .checked_add(self.len)
            .is_some_and(|end| end <= WORD_MASK + 1);
        if !self.len.is_multiple_of(INDEX_ENTRY_SIZE) || !in_address_space {
            return Err(UnwindError::Invalid);
        }
        let count = self.len / INDEX_ENTRY_SIZE;
        // In bounds: `number < count`, and the table fits the 32-bit address space.
        let entry = |number: u64| self.addr + number * INDEX_ENTRY_SIZE;
        let start = |number: u64| function_start(unwind_data, entry(number));

        let first = start(0)?;
        if ip < first {
            return Err(UnwindError::NoInfo);
        }
        // Invariant: entry `low` starts at or before `ip`, and entries from `high` on start
        // after it. Each iteration halves the range, so the loop is bounded by log2(count).
        let (mut low, mut high, mut start_ip) = (0, count, first);
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            let middle_start = start(middle)?;
            if middle_start <= ip {
                (low, start_ip) = (middle, middle_start);
            } else {
                high = middle;
            }
        }
        let addr = entry(low);
        // Intended: the index records only function starts (EHABI32 §5.2, §6), so the last
        // entry covers every higher address, as in the Linux kernel's lookup
        // (arch/arm/kernel/unwind.c, search_index). Callers bound it by choosing the table of
        // the code range that contains `ip`. See docs/intended-behaviour.md.
        let end_ip = if low + 1 < count {
            Some(start(low + 1)?)
        } else {
            None
        };
        IndexEntry::read(unwind_data, addr, start_ip, end_ip)
    }
}

impl IndexEntry {
    /// Read one EXIDX entry already selected by a C accessor (EHABI32 §6).
    pub fn at(unwind_data: &dyn MemoryAccess, addr: u64) -> Result<Self, UnwindError> {
        let start = function_start(unwind_data, addr)?;
        Self::read(unwind_data, addr, start, None)
    }

    fn read(
        unwind_data: &dyn MemoryAccess,
        addr: u64,
        start_ip: u64,
        end_ip: Option<u64>,
    ) -> Result<Self, UnwindError> {
        let data_addr = add(addr, WORD_SIZE)?;
        let data = unwind_data.read_u32(data_addr)?;
        let content = if data == EXIDX_CANTUNWIND {
            EntryContent::CantUnwind
        } else if data & COMPACT != 0 {
            EntryContent::Inline(data)
        } else {
            EntryContent::Table(prel31(data_addr, data)?)
        };
        Ok(IndexEntry {
            addr,
            start_ip,
            end_ip,
            content,
        })
    }
}

impl IndexEntry {
    /// Decode the exception-handling table entry (EHABI32 §7, §10.2). Returns `StopUnwind` for
    /// `EXIDX_CANTUNWIND`, and `BadFrame` for reserved personality routine indices.
    pub fn decode(&self, unwind_data: &dyn MemoryAccess) -> Result<UnwindEntry, UnwindError> {
        match self.content {
            EntryContent::CantUnwind => Err(UnwindError::StopUnwind),
            EntryContent::Inline(word) => decode_compact(unwind_data, word, None),
            EntryContent::Table(addr) => {
                let word = unwind_data.read_u32(addr)?;
                if word & COMPACT != 0 {
                    decode_compact(unwind_data, word, Some(addr))
                } else {
                    decode_generic(unwind_data, word, addr)
                }
            }
        }
    }
}

impl IndexEntry {
    /// The personality routine of a generic model entry and the address of its handler data,
    /// under the GNU layout of [`Self::decode`]. `None` for the compact model, whose routines
    /// have no address in the table, and for `EXIDX_CANTUNWIND`.
    pub fn generic_personality(
        &self,
        unwind_data: &dyn MemoryAccess,
    ) -> Result<Option<(u64, u64)>, UnwindError> {
        let EntryContent::Table(addr) = self.content else {
            return Ok(None);
        };
        let word = unwind_data.read_u32(addr)?;
        if word & COMPACT != 0 {
            return Ok(None);
        }
        let entry = decode_generic(unwind_data, word, addr)?;
        Ok(match (entry.personality, entry.handler_data) {
            (Personality::Generic(routine), Some(data)) => Some((routine, data)),
            _ => None,
        })
    }
}

/// A compact model entry (EHABI32 §7.3, §10.2): Su16 keeps three instructions in the first
/// word; Lu16 and Lu32 keep two and give the count of additional words in bits 16-23.
fn decode_compact(
    unwind_data: &dyn MemoryAccess,
    word: u32,
    table: Option<u64>,
) -> Result<UnwindEntry, UnwindError> {
    // DEVIATION(arm-exidx-reserved-bits, EHABI32 §§6 and 7.3): Reject a
    // compact header with nonzero reserved bits 30:28 instead of stepping.
    // Why: libunwind (commit 80cf9885) decodes 0x90a8b0b0 as a valid pop.
    if word & 0x7000_0000 != 0 {
        return Err(UnwindError::BadFrame);
    }
    let index = ((word >> PERSONALITY_SHIFT) & PERSONALITY_MASK) as u8;
    let (first_len, words) = match index {
        SU16 => (3, 0),
        LU16 | LU32 => (2, (word >> 16) & 0xff),
        // Indices 3-15 are reserved (EHABI32 §7.3).
        _ => return Err(UnwindError::BadFrame),
    };
    let Some(addr) = table else {
        // An inline entry is a single word (EHABI32 §6): additional words cannot follow it.
        if words != 0 {
            return Err(UnwindError::BadFrame);
        }
        return Ok(UnwindEntry {
            personality: Personality::Compact(index),
            handler_data: None,
            instructions: Instructions {
                first: word,
                first_len,
                words_addr: 0,
                words: 0,
            },
        });
    };
    entry(
        unwind_data,
        Personality::Compact(index),
        word,
        first_len,
        addr,
        words,
    )
}

/// A generic model entry (EHABI32 §7.2): a prel31 offset to the personality routine and data
/// private to it. GCC and LLVM personality routines (`__gxx_personality_v0`,
/// `__gcc_personality_v0`) and the assemblers that build their entries (`.personality`) start
/// that data with the Lu16 layout without the index byte: the count of additional words in
/// bits 24-31, then three unwinding instructions (libgcc `__gnu_unwind_frame`, LLVM
/// `UnwindOpcodeAssembler::Finalize`).
fn decode_generic(
    unwind_data: &dyn MemoryAccess,
    word: u32,
    addr: u64,
) -> Result<UnwindEntry, UnwindError> {
    let personality = prel31(addr, word)?;
    let data_addr = add(addr, WORD_SIZE)?;
    let data = unwind_data.read_u32(data_addr)?;
    entry(
        unwind_data,
        Personality::Generic(personality),
        data,
        3,
        data_addr,
        data >> 24,
    )
}

/// An entry whose instructions start in `first` at `first_addr`, followed by `words` words.
fn entry(
    unwind_data: &dyn MemoryAccess,
    personality: Personality,
    first: u32,
    first_len: u8,
    first_addr: u64,
    words: u32,
) -> Result<UnwindEntry, UnwindError> {
    let words_addr = add(first_addr, WORD_SIZE)?;
    let handler_data = add(words_addr, u64::from(words) * WORD_SIZE)?;
    // The whole entry must be present; this also bounds the instruction reader.
    if words != 0 {
        unwind_data.read_u32(handler_data - WORD_SIZE)?;
    }
    Ok(UnwindEntry {
        personality,
        handler_data: Some(handler_data),
        instructions: Instructions {
            first,
            first_len,
            words_addr,
            words,
        },
    })
}

/// The start of the function named by the first word of an index entry. EHABI32 §6 allows
/// bit 0 to be set for a Thumb function.
fn function_start(unwind_data: &dyn MemoryAccess, place: u64) -> Result<u64, UnwindError> {
    let word = unwind_data.read_u32(place)?;
    // DEVIATION(arm-exidx-reserved-bits, EHABI32 §§6 and 7.3): Reject an
    // index start word with bit 31 set before decoding its PREL31 offset.
    // Why: libunwind (commit 80cf9885) ignores this invalid bit and steps.
    if word & COMPACT != 0 {
        return Err(UnwindError::BadFrame);
    }
    Ok(prel31(place, word)? & !THUMB_BIT)
}

/// Resolve a prel31 offset (EHABI32 §5.4.2; R_ARM_PREL31, AAELF32 §5.6.1.3): bits 0-30 are a
/// signed offset from the word's own address, and bit 31 does not take part.
fn prel31(place: u64, word: u32) -> Result<u64, UnwindError> {
    let offset = i64::from(((word << 1) as i32) >> 1);
    place
        .checked_add_signed(offset)
        .filter(|&target| target <= WORD_MASK)
        .ok_or(UnwindError::BadFrame)
}

/// Add to a 32-bit address, failing if the result leaves the address space.
fn add(addr: u64, delta: u64) -> Result<u64, UnwindError> {
    addr.checked_add(delta)
        .filter(|&sum| sum <= WORD_MASK)
        .ok_or(UnwindError::BadFrame)
}

/// Reads unwinding instructions one byte at a time (EHABI32 §10.2): in order of significance
/// within their word, then in increasing word address order. The reader ends at the end of
/// the entry; an implicit Finish follows.
struct Reader<'a> {
    unwind_data: &'a dyn MemoryAccess,
    current: u32,
    left_in_word: u8,
    next_word: u64,
    words_left: u32,
}

impl<'a> Reader<'a> {
    fn new(instructions: &Instructions, unwind_data: &'a dyn MemoryAccess) -> Self {
        Self {
            unwind_data,
            current: instructions.first,
            left_in_word: instructions.first_len,
            next_word: instructions.words_addr,
            words_left: instructions.words,
        }
    }

    fn next(&mut self) -> Result<Option<u8>, UnwindError> {
        if self.left_in_word == 0 {
            if self.words_left == 0 {
                return Ok(None);
            }
            self.current = self.unwind_data.read_u32(self.next_word)?;
            self.next_word = add(self.next_word, WORD_SIZE)?;
            self.words_left -= 1;
            self.left_in_word = 4;
        }
        self.left_in_word -= 1;
        Ok(Some((self.current >> (8 * self.left_in_word)) as u8))
    }

    /// The next byte of a multi-byte instruction, which cannot run past the entry.
    fn operand(&mut self) -> Result<u8, UnwindError> {
        self.next()?.ok_or(UnwindError::BadFrame)
    }
}

/// The virtual register set of the frame being unwound (EHABI32 §8.5) and its virtual stack
/// pointer (EHABI32 §10.3).
struct VirtualRegisters {
    locations: [RegisterLocation; NUM_REGS],
    vsp: u64,
    restored: u16,
}

impl VirtualRegisters {
    fn increment(&mut self, bytes: u64) -> Result<(), UnwindError> {
        self.vsp = add(self.vsp, bytes)?;
        Ok(())
    }

    /// Pop the core registers in `mask`, lowest numbered register at the lowest address. When
    /// r13 is popped, the loaded value replaces vsp after the whole instruction (EHABI32 §10.3
    /// remark b, §8.5.4).
    fn pop(&mut self, mask: u16, memory: &dyn MemoryAccess) -> Result<(), UnwindError> {
        let mut sp_slot = None;
        for (reg, location) in self.locations.iter_mut().enumerate() {
            if mask & (1 << reg) == 0 {
                continue;
            }
            *location = RegisterLocation::Mem(self.vsp);
            if reg == SP as usize {
                sp_slot = Some(self.vsp);
            }
            self.vsp = add(self.vsp, WORD_SIZE)?;
        }
        self.restored |= mask;
        if let Some(slot) = sp_slot {
            self.vsp = u64::from(memory.read_u32(slot)?);
        }
        Ok(())
    }
}

/// `sssscccc`: registers `ssss` to `ssss + cccc`, returning the first and the count.
fn register_range(operand: u8) -> (u8, u64) {
    (operand >> 4, u64::from(operand & 0xf) + 1)
}

impl Cursor {
    /// Unwind the current frame with the `.ARM.exidx` entry covering [`Cursor::lookup_ip`].
    /// Returns false at the end of the stack and keeps the current frame on errors:
    /// `NoInfo` when no entry covers the frame, `StopUnwind` for `EXIDX_CANTUNWIND` and
    /// "Refuse to unwind", and `BadFrame` for reserved or spare encodings and malformed entries.
    pub fn step_ehabi(
        &mut self,
        table: &IndexTable,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        if (self.pc & !THUMB_BIT) == 0 && !self.activation {
            return Ok(false);
        }
        let entry = table.lookup(unwind_data, self.lookup_ip())?;
        self.apply_exidx_entry(&entry, unwind_data, memory, registers)?
            .ok_or(UnwindError::StopUnwind)
    }

    /// Apply a selected index entry, distinguishing EHABI32 §6 CANTUNWIND
    /// and §10.3 "Refuse to unwind" (None) from accessor errors, including
    /// StopUnwind. Only an explicit refusal permits link-register fallback.
    /// Some(false) ends the walk without fallback.
    pub fn apply_exidx_entry(
        &mut self,
        entry: &IndexEntry,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<Option<bool>, UnwindError> {
        reunwind_core::FrameSource::Ehabi.note();
        if entry.content == EntryContent::CantUnwind {
            return Ok(None);
        }
        let decoded = entry.decode(unwind_data)?;
        self.execute_ehabi(&decoded, unwind_data, memory, registers)
    }

    /// Execute the frame unwinding instructions of a decoded entry (EHABI32 §10.3), tracking saved core
    /// and VFP registers. iWMMXt and authentication-code saves advance vsp.
    pub fn apply_ehabi(
        &mut self,
        entry: &UnwindEntry,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<bool, UnwindError> {
        self.execute_ehabi(entry, unwind_data, memory, registers)?
            .ok_or(UnwindError::StopUnwind)
    }

    fn execute_ehabi(
        &mut self,
        entry: &UnwindEntry,
        unwind_data: &dyn MemoryAccess,
        memory: &dyn MemoryAccess,
        registers: &dyn RegisterReader,
    ) -> Result<Option<bool>, UnwindError> {
        if (self.pc & !THUMB_BIT) == 0 && !self.activation {
            return Ok(Some(false));
        }
        // The initial vsp is the SP of the frame being unwound (EHABI32 §10.3).
        let mut vrs = VirtualRegisters {
            locations: self.locations,
            vsp: self.sp,
            restored: 0,
        };
        // AAPCS32 §6.1.2.1: the caller cannot rely on D0-D7 and D16-D31. A libunwind cursor
        // keeps reporting them.
        let mut vfp = if self.remote {
            self.vfp
        } else {
            self.vfp.preserved()
        };
        let mut reader = Reader::new(&entry.instructions, unwind_data);
        // The reader yields at most 3 + 4 * 255 bytes, which bounds the loop.
        while let Some(op) = reader.next()? {
            match op {
                // 00xxxxxx: vsp = vsp + (xxxxxx << 2) + 4.
                0x00..=0x3f => vrs.increment((u64::from(op & 0x3f) << 2) + 4)?,
                // 01xxxxxx: vsp = vsp - (xxxxxx << 2) - 4.
                0x40..=0x7f => {
                    vrs.vsp = vrs
                        .vsp
                        .checked_sub((u64::from(op & 0x3f) << 2) + 4)
                        .ok_or(UnwindError::BadFrame)?;
                }
                // 1000iiii iiiiiiii: pop r4-r15 under mask; all zero is "Refuse to unwind".
                0x80..=0x8f => {
                    let low = reader.operand()?;
                    let mask = (u16::from(op & 0x0f) << 12) | (u16::from(low) << 4);
                    if mask == 0 {
                        return Ok(None);
                    }
                    vrs.pop(mask, memory)?;
                }
                // 10011101 and 10011111: reserved register-to-register move prefixes.
                0x9d | 0x9f => return Err(UnwindError::BadFrame),
                // 1001nnnn: vsp = r[nnnn].
                0x90..=0x9f => {
                    let location = vrs.locations[usize::from(op & 0x0f)];
                    vrs.vsp = read_location(location, memory, registers)?;
                }
                // 10100nnn and 10101nnn: pop r4-r[4+nnn], and r14 with bit 3.
                0xa0..=0xaf => {
                    let mut mask = ((1u16 << ((op & 0x07) + 1)) - 1) << 4;
                    if op & 0x08 != 0 {
                        mask |= 1 << LR;
                    }
                    vrs.pop(mask, memory)?;
                }
                // 10110000: Finish.
                0xb0 => break,
                // 10110001 0000iiii: pop r0-r3 under mask; zero or high bits set are spare.
                0xb1 => {
                    let mask = reader.operand()?;
                    if mask == 0 || mask & 0xf0 != 0 {
                        return Err(UnwindError::BadFrame);
                    }
                    vrs.pop(u16::from(mask), memory)?;
                }
                // 10110010 uleb128: vsp = vsp + 0x204 + (uleb128 << 2).
                0xb2 => {
                    let value = read_uleb128(&mut reader)?;
                    vrs.increment(0x204 + (value << 2))?;
                }
                // 10110011 sssscccc: VFP D[ssss]-D[ssss+cccc] saved by FSTMFDX, 8N + 4 bytes;
                // only D0-D15 can be saved that way (remark d).
                0xb3 => {
                    let (first, count) = register_range(reader.operand()?);
                    // DEVIATION(ehabi-reserved-register-ranges, EHABI §10.3): A register
                    // range that runs past the last register of its kind (FSTMFDX past D15,
                    // iWMMXt past wR15, VPUSH past D31) is a Reserved encoding, and the
                    // personality routine fails on it (remarks e and f). libunwind pops such
                    // ranges anyway, as if those registers existed. Interop impact: on corrupt
                    // or foreign tables reunwind stops with an error where libunwind keeps
                    // going with a vsp the table does not define.
                    // Why: libunwind's decoder (commit ffc474b8) never checked the ranges, and
                    // the later fix of its VFP pop count (commit ec4b23bf) did not add a check.
                    if u64::from(first) + count > 16 {
                        return Err(UnwindError::BadFrame);
                    }
                    vfp.set_stack_slots(first, count, vrs.vsp);
                    vrs.increment(8 * count + 4)?;
                }
                // DEVIATION(ehabi-pac-instructions, EHABI §10.3): Instruction 10110100 pops the
                // Return Address Authentication Code pseudo-register, one word (remark g), and
                // 10110101 makes the current vsp the authentication modifier (remark h). An
                // integer-only cursor moves vsp past the popped code and needs no modifier.
                // libunwind refuses both as reserved. Interop impact: reunwind unwinds
                // frames of code built with return address signing (Armv8.1-M PACBTI,
                // `-mbranch-protection=pac-ret`), where libunwind stops.
                // Why: libunwind's decoder dates from commit ffc474b8 (2011), ten years before
                // EHABI 2021Q1 allocated 0xb4 and 2022Q3 allocated 0xb5, and none of its later
                // changes (most recently commit 85f89263) added them.
                0xb4 => vrs.increment(WORD_SIZE)?,
                // DEVIATION(ehabi-pac-instructions, EHABI §10.3): no vsp change for 0xb5.
                0xb5 => {}
                // 10111nnn: VFP D[8]-D[8+nnn] saved by FSTMFDX.
                0xb8..=0xbf => {
                    let count = u64::from(op & 0x07) + 1;
                    vfp.set_stack_slots(8, count, vrs.vsp);
                    vrs.increment(8 * count + 4)?;
                }
                // 11000nnn (nnn != 6, 7): iWMMXt wR[10]-wR[10+nnn], 8 bytes each.
                0xc0..=0xc5 => vrs.increment(8 * (u64::from(op & 0x07) + 1))?,
                // 11000110 sssscccc: iWMMXt wR[ssss]-wR[ssss+cccc].
                0xc6 => {
                    let (first, count) = register_range(reader.operand()?);
                    // DEVIATION(ehabi-reserved-register-ranges, EHABI §10.3): past wR15.
                    if u64::from(first) + count > 16 {
                        return Err(UnwindError::BadFrame);
                    }
                    vrs.increment(8 * count)?;
                }
                // 11000111 0000iiii: iWMMXt wCGR0-wCGR3 under mask, 4 bytes each.
                0xc7 => {
                    let mask = reader.operand()?;
                    if mask == 0 || mask & 0xf0 != 0 {
                        return Err(UnwindError::BadFrame);
                    }
                    vrs.increment(WORD_SIZE * u64::from(mask.count_ones()))?;
                }
                // 11001000 sssscccc: VFP D[16+ssss]-D[16+ssss+cccc] saved by VPUSH, 8N bytes.
                0xc8 => {
                    let (first, count) = register_range(reader.operand()?);
                    // DEVIATION(ehabi-reserved-register-ranges, EHABI §10.3): past D31.
                    if 16 + u64::from(first) + count > 32 {
                        return Err(UnwindError::BadFrame);
                    }
                    vfp.set_stack_slots(16 + first, count, vrs.vsp);
                    vrs.increment(8 * count)?;
                }
                // 11001001 sssscccc: VFP D[ssss]-D[ssss+cccc] saved by VPUSH.
                0xc9 => {
                    let (first, count) = register_range(reader.operand()?);
                    vfp.set_stack_slots(first, count, vrs.vsp);
                    vrs.increment(8 * count)?;
                }
                // 11010nnn: VFP D[8]-D[8+nnn] saved by VPUSH.
                0xd0..=0xd7 => {
                    let count = u64::from(op & 0x07) + 1;
                    vfp.set_stack_slots(8, count, vrs.vsp);
                    vrs.increment(8 * count)?;
                }
                // Spare: 1011011n, 11001yyy (yyy != 000, 001), and 11xxxyyy (xxx > 010)
                // (remark f).
                0xb6 | 0xb7 | 0xca..=0xcf | 0xd8..=0xff => return Err(UnwindError::BadFrame),
            }
        }

        // Finish (remark c): the return address is r14 unless the instructions set r15. It is
        // then the caller's PC, and the caller's own r14 is unknown.
        // An explicit r15 can be a signal restorer's interrupted PC.
        let mut locations = vrs.locations;
        let from_lr = vrs.restored & (1 << PC) == 0;
        if from_lr {
            // DEVIATION(arm-consumed-lr, EHABI32 §10.3): A second Finish
            // requires a fresh LR source, even if the VSP changed.
            // Why: libunwind (commit 80cf9885) can repeatedly reuse the same
            // saved address. Distinct slots still allow recursion.
            let lr = locations[LR as usize];
            if lr == RegisterLocation::Null || self.reuses_lr(lr) {
                return Ok(Some(false));
            }
            locations[PC as usize] = lr;
            if !self.remote {
                locations[LR as usize] = RegisterLocation::Null;
            }
        }
        // AAPCS32 §6.1.1: the caller cannot rely on the argument and scratch registers.
        for (reg, location) in locations.iter_mut().enumerate() {
            if !self.remote && SCRATCH & !vrs.restored & (1 << reg) != 0 {
                *location = RegisterLocation::Null;
            }
        }
        let pc = read_location(locations[PC as usize], memory, registers)?;
        if from_lr {
            crate::check_return_address(pc)?;
        }
        let stepped = self.finish_step(locations, pc, vrs.vsp, false)?;
        self.vfp = vfp;
        Ok(Some(stepped))
    }
}

/// The unsigned LEB128 operand of 10110010 (DWARF 5 §7.6), which must fit a 32-bit vsp.
fn read_uleb128(reader: &mut Reader<'_>) -> Result<u64, UnwindError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = reader.operand()?;
        let bits = u64::from(byte & 0x7f);
        if bits != 0 {
            value |= bits.checked_shl(shift).ok_or(UnwindError::BadFrame)?;
            if shift >= 32 || value > WORD_MASK {
                return Err(UnwindError::BadFrame);
            }
        }
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift = shift.saturating_add(7);
    }
}
