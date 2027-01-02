// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! Instruction decoders for x86-64 frames that have no DWARF unwind info.
//!
//! When `find_proc_info` has nothing for an IP, the caller can still often be found from the
//! machine code around it, including PLT entries and the epilogue or prologue of the
//! function a signal interrupted. [`crate::remote`] decides when each decoder applies.
//!
//! Encodings are from the Intel 64 and IA-32 Architectures Software Developer's Manual,
//! Volume 2 (instruction set reference): `PUSH r64` `50+rd` and `POP r64` `58+rd`, with a
//! `REX.B` prefix (`41`) selecting r8-r15 (Vol. 2 §2.2.1.2, Table 3-1); `RET` `C3` (also with
//! an ignored `F3` prefix); `LEAVE` `C9`; `ADD r/m64, imm8` `REX.W 83 /0 ib` and
//! `ADD r/m64, imm32` `REX.W 81 /0 id`, `SUB` the same with `/5`; `MOV r/m64, r64`
//! `REX.W 89 /r`; `CALL rel32` `E8 cd` and `CALL r/m64` `FF /2`; `ENDBR64` `F3 0F 1E FA`; and
//! the ModR/M byte of Vol. 2 §2.1.5, Table 2-2.

/// Byte access to the code and stack of the process being unwound.
pub trait CodeMemory {
    /// The byte at `addr`, or `None` if it cannot be read.
    fn byte(&self, addr: u64) -> Option<u8>;
}

/// DWARF register number (AMD64 psABI v1.0 §3.6.2, Figure 3.36) of each general-purpose
/// register by its encoding in an opcode's `rd` field or ModR/M `reg` field plus `REX.B` or
/// `REX.R` (Intel SDM Vol. 2, Table 3-1): rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8-r15.
const ENCODING_TO_DWARF: [usize; 16] = [0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15];

/// Instructions followed forward from the IP before giving up on an epilogue.
const EPILOGUE_SCAN_LIMIT: usize = 64;

/// Stack layout of a frame found by decoding its instructions, relative to its current `%rsp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Bytes from `%rsp` to the return address.
    pub ra_offset: u64,
    /// `%rsp`-relative offset of the slot each register is saved in, by DWARF register number.
    pub saved: [Option<u64>; 16],
}

/// Result of decoding forward from the IP as a function epilogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "returned by value once per fallback step; boxing needs an allocator"
)]
pub enum Epilogue {
    /// The IP is in an epilogue that releases the frame and returns.
    Inside(DecodedFrame),
    /// The IP is not at an epilogue instruction.
    Outside,
    /// The IP is in an epilogue that cannot be followed (it needs `%rbp`, switches stacks, or
    /// continues with something other than pops and a return): use no instruction heuristic.
    Unfollowable,
}

/// Read a little-endian 32-bit immediate at `addr`.
fn imm32(mem: &impl CodeMemory, addr: u64) -> Option<u32> {
    let mut bytes = [0u8; 4];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = mem.byte(addr.checked_add(i as u64)?)?;
    }
    Some(u32::from_le_bytes(bytes))
}

/// Whether `modrm` encodes `/2` (the `CALL` form of opcode `FF`) with addressing mode `mode`.
fn is_call_modrm(modrm: u8, mode: u8) -> bool {
    modrm >> 6 == mode && (modrm >> 3) & 7 == 2
}

/// ModR/M `r/m` value that selects a SIB byte for modes `00`, `01` and `10`.
const RM_SIB: u8 = 0b100;
/// ModR/M `r/m` value that selects RIP-relative `disp32` addressing for mode `00`.
const RM_RIP_RELATIVE: u8 = 0b101;

/// Whether the instruction ending just before `ra` is a `CALL`, so that `ra` is plausibly a
/// return address. Recognises `CALL rel32` and the `CALL r/m64` forms without a SIB byte:
/// through a register, `[reg]`, `[reg + disp8]`, `[reg + disp32]` and `[rip + disp32]`.
pub fn follows_call(mem: &impl CodeMemory, ra: u64) -> bool {
    // `b[i]` is the byte at `ra - 7 + i`; the longest form recognised is 6 bytes.
    let Some(base) = ra.checked_sub(7) else {
        return false;
    };
    let mut b = [0u8; 7];
    for (i, slot) in b.iter_mut().enumerate() {
        match mem.byte(base + i as u64) {
            Some(v) => *slot = v,
            None => return false,
        }
    }
    let rm = |modrm: u8| modrm & 7;
    // E8 cd
    b[2] == 0xe8
        // FF /2, mode 11: call *%reg
        || (b[5] == 0xff && is_call_modrm(b[6], 0b11))
        // FF /2, mode 00: call *(%reg)
        || (b[5] == 0xff
            && is_call_modrm(b[6], 0b00)
            && rm(b[6]) != RM_SIB
            && rm(b[6]) != RM_RIP_RELATIVE)
        // FF /2, mode 01: call *disp8(%reg)
        || (b[4] == 0xff && is_call_modrm(b[5], 0b01) && rm(b[5]) != RM_SIB)
        // FF 15 disp32: call *disp32(%rip)
        || (b[1] == 0xff && b[2] == 0x15)
        // FF /2, mode 10: call *disp32(%reg)
        || (b[1] == 0xff && is_call_modrm(b[2], 0b10) && rm(b[2]) != RM_SIB)
}

/// Whether `ip` is at a lazy-binding PLT entry: `jmp *GOT(%rip)` (`FF 25 disp32`), then
/// `push $index` (`68 id`), then `jmp PLT0` (`E9 cd`) (AMD64 psABI v1.0 §5.3.1, Figure 5.2).
pub fn is_lazy_plt_entry(mem: &impl CodeMemory, ip: u64) -> bool {
    mem.byte(ip) == Some(0xff) && lazy_plt_tail(mem, ip)
}

fn lazy_plt_tail(mem: &impl CodeMemory, ip: u64) -> bool {
    let at = |off: u64| ip.checked_add(off).and_then(|addr| mem.byte(addr));
    at(1) == Some(0x25) && at(6) == Some(0x68) && at(11) == Some(0xe9)
}

/// Recognize only instruction boundaries where the return address is still at
/// (%rsp) (AMD64 psABI §3.2.2). PLT0 itself can already have pushed two words.
pub(crate) fn is_plt_entry(mem: &impl CodeMemory, ip: u64) -> bool {
    // DEVIATION(x86-64-mold-plt, AMD64 psABI §5.2): Recognize mold's ordinary,
    // canonical and rewritten (`JMP rel32` or `JMPABS`) `.plt` entries and its
    // ordinary and IFUNC `.plt.got` stubs in remote `unw_is_plt_entry` and in
    // local and remote `unw_step`. This recovers the caller in perf samples
    // even without CFI or a frame pointer.
    // Why: libunwind's PLT fallback (commit f252f5ff) and query (commit 9fd5fe66)
    // recognize the traditional lazy stub but miss these instruction sequences
    // at commit 80cf9885.
    let offset = ip % 16;
    let start = ip - offset;
    match (offset, mem.byte(ip)) {
        // The canonical JMP ends exactly at the slot boundary. Check it
        // before a lazy probe can ask the accessor for the next page.
        (10, Some(0xff)) => {
            plt_slot(mem, start).is_some_and(|slot| mold_canonical(&slot)) || lazy_plt_tail(mem, ip)
        }
        (_, Some(0xff)) if lazy_plt_tail(mem, ip) => true,
        (0, Some(0x41)) | (6, Some(0xff)) => {
            plt_slot(mem, start).is_some_and(|slot| mold_indirect(&slot))
        }
        (0, Some(0xf3)) | (4, Some(0x41 | 0xff | 0xe9 | 0xd5)) => {
            plt_slot(mem, start).is_some_and(|slot| {
                mold_canonical(&slot)
                    || mold_ifunc(&slot)
                    || (rewritten_ibt(&slot) && follows_plt_slot(mem, start))
            })
        }
        (0 | 8, Some(0xff)) => mold_plt_got(mem, start, offset),
        (0, Some(0xe9 | 0xd5)) => {
            plt_slot(mem, ip).is_some_and(|slot| rewritten(&slot)) && follows_plt_slot(mem, ip)
        }
        _ => false,
    }
}

// mold aligns .plt and .plt.got to 16 bytes. Require the complete block, including
// the padding. A remote accessor may supply the file bytes even after rewriting.
fn plt_slot(mem: &impl CodeMemory, start: u64) -> Option<[u8; 16]> {
    let mut slot = [0; 16];
    for (i, byte) in slot.iter_mut().enumerate() {
        *byte = mem.byte(start.checked_add(i as u64)?)?;
    }
    Some(slot)
}

// Intel SDM Vol. 2, MOV (REX.B B8+rd id), JMP (FF /4), INT3 (CC).
// mov $index,%r11d followed by jmp *GOT(%rip).
fn mold_indirect(slot: &[u8; 16]) -> bool {
    slot[..2] == [0x41, 0xbb] && slot[6..8] == [0xff, 0x25] && slot[12..] == [0xcc; 4]
}

// A canonical PLT address can be an indirect branch target. ENDBR64
// precedes the MOV and JMP and leaves no room for padding (Intel SDM
// Vol. 2: ENDBR64, MOV imm32 to R11D, JMP r/m64).
fn mold_canonical(slot: &[u8; 16]) -> bool {
    slot[..6] == [0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0xbb] && slot[10..12] == [0xff, 0x25]
}

// mold 3.1 and 3.2 give IFUNC addresses an indirect branch landing pad.
// Neither instruction touches the stack (Intel SDM Vol. 2: ENDBR64,
// JMP r/m64 via RIP-relative disp32, INT3 padding).
fn mold_ifunc(slot: &[u8; 16]) -> bool {
    slot[..6] == [0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25] && slot[10..] == [0xcc; 6]
}

// Intel SDM Vol. 2: JMP *disp32(%rip) and two INT3 bytes. This is both
// the start of a 16-byte .plt.got entry and the entire older 8-byte form.
fn compact_jump(bytes: &[u8]) -> bool {
    matches!(bytes, [0xff, 0x25, _, _, _, _, 0xcc, 0xcc])
}

fn mold_plt_got(mem: &impl CodeMemory, start: u64, offset: u64) -> bool {
    let Some(slot) = plt_slot(mem, start) else {
        return false;
    };
    if !compact_jump(&slot[..8]) {
        return false;
    }
    // Through mold 3.0 two entries can share one aligned block. Only
    // accept a jump at +8 when the first half is another complete entry.
    if compact_jump(&slot[8..]) {
        return true;
    }
    if offset != 0 {
        return false;
    }
    // mold 3.1 and later fill the rest of the entry with INT3. An odd
    // final compact entry can have zero alignment fill before .text.
    // Require a preceding mold .plt entry or compact pair in that case.
    slot[8..] == [0xcc; 8]
        || (slot[8..] == [0; 8]
            && start
                .checked_sub(16)
                .and_then(|addr| plt_slot(mem, addr))
                .is_some_and(|prev| {
                    mold_indirect(&prev)
                        || mold_canonical(&prev)
                        || (compact_jump(&prev[..8]) && compact_jump(&prev[8..]))
                }))
}

// AMD64 psABI §5.2, DT_X86_64_PLT. glibc 2.43 replaces the entry with
// JMP rel32 (Intel SDM Vol. 2, E9 cd) and fills the remainder with INT3.
// A target out of rel32 range gets JMPABS imm64 (Intel APX Architecture
// Specification, "JMPABS": REX2 D5 00, opcode A1) if the CPU has APX and
// the glibc.cpu.plt_rewrite tunable is 2.
fn direct_jump(bytes: &[u8]) -> bool {
    let len = match bytes {
        [0xe9, ..] => 5,
        [0xd5, 0x00, 0xa1, ..] => 11,
        _ => return false,
    };
    bytes
        .get(len..)
        .is_some_and(|fill| fill.iter().all(|&byte| byte == 0xcc))
}

fn rewritten(slot: &[u8; 16]) -> bool {
    direct_jump(slot)
}

// With indirect branch tracking enabled, glibc keeps ENDBR64 and
// rewrites the instruction after it (AMD64 psABI §5.2, DT_X86_64_PLT).
fn rewritten_ibt(slot: &[u8; 16]) -> bool {
    slot[..4] == [0xf3, 0x0f, 0x1e, 0xfa] && direct_jump(&slot[4..])
}

// An isolated padded tail jump is ambiguous. Require a preceding PLT slot
// or, for the first entry, mold's 32-byte resolver header. Intel SDM Vol. 2:
// ENDBR64, PUSH %r11, PUSH r/m64 (FF /6), JMP r/m64 (FF /4), INT3 padding.
fn follows_plt_slot(mem: &impl CodeMemory, ip: u64) -> bool {
    let Some(prev) = ip.checked_sub(16).and_then(|addr| plt_slot(mem, addr)) else {
        return false;
    };
    if mold_indirect(&prev) || mold_canonical(&prev) || rewritten(&prev) || rewritten_ibt(&prev) {
        return true;
    }
    prev[2..] == [0xcc; 14]
        && ip
            .checked_sub(32)
            .and_then(|addr| plt_slot(mem, addr))
            .is_some_and(|head| {
                head[..8] == [0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0x53, 0xff, 0x35]
                    && head[12..14] == [0xff, 0x25]
            })
}

impl DecodedFrame {
    /// Record a `POP` of register `enc` at the current stack offset.
    fn pop(&mut self, enc: u8) {
        let reg = ENCODING_TO_DWARF[usize::from(enc & 15)];
        // DEVIATION(x86-64-last-pop, unw_step man page): The last
        // executed pop determines the caller's save slot (Intel SDM Vol. 2, POP).
        // Why: Commit 80cf9885 retains the first slot on repeated pops.
        self.saved[reg] = Some(self.ra_offset);
        self.ra_offset += 8;
    }
}

/// Follow the instructions from `ip` as a function epilogue: an optional `add $imm, %rsp` as
/// the first instruction, then pops, then `ret`.
pub fn scan_epilogue(mem: &impl CodeMemory, ip: u64) -> Epilogue {
    let mut frame = DecodedFrame::default();
    let mut pc = ip;
    for n in 0..EPILOGUE_SCAN_LIMIT {
        let first = n == 0;
        // Anything unexpected at the IP itself means it is not in an epilogue; after pops it
        // means the epilogue goes somewhere this scan cannot follow.
        let other = if first {
            Epilogue::Outside
        } else {
            Epilogue::Unfollowable
        };
        let Some(op) = mem.byte(pc) else {
            return other;
        };
        match op {
            0xc3 => return Epilogue::Inside(frame),
            // POP %rsp loads a new stack pointer instead of releasing a slot.
            0x5c => return other,
            0x58..=0x5f => {
                frame.pop(op - 0x58);
                let Some(next) = pc.checked_add(1) else {
                    return Epilogue::Unfollowable;
                };
                pc = next;
                continue;
            }
            // LEAVE restores %rsp from %rbp, which the frame-pointer walk handles.
            0xc9 => return Epilogue::Unfollowable,
            _ => {}
        }
        let Some(op2) = pc.checked_add(1).and_then(|addr| mem.byte(addr)) else {
            return other;
        };
        match (op, op2) {
            (0xf3, 0xc3) => return Epilogue::Inside(frame),
            (0x41, 0x58..=0x5f) => {
                frame.pop(8 + (op2 - 0x58));
                let Some(next) = pc.checked_add(2) else {
                    return Epilogue::Unfollowable;
                };
                pc = next;
                continue;
            }
            // REX.W ADD with ModR/M C4 (mode 11, /0, r/m %rsp): `add $imm, %rsp`.
            (0x48, 0x83 | 0x81)
                if first && pc.checked_add(2).and_then(|addr| mem.byte(addr)) == Some(0xc4) =>
            {
                let Some(imm_lo) = pc.checked_add(3).and_then(|addr| mem.byte(addr)) else {
                    return other;
                };
                if op2 == 0x83 {
                    // A negative imm8 would grow the frame: not an epilogue.
                    if imm_lo & 0x80 != 0 {
                        return other;
                    }
                    frame.ra_offset = u64::from(imm_lo);
                    let Some(next) = pc.checked_add(4) else {
                        return Epilogue::Unfollowable;
                    };
                    pc = next;
                } else {
                    match pc.checked_add(3).and_then(|addr| imm32(mem, addr)) {
                        Some(imm) if imm & 0x8000_0000 == 0 => frame.ra_offset = u64::from(imm),
                        _ => return Epilogue::Unfollowable,
                    }
                    let Some(next) = pc.checked_add(7) else {
                        return Epilogue::Unfollowable;
                    };
                    pc = next;
                }
            }
            _ => return other,
        }
    }
    Epilogue::Unfollowable
}

/// Decode the prologue of the function starting at `start` up to `ip`: `endbr64`, pushes, and
/// `sub $imm, %rsp`, until the first other instruction.
///
/// Returns `None` if the prologue cannot be followed: unreadable code, `mov %rsp, %rbp` (the
/// frame-pointer walk handles such frames), or a negative stack adjustment.
pub fn decode_prologue(mem: &impl CodeMemory, start: u64, ip: u64) -> Option<DecodedFrame> {
    // Depth of each push below the entry `%rsp`, converted to `%rsp`-relative offsets at the end.
    let mut depth = 0u64;
    let mut pushed_at = [None::<u64>; 16];
    let mut push = |enc: u8, depth: &mut u64| -> Option<()> {
        *depth = depth.checked_add(8)?;
        pushed_at[ENCODING_TO_DWARF[usize::from(enc & 15)]].get_or_insert(*depth);
        Some(())
    };
    let mut pc = start;
    while pc < ip {
        let op = mem.byte(pc)?;
        match op {
            0x50..=0x57 => {
                push(op - 0x50, &mut depth)?;
                pc = pc.checked_add(1)?;
            }
            0x41 => {
                let b1 = mem.byte(pc.checked_add(1)?)?;
                if !matches!(b1, 0x50..=0x57) {
                    break;
                }
                push(8 + (b1 - 0x50), &mut depth)?;
                pc = pc.checked_add(2)?;
            }
            0xf3 => {
                if mem.byte(pc.checked_add(1)?)? != 0x0f
                    || mem.byte(pc.checked_add(2)?)? != 0x1e
                    || mem.byte(pc.checked_add(3)?)? != 0xfa
                {
                    break;
                }
                pc = pc.checked_add(4)?;
            }
            0x48 => match mem.byte(pc.checked_add(1)?)? {
                // REX.W MOV with ModR/M E5 (mode 11, reg %rsp, r/m %rbp): `mov %rsp, %rbp`.
                0x89 => {
                    if mem.byte(pc.checked_add(2)?)? == 0xe5 {
                        return None;
                    }
                    break;
                }
                // REX.W SUB with ModR/M EC (mode 11, /5, r/m %rsp): `sub $imm, %rsp`.
                0x83 => {
                    if mem.byte(pc.checked_add(2)?)? != 0xec {
                        break;
                    }
                    let imm8 = mem.byte(pc.checked_add(3)?)?;
                    if imm8 & 0x80 != 0 {
                        return None;
                    }
                    depth = depth.checked_add(u64::from(imm8))?;
                    pc = pc.checked_add(4)?;
                }
                0x81 => {
                    if mem.byte(pc.checked_add(2)?)? != 0xec {
                        break;
                    }
                    let imm = imm32(mem, pc.checked_add(3)?)?;
                    if imm & 0x8000_0000 != 0 {
                        return None;
                    }
                    depth = depth.checked_add(u64::from(imm))?;
                    pc = pc.checked_add(7)?;
                }
                _ => break,
            },
            _ => break,
        }
    }
    let mut saved = [None; 16];
    for (slot, at) in saved.iter_mut().zip(pushed_at) {
        *slot = at.map(|at| depth - at);
    }
    Some(DecodedFrame {
        ra_offset: depth,
        saved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Code bytes placed at `base`; everything else is unreadable.
    struct Code<'a> {
        base: u64,
        bytes: &'a [u8],
    }

    impl CodeMemory for Code<'_> {
        fn byte(&self, addr: u64) -> Option<u8> {
            let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
            self.bytes.get(off).copied()
        }
    }

    const RBX: usize = 3;
    const RBP: usize = 6;
    const R12: usize = 12;
    const R15: usize = 15;

    #[test]
    fn epilogue_with_stack_release_pops_and_ret() {
        // add $0x18,%rsp; pop %rbx; pop %rbp; pop %r12; ret
        let code = Code {
            base: 0x1000,
            bytes: &[0x48, 0x83, 0xc4, 0x18, 0x5b, 0x5d, 0x41, 0x5c, 0xc3],
        };
        let Epilogue::Inside(f) = scan_epilogue(&code, 0x1000) else {
            panic!("not an epilogue");
        };
        assert_eq!(f.ra_offset, 0x30);
        assert_eq!(f.saved[RBX], Some(0x18));
        assert_eq!(f.saved[RBP], Some(0x20));
        assert_eq!(f.saved[R12], Some(0x28));
        let repeated = Code {
            base: 0,
            bytes: &[0x5b, 0x5b, 0xc3],
        };
        let Epilogue::Inside(pops) = scan_epilogue(&repeated, 0) else {
            panic!("repeated pop");
        };
        assert_eq!((pops.saved[RBX], pops.ra_offset), (Some(8), 16));
        // From the middle of it, at `pop %rbp`.
        let Epilogue::Inside(f) = scan_epilogue(&code, 0x1005) else {
            panic!("not an epilogue");
        };
        assert_eq!(
            (f.ra_offset, f.saved[RBX], f.saved[RBP]),
            (0x10, None, Some(0))
        );
        // rep ret, and add with an imm32.
        let code = Code {
            base: 0,
            bytes: &[
                0x48, 0x81, 0xc4, 0x00, 0x01, 0x00, 0x00, 0x41, 0x5f, 0xf3, 0xc3,
            ],
        };
        let Epilogue::Inside(f) = scan_epilogue(&code, 0) else {
            panic!("not an epilogue");
        };
        assert_eq!((f.ra_offset, f.saved[R15]), (0x108, Some(0x100)));
    }

    #[test]
    fn epilogue_outside_and_unfollowable() {
        let scan = |bytes: &[u8]| scan_epilogue(&Code { base: 0, bytes }, 0);
        // mov %rdi,%rax: not an epilogue.
        assert_eq!(scan(&[0x48, 0x89, 0xf8]), Epilogue::Outside);
        // Unreadable IP, and pop %rsp at the IP.
        assert_eq!(scan(&[]), Epilogue::Outside);
        assert_eq!(scan(&[0x5c, 0xc3]), Epilogue::Outside);
        // A negative add $imm8,%rsp is not an epilogue; a negative imm32 cannot be followed.
        assert_eq!(scan(&[0x48, 0x83, 0xc4, 0xf8, 0xc3]), Epilogue::Outside);
        assert_eq!(
            scan(&[0x48, 0x81, 0xc4, 0, 0, 0, 0x80, 0xc3]),
            Epilogue::Unfollowable
        );
        // leave anywhere; pops followed by something else, by pop %rsp, or by unreadable code;
        // add after the first instruction.
        assert_eq!(scan(&[0xc9, 0xc3]), Epilogue::Unfollowable);
        assert_eq!(scan(&[0x5b, 0x48, 0x89, 0xf8]), Epilogue::Unfollowable);
        assert_eq!(scan(&[0x5b, 0x5c, 0xc3]), Epilogue::Unfollowable);
        assert_eq!(scan(&[0x5b]), Epilogue::Unfollowable);
        assert_eq!(
            scan(&[0x5b, 0x48, 0x83, 0xc4, 0x08, 0xc3]),
            Epilogue::Unfollowable
        );
        // More pops than the scan limit.
        assert_eq!(
            scan(&[0x5b; EPILOGUE_SCAN_LIMIT + 1]),
            Epilogue::Unfollowable
        );
    }

    #[test]
    fn prologue_pushes_and_stack_allocation() {
        // endbr64; push %rbp; push %r15; push %rbx; sub $0x28,%rsp; mov %rdi,%rbx; nop
        let bytes = [
            0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x41, 0x57, 0x53, 0x48, 0x83, 0xec, 0x28, 0x48, 0x89,
            0xfb, 0x90,
        ];
        let code = Code {
            base: 0x2000,
            bytes: &bytes,
        };
        // Interrupted at the nop: decoding stops at the first non-prologue instruction.
        let f = decode_prologue(&code, 0x2000, 0x200f).unwrap();
        assert_eq!(f.ra_offset, 0x40);
        assert_eq!(f.saved[RBX], Some(0x28));
        assert_eq!(f.saved[R15], Some(0x30));
        assert_eq!(f.saved[RBP], Some(0x38));
        // Interrupted right after `push %rbp`: only that push is executed.
        let f = decode_prologue(&code, 0x2000, 0x2005).unwrap();
        assert_eq!(
            (f.ra_offset, f.saved[RBP], f.saved[RBX]),
            (8, Some(0), None)
        );
        // At the function entry nothing is executed yet.
        let f = decode_prologue(&code, 0x2000, 0x2000).unwrap();
        assert_eq!(f, DecodedFrame::default());
    }

    #[test]
    fn prologue_rejections() {
        let decode =
            |bytes: &[u8]| decode_prologue(&Code { base: 0, bytes }, 0, bytes.len() as u64 + 1);
        // push %rbp; mov %rsp,%rbp: leave it to the frame-pointer walk.
        assert_eq!(decode(&[0x55, 0x48, 0x89, 0xe5]), None);
        // Negative stack adjustments.
        assert_eq!(decode(&[0x48, 0x83, 0xec, 0x80]), None);
        assert_eq!(decode(&[0x48, 0x81, 0xec, 0, 0, 0, 0xff]), None);
        // Unreadable code before the IP.
        assert_eq!(decode(&[0x55]), None);
        // sub with imm32, then any other instruction ends the prologue.
        let f = decode(&[
            0x48, 0x81, 0xec, 0x00, 0x10, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90,
        ]);
        assert_eq!(f.map(|f| f.ra_offset), Some(0x1000));
        // 2-byte push %r12 right at the end of a mapped page succeeds without reading past it.
        let f = decode_prologue(
            &Code {
                base: 0xffe,
                bytes: &[0x41, 0x54],
            },
            0xffe,
            0x1000,
        )
        .unwrap();
        assert_eq!((f.ra_offset, f.saved[R12]), (8, Some(0)));
        // 3-byte `mov %rsp, %rbp` right at the end of a mapped page is recognized and rejected.
        assert_eq!(
            decode_prologue(
                &Code {
                    base: 0xffd,
                    bytes: &[0x48, 0x89, 0xe5],
                },
                0xffd,
                0x1000,
            ),
            None
        );
    }

    #[test]
    fn return_addresses_after_calls() {
        let follows = |bytes: &[u8]| {
            let code = Code { base: 0x100, bytes };
            follows_call(&code, 0x100 + bytes.len() as u64)
        };
        // call rel32
        assert!(follows(&[0x90, 0x90, 0xe8, 1, 2, 3, 4]));
        // call *%rax, call *%r11 (REX.B), call *(%rax)
        assert!(follows(&[0x90, 0x90, 0x90, 0x90, 0x90, 0xff, 0xd0]));
        assert!(follows(&[0x90, 0x90, 0x90, 0x90, 0x41, 0xff, 0xd3]));
        assert!(follows(&[0x90, 0x90, 0x90, 0x90, 0x90, 0xff, 0x10]));
        // call *0x8(%rax), call *0x1000(%rbx), call *disp32(%rip)
        assert!(follows(&[0x90, 0x90, 0x90, 0x90, 0xff, 0x50, 0x08]));
        assert!(follows(&[0x90, 0xff, 0x93, 0x00, 0x10, 0x00, 0x00]));
        assert!(follows(&[0x90, 0xff, 0x15, 0x00, 0x10, 0x00, 0x00]));
        // jmp *%rax (FF /4), call *(%rax,%rbx) (SIB), and too few readable bytes.
        assert!(!follows(&[0x90, 0x90, 0x90, 0x90, 0x90, 0xff, 0xe0]));
        assert!(!follows(&[0x90, 0x90, 0x90, 0x90, 0xff, 0x14, 0x18]));
        assert!(!follows(&[0xe8, 1, 2, 3, 4]));
    }

    #[test]
    fn lazy_plt_entry() {
        // jmp *0x2fe2(%rip); push $0x0; jmp PLT0
        let entry = [
            0xff, 0x25, 0xe2, 0x2f, 0x00, 0x00, 0x68, 0x00, 0x00, 0x00, 0x00, 0xe9, 0xe0, 0xff,
            0xff, 0xff,
        ];
        // A traditional stub needs neither alignment nor an earlier slot.
        for base in [0x400, 0x406, 0x40a] {
            let code = Code {
                base,
                bytes: &entry,
            };
            assert!(is_lazy_plt_entry(&code, base));
            assert!(is_plt_entry(&code, base));
            assert!(!is_lazy_plt_entry(&code, base + 6));
            assert!(!is_plt_entry(&code, base + 6));
            let short = Code {
                base,
                bytes: &entry[..11],
            };
            assert!(!is_lazy_plt_entry(&short, base));
            assert!(!is_plt_entry(&short, base));
        }
    }

    // mold 3.2 and glibc 2.43 sequences described by the decoder above.
    const INDIRECT: [u8; 16] = [
        0x41, 0xbb, 1, 0, 0, 0, 0xff, 0x25, 0x24, 0x11, 0, 0, 0xcc, 0xcc, 0xcc, 0xcc,
    ];
    const CANONICAL: [u8; 16] = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0xbb, 5, 0, 0, 0, 0xff, 0x25, 0xc0, 0x11, 0, 0,
    ];
    const IBT_DIRECT: [u8; 16] = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xe9, 1, 2, 3, 4, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    ];
    const DIRECT: [u8; 16] = [
        0xe9, 1, 2, 3, 4, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    ];
    // Intel APX Architecture Specification, "JMPABS": D5 00 A1 imm64.
    const ABSOLUTE: [u8; 16] = [
        0xd5, 0x00, 0xa1, 1, 2, 3, 4, 5, 6, 7, 8, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    ];
    const IBT_ABSOLUTE: [u8; 16] = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xd5, 0x00, 0xa1, 1, 2, 3, 4, 5, 6, 7, 8, 0xcc,
    ];

    fn plt_at(base: u64, bytes: &[u8], ip: u64) -> bool {
        is_plt_entry(&Code { base, bytes }, ip)
    }

    #[test]
    fn canonical_plt_jump_stays_within_the_slot() {
        // At +10 a lazy-stub probe would read the following page. A
        // recognized canonical entry needs only its own two words.
        struct LastSlot;
        impl CodeMemory for LastSlot {
            fn byte(&self, addr: u64) -> Option<u8> {
                assert!((0xff0..0x1000).contains(&addr));
                Some(CANONICAL[(addr - 0xff0) as usize])
            }
        }
        assert!(is_plt_entry(&LastSlot, 0xffa));
    }

    // Intel SDM Vol. 2: JMP *disp32(%rip), ENDBR64 and INT3. The first
    // two layouts are from mold 3.2. mold 2.40.4 packs two jumps per block.
    const GOT: [u8; 16] = [
        0xff, 0x25, 0xaa, 0x11, 0, 0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    ];
    const IFUNC: [u8; 16] = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0xae, 0x11, 0, 0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
    ];
    const COMPACT: [u8; 16] = [
        0xff, 0x25, 0xd2, 0x11, 0, 0, 0xcc, 0xcc, 0xff, 0x25, 0xda, 0x11, 0, 0, 0xcc, 0xcc,
    ];

    #[test]
    fn mold_plt_requires_a_complete_block_at_instruction_boundaries() {
        for (block, starts) in [
            (INDIRECT, &[0, 6][..]),
            (CANONICAL, &[0, 4, 10]),
            (GOT, &[0]),
            (IFUNC, &[0, 4]),
            (COMPACT, &[0, 8]),
        ] {
            for len in 0..=16 {
                for ip in 0..16 {
                    assert_eq!(
                        plt_at(0, &block[..len], ip),
                        len == 16 && starts.contains(&ip),
                        "block {block:x?}, length {len}, offset {ip}"
                    );
                }
            }
            for &ip in starts {
                assert!(!is_lazy_plt_entry(
                    &Code {
                        base: 0,
                        bytes: &block
                    },
                    ip
                ));
                for base in 1..16 {
                    assert!(!plt_at(base, &block, base + ip));
                }
                let last = u64::MAX - 15;
                assert!(plt_at(last, &block, last + ip));
                for skip in 1..=ip {
                    assert!(!plt_at(skip, &block[skip as usize..], ip));
                }
            }
        }
    }

    #[test]
    fn mold_plt_only_indices_and_displacements_vary() {
        for (block, starts, operands) in [
            (INDIRECT, &[0, 6][..], &[2, 3, 4, 5, 8, 9, 10, 11][..]),
            (CANONICAL, &[0, 4, 10], &[6, 7, 8, 9, 12, 13, 14, 15]),
            (GOT, &[0], &[2, 3, 4, 5]),
            (IFUNC, &[0, 4], &[6, 7, 8, 9]),
            (COMPACT, &[0, 8], &[2, 3, 4, 5, 10, 11, 12, 13]),
        ] {
            for pos in 0..16 {
                let mut changed = block;
                changed[pos] ^= 0xff;
                for &ip in starts {
                    assert_eq!(
                        plt_at(0, &changed, ip),
                        operands.contains(&pos),
                        "block {block:x?}, byte {pos}, offset {ip}"
                    );
                }
            }
        }
    }

    #[test]
    fn mold_plt_got_unpaired_short_jump_needs_a_predecessor() {
        // A final 8-byte entry can be followed by zero alignment fill.
        // On its own the jump with just two INT3 bytes is too ambiguous.
        let mut bytes = [0; 32];
        bytes[16..24].copy_from_slice(&GOT[..8]);
        assert!(!plt_at(0, &bytes, 16));
        assert!(!plt_at(0, &bytes[16..], 0));
        for prev in [INDIRECT, CANONICAL, COMPACT] {
            bytes[..16].copy_from_slice(&prev);
            for start in 0..=16 {
                assert_eq!(plt_at(start, &bytes[start as usize..], 16), start == 0);
            }
            for end in 16..=32 {
                assert_eq!(plt_at(0, &bytes[..end], 16), end == 32);
            }
            for pos in 24..32 {
                let mut changed = bytes;
                changed[pos] = 0xcc;
                assert!(!plt_at(0, &changed, 16));
            }
        }
    }

    #[test]
    fn rewritten_plt_requires_a_predecessor() {
        let previous = [
            INDIRECT,
            CANONICAL,
            DIRECT,
            IBT_DIRECT,
            ABSOLUTE,
            IBT_ABSOLUTE,
        ];
        for (prev, (slot, operand)) in previous
            .into_iter()
            .flat_map(|prev| [(prev, (DIRECT, 1..5)), (prev, (ABSOLUTE, 3..11))])
        {
            let mut pair = [0; 32];
            pair[..16].copy_from_slice(&prev);
            pair[16..].copy_from_slice(&slot);
            for start in 0..=16 {
                assert_eq!(plt_at(start, &pair[start as usize..], 16), start == 0);
            }
            for end in 16..=32 {
                assert_eq!(plt_at(0, &pair[..end], 16), end == 32);
            }
            assert!(!plt_at(1, &pair, 17));
            for ip in 17..32 {
                assert!(!plt_at(0, &pair, ip));
            }
            // Only the rel32 or imm64 operand may vary in a rewritten slot.
            for pos in 0..16 {
                let mut changed = pair;
                changed[16 + pos] ^= 0xff;
                assert_eq!(
                    plt_at(0, &changed, 16),
                    operand.contains(&pos),
                    "byte {pos}"
                );
            }
        }
        assert!(!plt_at(0, &DIRECT, 0));
        assert!(!plt_at(0, &ABSOLUTE, 0));
    }

    #[test]
    fn rewritten_plt_with_ibt_preserves_the_landing_pad() {
        let mut pair = [0; 32];
        pair[..16].copy_from_slice(&CANONICAL);
        for (slot, operand) in [(IBT_DIRECT, 5..9), (IBT_ABSOLUTE, 7..15)] {
            pair[16..].copy_from_slice(&slot);
            for ip in 16..32 {
                assert_eq!(plt_at(0, &pair, ip), matches!(ip, 16 | 20));
            }
            for ip in [16, 20] {
                for start in 1..=16 {
                    assert!(!plt_at(start, &pair[start as usize..], ip));
                }
                for end in 16..32 {
                    assert!(!plt_at(0, &pair[..end], ip));
                }
                for pos in 0..16 {
                    let mut changed = pair;
                    changed[16 + pos] ^= 0xff;
                    assert_eq!(
                        plt_at(0, &changed, ip),
                        operand.contains(&pos),
                        "byte {pos}"
                    );
                }
                assert!(!plt_at(1, &pair, ip + 1));
            }
        }
        // An E9 or D5 in the operand of an ordinary jump is not a second jump.
        pair[16..].copy_from_slice(&DIRECT);
        for opcode in [0xe9, 0xd5] {
            pair[20] = opcode;
            assert!(!plt_at(0, &pair, 20));
        }
    }

    #[test]
    fn first_rewritten_plt_entry_follows_the_resolver() {
        let mut bytes = [0xcc; 48];
        bytes[..18].copy_from_slice(&[
            0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0x53, 0xff, 0x35, 0x34, 0x11, 0, 0, 0xff, 0x25, 0x36,
            0x11, 0, 0,
        ]);
        for (slot, operand) in [(DIRECT, 1..5), (ABSOLUTE, 3..11)] {
            bytes[32..].copy_from_slice(&slot);
            for ip in 0..48 {
                assert_eq!(plt_at(0, &bytes, ip), ip == 32);
            }
            // Check the whole header, except for the two RIP-relative
            // displacements, and the entry, except for its operand.
            for pos in 0..48 {
                let mut changed = bytes;
                changed[pos] ^= 0xff;
                assert_eq!(
                    plt_at(0, &changed, 32),
                    matches!(pos, 8..=11 | 14..=17)
                        || pos.checked_sub(32).is_some_and(|at| operand.contains(&at)),
                    "byte {pos}"
                );
            }
            for start in 1..=32 {
                assert!(!plt_at(start, &bytes[start as usize..], 32));
            }
            for end in 32..48 {
                assert!(!plt_at(0, &bytes[..end], 32));
            }
            assert!(!plt_at(0, &bytes[16..], 16));
        }
    }

    #[test]
    fn decoders_do_not_wrap_across_address_space_boundaries() {
        /// Maps every address to a constant byte or wraps around to detect bad wraparound.
        struct WrapMem;
        impl CodeMemory for WrapMem {
            fn byte(&self, addr: u64) -> Option<u8> {
                match addr {
                    // Place `call *%rax` at the top of the address space and `ret` at 0.
                    0xffff_ffff_ffff_fffe => Some(0xff),
                    0xffff_ffff_ffff_ffff => Some(0xd0),
                    0 => Some(0xc3),
                    // Place a lazy PLT tail at low addresses.
                    4 => Some(0x68),
                    9 => Some(0xe9),
                    _ => Some(0x90),
                }
            }
        }
        // `ra < 7` must not wrap around to `u64::MAX - ...`.
        assert!(!follows_call(&WrapMem, 0));
        assert!(!follows_call(&WrapMem, 6));
        // `pop %rbx` at `u64::MAX` must not wrap to `ret` at 0.
        struct PopAtMax;
        impl CodeMemory for PopAtMax {
            fn byte(&self, addr: u64) -> Option<u8> {
                match addr {
                    u64::MAX => Some(0x5b),
                    0 => Some(0xc3),
                    _ => None,
                }
            }
        }
        assert_eq!(scan_epilogue(&PopAtMax, u64::MAX), Epilogue::Unfollowable);
        // Lazy PLT at `u64::MAX - 1` (`ff 25` at top, `68`/`e9` wrapped to low addresses).
        struct PltWrap;
        impl CodeMemory for PltWrap {
            fn byte(&self, addr: u64) -> Option<u8> {
                match addr {
                    0xffff_ffff_ffff_fffe => Some(0xff),
                    0xffff_ffff_ffff_ffff => Some(0x25),
                    4 => Some(0x68),
                    9 => Some(0xe9),
                    _ => Some(0),
                }
            }
        }
        assert!(!is_lazy_plt_entry(&PltWrap, u64::MAX - 1));
    }

    #[test]
    fn decode_prologue_stops_without_reading_past_non_prologue_opcode() {
        // `push %rbx; nop` with only 2 bytes mapped.
        let f = decode_prologue(
            &Code {
                base: 0x1000,
                bytes: &[0x53, 0x90],
            },
            0x1000,
            0x1010,
        )
        .unwrap();
        assert_eq!(f.ra_offset, 8);
        assert_eq!(f.saved[RBX], Some(0));

        // `push %rbx; pause` (`0xf3 0x90`) at end of mapped code.
        let f = decode_prologue(
            &Code {
                base: 0x1000,
                bytes: &[0x53, 0xf3, 0x90],
            },
            0x1000,
            0x1010,
        )
        .unwrap();
        assert_eq!(f.ra_offset, 8);
        assert_eq!(f.saved[RBX], Some(0));

        // `push %rbx` followed by a 2-byte non-prologue REX.W prefix (`0x48 0x31`).
        let f = decode_prologue(
            &Code {
                base: 0x1000,
                bytes: &[0x53, 0x48, 0x31],
            },
            0x1000,
            0x1010,
        )
        .unwrap();
        assert_eq!(f.ra_offset, 8);
        assert_eq!(f.saved[RBX], Some(0));

        // Truncated genuine prologue prefixes still fail.
        for truncated in [
            &[0x53, 0x41][..],
            &[0x53, 0x48, 0x89][..],
            &[0x53, 0x48, 0x83, 0xec][..],
        ] {
            assert_eq!(
                decode_prologue(
                    &Code {
                        base: 0x1000,
                        bytes: truncated,
                    },
                    0x1000,
                    0x1010,
                ),
                None,
                "{truncated:x?}"
            );
        }
    }
}
