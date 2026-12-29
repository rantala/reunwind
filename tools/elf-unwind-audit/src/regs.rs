// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! DWARF register numbers by name, per `e_machine`, to normalize the register names that
//! `readelf` and `llvm-dwarfdump` print back to the numbers reunwind uses.

use crate::elf::{
    EM_386, EM_AARCH64, EM_ARM, EM_LOONGARCH, EM_PPC, EM_PPC64, EM_RISCV, EM_S390, EM_X86_64,
};

/// Map a register name (any case) to its DWARF register number for `machine`.
pub fn reg_number(machine: u16, name: &str) -> Option<u64> {
    let n = name.to_ascii_lowercase();
    let n = n.as_str();
    let table = match machine {
        EM_X86_64 => x86_64(n),
        EM_386 => i386(n),
        EM_AARCH64 => aarch64(n),
        EM_ARM => arm(n),
        EM_RISCV => riscv(n),
        EM_S390 => s390(n),
        EM_PPC | EM_PPC64 => ppc(n),
        EM_LOONGARCH => loongarch(n),
        _ => None,
    };
    table.or_else(|| generic(machine, n))
}

/// `reg<N>` (llvm-dwarfdump without a name) and `r<N>` (readelf without a name).
fn generic(machine: u16, n: &str) -> Option<u64> {
    if let Some(d) = n.strip_prefix("reg") {
        return d.parse().ok();
    }
    // readelf prints `r<N>` only for columns that it has no name for.
    let named = match machine {
        EM_X86_64 => 17,
        EM_386 => 10,
        EM_AARCH64 => 33,
        EM_RISCV => 64,
        _ => 0,
    };
    n.strip_prefix('r')
        .and_then(|d| d.parse().ok())
        .filter(|&column| column >= named)
}

fn indexed(n: &str, prefix: &str, count: u64, base: u64) -> Option<u64> {
    let d: u64 = n.strip_prefix(prefix)?.parse().ok()?;
    (d < count).then_some(base + d)
}

/// ELF s390x ABI supplement v1.7 §1.6.1, Table 1.18. LLVM prints the full
/// register classes with a D suffix (e.g. R15D and F8D).
fn s390(n: &str) -> Option<u64> {
    let name = n.strip_suffix('d').unwrap_or(n);
    match name {
        "pswm" => Some(64),
        "pswa" => Some(65),
        _ => indexed(name, "r", 16, 0)
            .or_else(|| indexed(name, "cr", 16, 32))
            .or_else(|| indexed(name, "c", 16, 32))
            .or_else(|| indexed(name, "a", 16, 48))
            .or_else(|| {
                let r = indexed(name, "f", 32, 0).or_else(|| indexed(name, "v", 32, 0))?;
                // Within each group of eight, even-numbered registers precede odd ones.
                let base = if r < 16 { 16 + (r & 8) } else { 68 + (r & 8) };
                Some(base + (r % 8) / 2 + 4 * (r % 2))
            }),
    }
}

/// AMD64 psABI v1.0 §3.6.2, Figure 3.36.
fn x86_64(n: &str) -> Option<u64> {
    const GPR: [&str; 17] = [
        "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip",
    ];
    if let Some(i) = GPR.iter().position(|&g| g == n) {
        return Some(i as u64);
    }
    let seg = match n {
        "rflags" | "eflags" => Some(49),
        "es" => Some(50),
        "cs" => Some(51),
        "ss" => Some(52),
        "ds" => Some(53),
        "fs" => Some(54),
        "gs" => Some(55),
        "fs.base" | "fs_base" => Some(58),
        "gs.base" | "gs_base" => Some(59),
        "tr" => Some(62),
        "ldtr" => Some(63),
        "mxcsr" => Some(64),
        "fcw" | "fpcw" => Some(65),
        "fsw" | "fpsw" => Some(66),
        _ => None,
    };
    seg.or_else(|| {
        indexed(n, "xmm", 16, 17)
            .or_else(|| {
                n.strip_prefix("xmm")
                    .and_then(|d| d.parse::<u64>().ok())
                    .filter(|d| (16..32).contains(d))
                    .map(|d| 67 + d - 16)
            })
            .or_else(|| indexed(n, "st", 8, 33))
            .or_else(|| indexed(n, "mm", 8, 41))
            .or_else(|| indexed(n, "k", 8, 118))
            // Intel APX registers r16 to r31. Columns 16 to 31 have names of their own.
            .or_else(|| {
                n.strip_prefix('r')
                    .and_then(|d| d.parse::<u64>().ok())
                    .filter(|d| (16..32).contains(d))
                    .map(|d| 130 + d - 16)
            })
    })
}

/// i386 psABI §2.4.4 (Table 2.14).
fn i386(n: &str) -> Option<u64> {
    const GPR: [&str; 10] = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags",
    ];
    if let Some(i) = GPR.iter().position(|&g| g == n) {
        return Some(i as u64);
    }
    let other = match n {
        "trapno" => Some(10),
        "fcw" | "fpcw" => Some(37),
        "fsw" | "fpsw" => Some(38),
        "mxcsr" => Some(39),
        "es" => Some(40),
        "cs" => Some(41),
        "ss" => Some(42),
        "ds" => Some(43),
        "fs" => Some(44),
        "gs" => Some(45),
        "tr" => Some(48),
        "ldtr" => Some(49),
        _ => None,
    };
    other.or_else(|| {
        indexed(n, "st", 8, 11)
            .or_else(|| indexed(n, "xmm", 8, 21))
            .or_else(|| indexed(n, "mm", 8, 29))
            .or_else(|| indexed(n, "k", 8, 93))
    })
}

/// AADWARF64 §4.1 (DWARF register names).
fn aarch64(n: &str) -> Option<u64> {
    let named = match n {
        "fp" => Some(29),
        "lr" => Some(30),
        "sp" | "wsp" => Some(31),
        "pc" => Some(32),
        "elr_mode" | "elr" => Some(33),
        "ra_sign_state" => Some(34),
        "tpidrro_el0" => Some(35),
        "tpidr_el0" => Some(36),
        "vg" => Some(46),
        "ffr" => Some(47),
        _ => None,
    };
    named.or_else(|| {
        indexed(n, "x", 31, 0)
            .or_else(|| indexed(n, "w", 31, 0))
            .or_else(|| indexed(n, "p", 16, 48))
            .or_else(|| indexed(n, "v", 32, 64))
            .or_else(|| indexed(n, "q", 32, 64))
            .or_else(|| indexed(n, "d", 32, 64))
            .or_else(|| indexed(n, "s", 32, 64))
            .or_else(|| indexed(n, "h", 32, 64))
            .or_else(|| indexed(n, "b", 32, 64))
            .or_else(|| indexed(n, "z", 32, 96))
    })
}

/// AADWARF32 §4.1 (DWARF register names).
fn arm(n: &str) -> Option<u64> {
    let named = match n {
        "sb" => Some(9),
        "sl" => Some(10),
        "fp" => Some(11),
        "ip" => Some(12),
        "sp" => Some(13),
        "lr" => Some(14),
        // llvm-dwarfdump prints r15 as `ZR`, the Armv8.1-M zero register sharing its encoding.
        "pc" | "zr" => Some(15),
        "spsr" => Some(128),
        _ => None,
    };
    named.or_else(|| {
        indexed(n, "r", 16, 0)
            .or_else(|| indexed(n, "s", 32, 64))
            .or_else(|| indexed(n, "f", 8, 96))
            .or_else(|| indexed(n, "wcgr", 8, 104))
            .or_else(|| indexed(n, "wr", 16, 112))
            .or_else(|| indexed(n, "d", 32, 256))
    })
}

/// RISC-V ELF psABI, DWARF Register Numbers (`riscv-dwarf.adoc`).
fn riscv(n: &str) -> Option<u64> {
    const ABI: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    const FABI: [&str; 32] = [
        "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
        "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
        "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
    ];
    if let Some(i) = ABI.iter().position(|&g| g == n) {
        return Some(i as u64);
    }
    // A CSR's column is 4096 plus its number (RISC-V unprivileged ISA: vlenb, ssp).
    match n {
        "fp" => return Some(8),
        "ssp" => return Some(4096 + 0x011),
        "vlenb" => return Some(4096 + 0xc22),
        _ => {}
    }
    if let Some(i) = FABI.iter().position(|&g| g == n) {
        return Some(32 + i as u64);
    }
    // LLVM spells the double-precision views f0_d, f0_f, ...
    let n = n
        .strip_suffix("_d")
        .or_else(|| n.strip_suffix("_f"))
        .or_else(|| n.strip_suffix("_h"))
        .unwrap_or(n);
    indexed(n, "x", 32, 0)
        .or_else(|| indexed(n, "f", 32, 32))
        .or_else(|| indexed(n, "v", 32, 96))
}

/// 64-bit ELF V2 ABI §2.4.1 (DWARF register mapping) and the 32-bit SysV PowerPC ABI.
fn ppc(n: &str) -> Option<u64> {
    let named = match n {
        "lr" | "lr8" => Some(65),
        "ctr" | "ctr8" => Some(66),
        "xer" => Some(76),
        "vrsave" => Some(109),
        "vscr" => Some(110),
        _ => None,
    };
    named.or_else(|| {
        indexed(n, "r", 32, 0)
            .or_else(|| indexed(n, "x", 32, 0))
            .or_else(|| indexed(n, "f", 32, 32))
            .or_else(|| indexed(n, "cr", 8, 68))
            .or_else(|| indexed(n, "vr", 32, 77))
            // llvm-dwarfdump names v0-v31 `VF<n>` when they hold VSX scalars.
            .or_else(|| indexed(n, "vf", 32, 77))
            .or_else(|| indexed(n, "v", 32, 77))
    })
}

/// LoongArch ELF psABI, DWARF register numbers (`ladwarf.adoc`).
fn loongarch(n: &str) -> Option<u64> {
    const ABI: [&str; 32] = [
        "zero", "ra", "tp", "sp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2",
        "t3", "t4", "t5", "t6", "t7", "t8", "r21", "fp", "s0", "s1", "s2", "s3", "s4", "s5", "s6",
        "s7", "s8",
    ];
    // GNU readelf prefixes LoongArch register names with `$` (e.g. `$sp`, `$fs0`).
    let n = n.strip_prefix('$').unwrap_or(n);
    if let Some(i) = ABI.iter().position(|&g| g == n) {
        return Some(i as u64);
    }
    // llvm-dwarfdump prints 64-bit / 32-bit FP views as `F<n>_64` / `F<n>_32`.
    let f_name = n
        .strip_suffix("_64")
        .or_else(|| n.strip_suffix("_32"))
        .unwrap_or(n);
    indexed(n, "r", 32, 0)
        .or_else(|| indexed(f_name, "f", 32, 32))
        // LoongArch ELF psABI FP ABI aliases: fa0-fa7 (f0-f7), ft0-ft15 (f8-f23), fs0-fs7 (f24-f31).
        .or_else(|| indexed(n, "fa", 8, 32))
        .or_else(|| indexed(n, "ft", 16, 40))
        .or_else(|| indexed(n, "fs", 8, 56))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s390x_oracles_name_the_same_dwarf_columns() {
        for (readelf, llvm, column) in [
            ("r15", "R15D", 15),
            ("f6", "F6D", 19),
            ("f9", "F9D", 28),
            ("cr2", "C2", 34),
            ("a7", "A7", 55),
            ("pswa", "reg65", 65),
            ("v29", "F29D", 82),
        ] {
            assert_eq!(reg_number(EM_S390, readelf), Some(column));
            assert_eq!(reg_number(EM_S390, llvm), Some(column));
        }
    }

    #[test]
    fn names_map_to_psabi_numbers() {
        assert_eq!(reg_number(EM_X86_64, "RIP"), Some(16));
        assert_eq!(reg_number(EM_X86_64, "r12"), Some(12));
        assert_eq!(reg_number(EM_X86_64, "xmm16"), Some(67));
        assert_eq!(reg_number(EM_386, "ebp"), Some(5));
        assert_eq!(reg_number(EM_AARCH64, "W30"), Some(30));
        assert_eq!(reg_number(EM_AARCH64, "d8"), Some(72));
        assert_eq!(reg_number(EM_ARM, "D8"), Some(264));
        assert_eq!(reg_number(EM_ARM, "ZR"), Some(15));
        assert_eq!(reg_number(EM_RISCV, "s0"), Some(8));
        assert_eq!(reg_number(EM_RISCV, "fs0"), Some(40));
        assert_eq!(reg_number(EM_PPC64, "LR8"), Some(65));
        assert_eq!(reg_number(EM_PPC64, "VF31"), Some(108));
        assert_eq!(reg_number(EM_X86_64, "reg99"), Some(99));
        assert_eq!(reg_number(EM_X86_64, "R16"), Some(130));
        assert_eq!(reg_number(EM_X86_64, "r31"), Some(145));
        assert_eq!(reg_number(EM_X86_64, "r154"), Some(154));
        assert_eq!(reg_number(EM_RISCV, "ssp"), Some(4113));
        assert_eq!(reg_number(EM_RISCV, "vlenb"), Some(7202));
        assert_eq!(reg_number(EM_RISCV, "r4113"), Some(4113));
        assert_eq!(reg_number(EM_LOONGARCH, "$sp"), Some(3));
        assert_eq!(reg_number(EM_LOONGARCH, "$fp"), Some(22));
        assert_eq!(reg_number(EM_LOONGARCH, "$fa0"), Some(32));
        assert_eq!(reg_number(EM_LOONGARCH, "$fa7"), Some(39));
        assert_eq!(reg_number(EM_LOONGARCH, "$ft0"), Some(40));
        assert_eq!(reg_number(EM_LOONGARCH, "$ft15"), Some(55));
        assert_eq!(reg_number(EM_LOONGARCH, "$fs0"), Some(56));
        assert_eq!(reg_number(EM_LOONGARCH, "$fs7"), Some(63));
        assert_eq!(reg_number(EM_LOONGARCH, "F24_64"), Some(56));
        assert_eq!(reg_number(EM_LOONGARCH, "F31_64"), Some(63));
        assert_eq!(reg_number(EM_LOONGARCH, "F0_32"), Some(32));
        assert_eq!(reg_number(EM_LOONGARCH, "r1_64"), None);
        // These columns have other names.
        assert_eq!(reg_number(EM_AARCH64, "r16"), None);
        assert_eq!(reg_number(EM_RISCV, "r5"), None);
    }
}
