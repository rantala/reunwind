// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

#![doc = include_str!("../README.md")]

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The architecture whose libunwind C namespace the generic library exports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    /// 64-bit Arm.
    Aarch64,
    /// 32-bit Arm.
    Arm,
    /// 64-bit LoongArch.
    LoongArch64,
    /// Remote 64-bit PowerPC.
    Ppc64,
    /// 64-bit RISC-V with the LP64D ABI.
    Riscv64,
    /// 64-bit IBM Z.
    S390x,
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
}

impl Architecture {
    fn names(self) -> (&'static str, &'static str) {
        // Cargo target_arch and the spelling used by libunwind's ELF ABI.
        match self {
            Self::Aarch64 => ("aarch64", "aarch64"),
            Self::Arm => ("arm", "arm"),
            Self::LoongArch64 => ("loongarch64", "loongarch64"),
            Self::Ppc64 => ("powerpc64", "ppc64"),
            Self::Riscv64 => ("riscv64", "riscv"),
            Self::S390x => ("s390x", "s390x"),
            Self::X86 => ("x86", "x86"),
            Self::X86_64 => ("x86_64", "x86_64"),
        }
    }
}

/// Whether the generic library is built for its native architecture.
///
/// Foreign backends (built on x86-64 for another target) and x86-64 itself
/// have no strong references to the local DSO, so they link an empty
/// interface instead.
fn is_native(architecture: Architecture, target_arch: &str) -> bool {
    let (native_arch, _) = architecture.names();
    native_arch == target_arch && architecture != Architecture::X86_64
}

/// Whether the native backend is ported to FreeBSD.
fn on_freebsd(architecture: Architecture) -> bool {
    matches!(
        architecture,
        Architecture::X86_64 | Architecture::Aarch64 | Architecture::Arm | Architecture::Riscv64
    )
}

/// Whether the generic crate has code for a build target. The crate roots are gated the same
/// way: a remote backend runs on x86-64, and a native one on its own architecture and byte
/// order. On FreeBSD, only native backends are ported, and not all of them. Anything else would leave an empty `no_std` library without a panic handler.
fn is_supported(architecture: Architecture, os: &str, arch: &str, endian: &str) -> bool {
    let (native_arch, _) = architecture.names();
    let native_endian = if architecture == Architecture::S390x {
        "big"
    } else {
        "little"
    };
    match os {
        "linux" if architecture == Architecture::Ppc64 => arch == "x86_64",
        "linux" => arch == "x86_64" || (arch == native_arch && endian == native_endian),
        "freebsd" => on_freebsd(architecture) && arch == native_arch && endian == native_endian,
        _ => false,
    }
}

/// Whether a linker command names a C compiler driver rather than a bare
/// linker (`ld.lld`, `aarch64-linux-gnu-ld.bfd`, ...), which cannot compile C.
fn looks_like_compiler(cmd: &str) -> bool {
    let base = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd);
    // Drop a version (`ld.lld-18`), a target prefix, and the kind of linker or `.exe`.
    let name = base
        .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
        .trim_end_matches('-');
    let name = name.rsplit('-').next().unwrap_or(name);
    let name = name.split('.').next().unwrap_or(name);
    !matches!(
        name,
        "ld" | "ld64" | "lld" | "gold" | "mold" | "wild" | "link"
    )
}

/// The last value of a `-C` option in Cargo's encoded `RUSTFLAGS`.
fn codegen_option<'a>(flags: &'a str, name: &str) -> Option<&'a str> {
    let mut found = None;
    let mut flags = flags.split('\x1f');
    while let Some(flag) = flags.next() {
        let option = match flag {
            "-C" | "--codegen" => flags.next(),
            _ => flag
                .strip_prefix("--codegen=")
                .or_else(|| flag.strip_prefix("-C")),
        };
        if let Some((key, value)) = option.and_then(|option| option.split_once('='))
            && key == name
        {
            found = Some(value);
        }
    }
    found
}

/// Whether `rustc` runs a linker directly instead of through a compiler driver.
fn uses_bare_linker(flags: &str, rustc_linker: Option<&str>) -> bool {
    if let Some(flavor) = codegen_option(flags, "linker-flavor") {
        // Drivers are `gcc`, `gnu-cc` and `gnu-lld-cc`; bare linkers are `ld`, `ld.lld`,
        // `gnu` and `gnu-lld`.
        return !flavor.ends_with("cc");
    }
    codegen_option(flags, "linker")
        .or(rustc_linker)
        .is_some_and(|linker| !looks_like_compiler(linker))
}

/// Pass arguments to the linker of a `cdylib`.
///
/// Prefix each one with `-Wl,` for a compiler driver, but not for a linker that `rustc`
/// runs directly, such as `ld.lld`.
pub fn linker_args(args: &[&str]) {
    for name in ["CARGO_ENCODED_RUSTFLAGS", "RUSTC_LINKER"] {
        println!("cargo::rerun-if-env-changed={name}");
    }
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let linker = env::var("RUSTC_LINKER").ok();
    let prefix = if uses_bare_linker(&flags, linker.as_deref()) {
        ""
    } else {
        "-Wl,"
    };
    for arg in args {
        println!("cargo::rustc-cdylib-link-arg={prefix}{arg}");
    }
}

/// Pick the C compiler driving the link-interface compile: `CC_<target>`
/// first, then a compiler-like `RUSTC_LINKER`, then `CC`, then `cc`.
fn select_compiler(
    target_cc: Option<OsString>,
    rustc_linker: Option<OsString>,
    cc: Option<OsString>,
) -> OsString {
    if let Some(cc) = target_cc {
        return cc;
    }
    if let Some(linker) = rustc_linker
        && looks_like_compiler(&linker.to_string_lossy())
    {
        return linker;
    }
    cc.unwrap_or_else(|| "cc".into())
}

/// Split a possibly multi-word compiler command (`ccache gcc`, `gcc -m32`)
/// into the program and its leading arguments. Prefer an executable path as supplied.
fn split_compiler(cmd: OsString) -> (OsString, Vec<OsString>) {
    let Some(text) = cmd.to_str() else {
        return (cmd, Vec::new());
    };
    if !text.is_empty()
        && (!text.contains(|c: char| c.is_whitespace() || matches!(c, '\'' | '"'))
            || Path::new(&cmd).is_file()
            || (!text.contains(std::path::MAIN_SEPARATOR)
                && env::var_os("PATH").is_some_and(|path| {
                    env::split_paths(&path).any(|dir| dir.join(&cmd).is_file())
                })))
    {
        return (cmd, Vec::new());
    }
    let mut words = split_words(text)
        .unwrap_or_else(|| text.split_whitespace().map(str::to_string).collect())
        .into_iter()
        .map(OsString::from);
    let program = words.next().unwrap_or_else(|| "cc".into());
    (program, words.collect())
}

/// Split at white space outside single and double quotes, and remove the quotes.
///
/// A backslash escapes a quote, white space or another backslash, except in single quotes.
/// Nothing is expanded. Return `None` if a quote is not closed.
fn split_words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = None::<String>;
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(open), _) if c == open => quote = None,
            (None, '\'' | '"') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, _) if c.is_whitespace() => words.extend(word.take()),
            _ => {
                let escaped = (c == '\\' && quote != Some('\''))
                    .then(|| {
                        chars.next_if(|&n| matches!(n, '\\' | '"' | '\'') || n.is_whitespace())
                    })
                    .flatten();
                word.get_or_insert_default().push(escaped.unwrap_or(c));
            }
        }
    }
    words.extend(word);
    quote.is_none().then_some(words)
}

#[expect(clippy::expect_used, reason = "Cargo must supply TARGET")]
fn target_compiler() -> (OsString, Vec<OsString>) {
    let target = env::var("TARGET")
        .expect("Cargo target triple")
        .replace('-', "_");
    let target_cc = format!("CC_{target}");
    for name in [target_cc.as_str(), "RUSTC_LINKER", "CC"] {
        println!("cargo::rerun-if-env-changed={name}");
    }
    let target_value = env::var_os(&target_cc);
    let linker_value = env::var_os("RUSTC_LINKER");
    let cc_value = env::var_os("CC");
    let cc = select_compiler(target_value, linker_value, cc_value);
    split_compiler(cc)
}

/// Whether Cargo drops the `cdylib` for this target. A musl target with a static C library
/// cannot build shared libraries, so the link interfaces would not be used.
///
/// Ask `rustc`, because `CARGO_CFG_TARGET_FEATURE` has `crt-static` only when the flags
/// name it, not when it is the default of the target.
fn target_is_static_only() -> bool {
    println!("cargo::rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("musl") {
        return false;
    }
    let (Some(rustc), Some(target)) = (env::var_os("RUSTC"), env::var_os("TARGET")) else {
        return false;
    };
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    Command::new(rustc)
        .args(["--print=cfg", "--target"])
        .arg(target)
        .args(flags.split('\x1f').filter(|flag| !flag.is_empty()))
        .output()
        .is_ok_and(|output| has_static_crt(&output.stdout))
}

fn has_static_crt(cfg: &[u8]) -> bool {
    cfg.split(|&byte| byte == b'\n')
        .any(|line| line == br#"target_feature="crt-static""#)
}

/// The start of an ELF header that identifies the target: class, byte order and machine.
#[derive(Debug, Eq, PartialEq)]
struct ElfTarget {
    class: u8,
    data: u8,
    machine: u16,
}

impl ElfTarget {
    /// The header of an object for a Cargo target.
    ///
    /// The values are from the System V gABI, chapter 4 "ELF Header", and the registry of
    /// `e_machine` values that it refers to.
    fn for_cargo_target(arch: &str, pointer_width: &str, endian: &str) -> Option<Self> {
        let machine = match arch {
            "x86" => 3,
            "s390x" => 22,
            "arm" => 40,
            "x86_64" => 62,
            "aarch64" => 183,
            "riscv64" => 243,
            "loongarch64" => 258,
            _ => return None,
        };
        Some(Self {
            class: if pointer_width == "32" { 1 } else { 2 },
            data: if endian == "big" { 2 } else { 1 },
            machine,
        })
    }

    fn read(file: &[u8]) -> Option<Self> {
        let [0x7f, b'E', b'L', b'F', class, data, ..] = *file else {
            return None;
        };
        let machine = file.get(18..20)?.try_into().ok()?;
        Some(Self {
            class,
            data,
            machine: if data == 2 {
                u16::from_be_bytes(machine)
            } else {
                u16::from_le_bytes(machine)
            },
        })
    }
}

/// Warn if the compiler made an interface for another target.
///
/// This happens in a cross build without a target compiler, or when only `rustc` is told the
/// target of a multi-target compiler, for example with `-Clink-arg=--target=...`. The linker
/// reports just an incompatible file. This is no error, because `cargo check` does not link.
fn check_interface_target(compiler: &(OsString, Vec<OsString>), interface: &Path) {
    let cfg = |name: &str| env::var(format!("CARGO_CFG_TARGET_{name}")).unwrap_or_default();
    let arch = cfg("ARCH");
    let expected = ElfTarget::for_cargo_target(&arch, &cfg("POINTER_WIDTH"), &cfg("ENDIAN"));
    let built = fs::read(interface).ok().and_then(|f| ElfTarget::read(&f));
    if expected.is_some() && built != expected {
        let target = env::var("TARGET").unwrap_or_default().replace('-', "_");
        println!(
            "cargo::warning=the C compiler {:?} does not build for {arch}, so linking will fail. \
             Set CC_{target} to a compiler for the target, such as `clang --target=<triple>`",
            compiler.0
        );
    }
}

/// Build `interface`, a shared library named `soname` with the functions of `source`.
///
/// Only its dynamic symbols matter. Without startup files and libgcc, a compiler that
/// has no runtime files for the target, such as `cc -m32` without multilib, can link it.
#[expect(
    clippy::expect_used,
    reason = "A missing or invalid link interface must stop the build"
)]
fn build_interface(
    (program, args): &(OsString, Vec<OsString>),
    soname: &str,
    source: &str,
    interface: &Path,
) {
    let source_path = interface.with_extension("interface.c");
    // The pragma overrides `-fvisibility=hidden` in the compiler command. ISO C does not
    // allow an empty translation unit.
    let source = format!(
        "#pragma GCC visibility push(default)\nextern int unwind_link_interface;\n{source}"
    );
    fs::write(&source_path, source).expect("write link interface");
    let status = Command::new(program)
        .args(args)
        .args(["-shared", "-nostdlib", "-fPIC"])
        .arg(format!("-Wl,-soname,{soname}"))
        .arg("-o")
        .arg(interface)
        .arg(source_path)
        .status()
        .expect("invoke target C compiler");
    assert!(
        status.success(),
        "target compiler {program:?} failed building {soname}: {status}"
    );
}

/// Resolve the personality routine references in 32-bit Arm Linux unwind tables.
///
/// Every `.ARM.exidx` entry in Rust's precompiled `core` carries an
/// `R_ARM_NONE` relocation to `__aeabi_unwind_cpp_pr0` or `pr1` (EHABI32
/// §"The Arm-defined compact model", AAELF32 §"Static miscellaneous
/// relocations"). GNU ld counts these as undefined references under
/// `--no-undefined`. The pinned armhf libraries resolve them from
/// `libgcc_s.so.1` (`DT_NEEDED` in `vendor/libunwind/src/abi/arm/linux-gnu/`).
/// The libraries never call these routines and reunwind does not define
/// them. Linking the toolchain's runtime matches the pinned GNU
/// dependencies. This function emits nothing for other targets.
pub fn link_arm_personality_routines() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    // The pinned armhf libraries and their GNU ld link use libgcc_s. Rust's
    // self-contained musl targets use LLD, which does not reject the
    // R_ARM_NONE personality references, and may not provide libgcc_s.
    if os == "linux" && arch == "arm" && env == "gnu" {
        linker_args(&["--push-state", "--no-as-needed"]);
        println!("cargo::rustc-cdylib-link-arg=-lgcc_s");
        linker_args(&["--pop-state"]);
    }
}

/// Emit Cargo linker arguments for a generic libunwind shared library.
///
/// On Linux, create a link-time interface in Cargo's `OUT_DIR` so the ELF
/// linker can validate the dependency on the local library. The resulting
/// shared object records the SONAME from libunwind's Linux ABI baselines
/// (`vendor/libunwind/src/abi/<arch>/linux-gnu/`). A target that the backend does
/// not support fails the build with a message.
///
/// # Panics
///
/// Panics if Cargo's build-script environment is incomplete, the interface
/// cannot be written, or the target C compiler fails.
#[expect(
    clippy::expect_used,
    reason = "A missing or invalid link interface must stop the build"
)]
pub fn link_generic_library(architecture: Architecture) {
    println!("cargo::rerun-if-changed=build.rs");
    let cfg = |name: &str| env::var(format!("CARGO_CFG_TARGET_{name}")).unwrap_or_default();
    let (os, target_arch, endian) = (cfg("OS"), cfg("ARCH"), cfg("ENDIAN"));
    let (native_arch, abi_arch) = architecture.names();
    if !is_supported(architecture, &os, &target_arch, &endian) {
        let freebsd = if on_freebsd(architecture) {
            format!(" or FreeBSD on {native_arch}")
        } else {
            String::new()
        };
        println!(
            "cargo::error=libunwind-{abi_arch} supports Linux on {native_arch} and x86_64{freebsd}, \
             not {endian}-endian {target_arch} on {os}"
        );
        return;
    }

    if target_is_static_only() {
        return;
    }

    let compiler = target_compiler();
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let interface = out.join("libunwind.so");
    // Foreign backends and x86-64 have no strong references to the local DSO.
    let native = is_native(architecture, &target_arch);
    let contents = if native {
        format!(
            "#define LOCAL_PREFIX _UL{abi_arch}_\n{}",
            include_str!("local-link-interface.c")
        )
    } else {
        String::new()
    };
    // SONAME `libunwind.so.11` per `vendor/libunwind/src/abi/<arch>/linux-gnu/`.
    build_interface(&compiler, "libunwind.so.11", &contents, &interface);
    check_interface_target(&compiler, &interface);

    // SONAME `libunwind-<arch>.so.11` per the same ABI baseline directory.
    linker_args(&[
        &format!("-soname=libunwind-{abi_arch}.so.11"),
        "--no-as-needed",
    ]);
    println!("cargo::rustc-cdylib-link-arg={}", interface.display());
    linker_args(&["--as-needed", "--no-undefined"]);
    println!("cargo::rustc-cdylib-link-arg=-lc");
    link_arm_personality_routines();
}

/// The only variable among the names of [`companion_local_symbols`].
const LOCAL_ADDR_SPACE: &str = "L:local_addr_space";

/// Names that a companion library imports from `libunwind.so.11`. `L:` marks the names of the
/// local-only namespace.
fn companion_local_symbols(companion: &str) -> &'static [&'static str] {
    if companion == "setjmp" {
        &[
            "getcontext",
            "L:init_local",
            "L:step",
            "L:get_reg",
            "L:set_reg",
            "L:is_signal_frame",
            "L:get_proc_info",
            "L:get_proc_info_by_ip",
            "L:get_proc_name_by_ip",
            LOCAL_ADDR_SPACE,
        ]
    } else {
        &["get_accessors"]
    }
}

/// The ELF name of an entry of [`companion_local_symbols`].
fn companion_symbol(arch: &str, name: &str) -> String {
    match name.strip_prefix("L:") {
        Some(name) => format!("_UL{arch}_{name}"),
        None => format!("_U{arch}_{name}"),
    }
}

/// C source that defines an entry of [`companion_local_symbols`] with the symbol type of the real
/// library: `STT_OBJECT` for a variable and `STT_FUNC` for a function (System V gABI ch. 4).
fn companion_definition(arch: &str, name: &str) -> String {
    let symbol = companion_symbol(arch, name);
    if name == LOCAL_ADDR_SPACE {
        format!("extern void *{symbol};\nvoid *{symbol};\n")
    } else {
        format!("void {symbol}(void);\nvoid {symbol}(void) {{}}\n")
    }
}

/// Link against the native local and generic SONAMEs from the Linux ABI
/// baseline. Only the public architecture entry points are used at runtime.
///
/// # Panics
/// If the target compiler cannot build its link interfaces.
#[expect(clippy::expect_used, reason = "The build needs both link interfaces")]
pub fn link_companion_library(companion: &str) {
    println!("cargo::rerun-if-changed=build.rs");
    let os = env::var("CARGO_CFG_TARGET_OS").expect("Cargo target OS");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("Cargo target architecture");
    let supported = match os.as_str() {
        "linux" => matches!(
            arch.as_str(),
            "x86_64" | "x86" | "aarch64" | "arm" | "riscv64" | "s390x" | "loongarch64"
        ),
        "freebsd" => matches!(arch.as_str(), "x86_64" | "aarch64" | "arm" | "riscv64"),
        _ => false,
    };
    if !supported {
        println!("cargo::error=libunwind-{companion} does not support {arch} on {os}");
        return;
    }
    let arch = if arch == "riscv64" { "riscv" } else { &arch };
    println!("cargo::rustc-env=UNW_ARCH={arch}");
    if target_is_static_only() {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let compiler = target_compiler();
    let local = companion_local_symbols(companion);
    // The pinned companion ABI lists the generic and local SONAMEs in DT_NEEDED.
    linker_args(&["--push-state", "--no-as-needed"]);
    for (soname, symbols) in [
        (
            format!("libunwind-{arch}.so.11"),
            &[
                "dwarf_find_unwind_table",
                if arch == "arm" {
                    "search_unwind_table"
                } else {
                    "dwarf_search_unwind_table"
                },
            ][..],
        ),
        ("libunwind.so.11".into(), local),
    ] {
        let interface = out.join(&soname);
        let source: String = symbols
            .iter()
            .map(|name| companion_definition(arch, name))
            .collect();
        build_interface(&compiler, &soname, &source, &interface);
        if soname == "libunwind.so.11" {
            check_interface_target(&compiler, &interface);
        }
        println!("cargo::rustc-cdylib-link-arg={}", interface.display());
    }
    linker_args(&[
        "--pop-state",
        &format!("-soname=libunwind-{companion}.so.0"),
        "--no-undefined",
    ]);
    // The libc crate names its library for glibc targets only.
    println!("cargo::rustc-cdylib-link-arg=-lc");
    link_arm_personality_routines();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn architecture_names_match_cargo_and_abi_spellings() {
        assert_eq!(Architecture::Aarch64.names(), ("aarch64", "aarch64"));
        assert_eq!(Architecture::Arm.names(), ("arm", "arm"));
        assert_eq!(
            Architecture::LoongArch64.names(),
            ("loongarch64", "loongarch64")
        );
        // riscv64 is the Cargo spelling; the libunwind ABI uses `riscv`.
        assert_eq!(Architecture::Riscv64.names(), ("riscv64", "riscv"));
        assert_eq!(Architecture::S390x.names(), ("s390x", "s390x"));
        assert_eq!(Architecture::X86.names(), ("x86", "x86"));
        assert_eq!(Architecture::X86_64.names(), ("x86_64", "x86_64"));
    }

    #[test]
    fn native_detection_excludes_x86_64_and_foreign() {
        assert!(is_native(Architecture::Aarch64, "aarch64"));
        assert!(is_native(Architecture::Arm, "arm"));
        assert!(is_native(Architecture::Riscv64, "riscv64"));
        assert!(is_native(Architecture::S390x, "s390x"));
        assert!(is_native(Architecture::X86, "x86"));
        assert!(!is_native(Architecture::X86_64, "x86_64"));
        assert!(!is_native(Architecture::Aarch64, "x86_64"));
        assert!(!is_native(Architecture::Riscv64, "x86_64"));
    }

    #[test]
    fn supported_targets_match_the_crate_gates() {
        use Architecture::{Aarch64, Arm, Riscv64, S390x, X86_64};
        assert!(is_supported(Arm, "linux", "arm", "little"));
        assert!(is_supported(Arm, "linux", "x86_64", "little"));
        assert!(!is_supported(Arm, "linux", "arm", "big"));
        assert!(!is_supported(Arm, "linux", "s390x", "big"));
        assert!(is_supported(
            Architecture::Ppc64,
            "linux",
            "x86_64",
            "little"
        ));
        assert!(!is_supported(
            Architecture::Ppc64,
            "linux",
            "powerpc64",
            "little"
        ));
        assert!(is_supported(S390x, "linux", "s390x", "big"));
        assert!(!is_supported(S390x, "linux", "arm", "little"));
        assert!(!is_supported(Aarch64, "linux", "aarch64", "big"));
        assert!(!is_supported(X86_64, "linux", "aarch64", "little"));
        assert!(is_supported(X86_64, "freebsd", "x86_64", "little"));
        assert!(is_supported(Aarch64, "freebsd", "aarch64", "little"));
        assert!(is_supported(Riscv64, "freebsd", "riscv64", "little"));
        assert!(!is_supported(Aarch64, "freebsd", "x86_64", "little"));
        assert!(is_supported(Arm, "freebsd", "arm", "little"));
        assert!(!is_supported(S390x, "freebsd", "s390x", "big"));
        assert!(!is_supported(X86_64, "macos", "x86_64", "little"));
    }

    #[test]
    fn elf_headers_identify_the_target() {
        let header = |class, data, machine: [u8; 2]| {
            let mut file = [0; 64];
            file[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, data]);
            file[18..20].copy_from_slice(&machine);
            ElfTarget::read(&file)
        };
        let target = ElfTarget::for_cargo_target;
        assert_eq!(header(2, 1, [62, 0]), target("x86_64", "64", "little"));
        assert_eq!(header(2, 2, [0, 22]), target("s390x", "64", "big"));
        assert_eq!(header(1, 1, [40, 0]), target("arm", "32", "little"));
        assert_eq!(header(2, 1, [2, 1]), target("loongarch64", "64", "little"));
        assert_ne!(header(2, 1, [62, 0]), target("aarch64", "64", "little"));
        assert_ne!(header(1, 1, [243, 0]), target("riscv64", "64", "little"));
        assert_eq!(ElfTarget::read(b"!<arch>\n"), None);
        assert_eq!(ElfTarget::read(b"\x7fELF\x02\x01"), None);
    }

    #[test]
    fn static_crt_is_read_from_the_compiler_configuration() {
        assert!(has_static_crt(
            b"target_env=\"musl\"\ntarget_feature=\"crt-static\"\ntarget_feature=\"sse\"\n"
        ));
        assert!(!has_static_crt(
            b"target_env=\"musl\"\ntarget_feature=\"sse\"\n"
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "launches the C compiler")]
    fn interfaces_export_symbols_with_strict_and_hidden_flags() {
        let dir = env::temp_dir().join(format!("reunwind-cabi-build-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // `-s` removes the static symbol table, which also names hidden symbols.
        let strict = "cc -s -std=c11 -pedantic-errors -Wall -Wextra -Wmissing-prototypes -Werror \
                      -fvisibility=hidden";
        let compiler = split_compiler(strict.into());
        let local = format!(
            "#define LOCAL_PREFIX _ULtest_\n{}",
            include_str!("local-link-interface.c")
        );
        for (source, symbols) in [
            ("", &[][..]),
            (
                &local,
                &["_ULtest_local_addr_space", "_ULtest_set_cache_size"][..],
            ),
        ] {
            let interface = dir.join("libtest.so");
            build_interface(&compiler, "libtest.so.11", source, &interface);
            let built = fs::read(&interface).unwrap();
            for name in symbols.iter().chain(&["libtest.so.11"]) {
                assert!(
                    built.windows(name.len()).any(|w| w == name.as_bytes()),
                    "{name}"
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// The jump functions exist only on x86-64 musl and FreeBSD, so a glibc build does not notice
    /// a name that is missing from the link interface. The published package has no sibling
    /// crates to check.
    #[test]
    #[cfg_attr(miri, ignore = "reads another crate's sources")]
    fn setjmp_link_interface_matches_every_import() {
        let machine =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../libunwind-setjmp-cabi/src/machine");
        if !machine.is_dir() {
            return;
        }
        for (file, arch) in [
            ("aarch64", "aarch64"),
            ("arm", "arm"),
            ("riscv64", "riscv"),
            ("x86_64", "x86_64"),
        ] {
            let source = fs::read_to_string(machine.join(file).with_extension("rs")).unwrap();
            let imports: Vec<_> = source.split("#[link_name = \"").skip(1).collect();
            assert!(imports.len() >= 5, "{file}: {}", imports.len());
            for import in imports {
                let (symbol, declaration) = import.split_once("\"]").unwrap();
                let name = companion_local_symbols("setjmp")
                    .iter()
                    .find(|name| companion_symbol(arch, name) == symbol)
                    .unwrap_or_else(|| panic!("{file}: {symbol} is not listed"));
                let expected = if declaration.trim_start().starts_with("pub static ") {
                    format!("void *{symbol};")
                } else {
                    format!("void {symbol}(void) {{}}")
                };
                let definition = companion_definition(arch, name);
                assert!(definition.contains(&expected), "{file}: {definition}");
            }
        }
    }

    #[test]
    fn compiler_precedence_target_then_linker_then_cc() {
        let pick = |t: Option<&str>, l: Option<&str>, c: Option<&str>| {
            select_compiler(
                t.map(OsString::from),
                l.map(OsString::from),
                c.map(OsString::from),
            )
        };
        assert_eq!(pick(Some("clang"), Some("gcc"), Some("cc1")), "clang");
        assert_eq!(pick(None, Some("gcc"), Some("cc1")), "gcc");
        assert_eq!(pick(None, None, Some("cc1")), "cc1");
        assert_eq!(pick(None, None, None), "cc");
        // A bare linker from RUSTC_LINKER is skipped in favor of CC.
        assert_eq!(pick(None, Some("ld.lld"), Some("cc1")), "cc1");
        assert_eq!(pick(None, Some("/usr/bin/rust-lld"), None), "cc");
        assert_eq!(pick(None, Some("ld.bfd"), Some("cc")), "cc");
        assert_eq!(
            pick(None, Some("/opt/clang/bin/clang"), None),
            "/opt/clang/bin/clang"
        );
    }

    #[test]
    fn bare_linkers_are_not_compilers() {
        for linker in [
            "ld",
            "ld.bfd",
            "ld.lld-18",
            "mold",
            "gcc-ld",
            "aarch64-linux-gnu-ld",
            "/usr/bin/s390x-linux-gnu-ld.gold",
            "link.exe",
        ] {
            assert!(!looks_like_compiler(linker), "{linker}");
        }
        for compiler in [
            "cc",
            "clang-18",
            "gcc-14.2",
            "aarch64-linux-gnu-gcc-14",
            "clang.exe",
        ] {
            assert!(looks_like_compiler(compiler), "{compiler}");
        }
    }

    #[test]
    fn linker_flavor_and_flags_select_the_argument_syntax() {
        assert!(!uses_bare_linker("", None));
        assert!(!uses_bare_linker("", Some("clang")));
        assert!(uses_bare_linker("", Some("ld.lld")));
        assert!(uses_bare_linker("-Clinker=ld.lld", Some("clang")));
        assert!(uses_bare_linker("-C\x1flinker=/usr/bin/ld.bfd", None));
        assert!(!uses_bare_linker("-Clinker-flavor=gcc", Some("ld.lld")));
        assert!(!uses_bare_linker(
            "--codegen=linker-flavor=gnu-lld-cc",
            None
        ));
        assert!(uses_bare_linker(
            "-Clinker-flavor=gcc\x1f--codegen\x1flinker-flavor=gnu-lld",
            Some("wrapper")
        ));
    }

    #[test]
    fn quoted_compiler_commands_split() {
        let split = |cmd: &str| {
            let (program, args) = split_compiler(cmd.into());
            let mut words = vec![program];
            words.extend(args);
            words
        };
        assert_eq!(
            split(r#""/no such/bin/gcc" -DA='b c' -DD=\"e\" --f="g h"i '' $HOME"#),
            [
                "/no such/bin/gcc",
                "-DA=b c",
                "-DD=\"e\"",
                "--f=g hi",
                "",
                "$HOME"
            ]
        );
        assert_eq!(split(r"/no\ such/gcc -m32"), ["/no such/gcc", "-m32"]);
        assert_eq!(split(r"'/no such\gcc'"), [r"/no such\gcc"]);
        // Without a closing quote, the characters have no special meaning.
        assert_eq!(split("gcc -DA='b c"), ["gcc", "-DA='b", "c"]);
    }

    #[test]
    fn multi_word_compiler_commands_split() {
        let (prog, args) = split_compiler("ccache gcc".into());
        assert_eq!(prog, "ccache");
        assert_eq!(args, vec![OsString::from("gcc")]);
        let (prog, args) = split_compiler("gcc -m32".into());
        assert_eq!(prog, "gcc");
        assert_eq!(args, vec![OsString::from("-m32")]);
        let (prog, args) = split_compiler("".into());
        assert_eq!(prog, "cc");
        assert!(args.is_empty());
    }
}
