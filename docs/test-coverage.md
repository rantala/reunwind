<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# Test coverage

Measure line coverage of the Rust sources with
[cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov). The C libraries
are exercised by external programs, so include the
[C fixtures](test-fixtures.md) when measuring coverage of their exports.
Each table below states the commit it was measured at.

For a quick report of the Rust tests alone, run

```sh
cargo llvm-cov --workspace --locked
```

## Frame index regression tests

Run `cargo test --locked -p reunwind-dwarf --lib eh_frame::` without any
external binaries. The [synthetic indexes](../crates/reunwind-dwarf/src/eh_frame/index_tests.rs)
check 2,304 PCs against a section walk, including both endpoints of each
function and the gaps on either side. Each case exercises remote lookup
and the header lookup with and without section bounds. Separate cases
cover a stale enclosing neighbor after a nested function ends, omitted
records in sorted and unsorted tables, failures while finding the first
equal key, stops during SVE instruction reads and the evidence needed
to relocate a LoongArch64 record.

The bounded lookup test counts memory reads on a uniformly shifted
20,000-entry index. It limits a successful retry to two binary searches
plus a fixed allowance for nearby entries and record decoding. It checks
a direct hit, a missed predecessor and a PC below the first key.

On January 1, 2027, `cargo llvm-cov --locked -p reunwind-dwarf --lib --lcov`
with Rust 1.101.0 and cargo-llvm-cov 0.9.4 recorded hits on all 297
instrumented production lines added in `eh_frame.rs` and all 52 added
in `cfi.rs` by the corpus fixes. The counts use the added lines in
`git diff --unified=0` against the parent of the first corpus fix.
Across the whole production portion of each file, the tests hit
1,076 of 1,148 and 513 of 569 lines respectively. These counts measure
line coverage and exclude the test modules and C fixtures.

## x86-64 PLT regression tests

Run `cargo llvm-cov --locked -p reunwind-arch-x86_64 --lib --lcov -- plt`
to measure the PLT decoder in [fallback.rs](../crates/reunwind-arch-x86_64/src/fallback.rs).
On January 2, 2027, Rust 1.101.0 and cargo-llvm-cov 0.9.4 recorded hits on
all 94 instrumented lines from `is_lazy_plt_entry` through `follows_plt_slot`.
The tests change each byte of a mold entry and its resolver header in turn
to distinguish fixed instructions and padding from variable operands.
They also check truncation, canonical entries ending at a page boundary,
rewritten `JMP rel32` and `JMPABS` entries with and without `ENDBR64`,
and every byte offset in ordinary, IFUNC and paired compact `.plt.got`
blocks. A lone compact jump with zero fill needs a recognizable predecessor.

The [C fixtures](test-fixtures.md) separately check the caller's registers,
signal state, continued stepping through DWARF, accessor stops and retries.
The remote fixture stops each read at every supported mold instruction,
including reads of the resolver and adjacent entries. The query returns zero
without another read, while a step reports `-UNW_ESTOPUNWIND`.
Both operations can retry on the same cursor. Every resolver instruction
and an unconfirmed jump must leave the frame-pointer walk intact.

## x86-64 with the C fixtures

Run the combined check in Bash with `cargo-llvm-cov` and the matching
`llvm-tools-preview` component installed. Set `LLVM_COV` and `LLVM_PROFDATA`
if you use matching system LLVM tools.

```bash
(
    set -e
    export CARGO_TARGET_DIR="$(mktemp -d)"
    source <(cargo llvm-cov show-env --sh)
    cargo test --workspace --locked
    cargo llvm-cov report --json --summary-only \
        --output-path "$CARGO_TARGET_DIR/rust-coverage.json"
    ./scripts/verify-phase0.sh
    ./scripts/verify-ptrace-native.sh
    ./scripts/verify-coredump-native.sh
    for arch in aarch64 arm loongarch64 riscv s390x x86; do
        ./scripts/verify-remote.sh "$arch"
    done
    cargo llvm-cov report --show-missing-lines
    cargo llvm-cov report --json --summary-only \
        --output-path "$CARGO_TARGET_DIR/coverage.json"
    printf 'Coverage reports are in %s\n' "$CARGO_TARGET_DIR"
)
```

Leave `PTRACE_TARGET` and `CARGO_BUILD_TARGET` unset for this host run.
Passing an explicit target builds separate ptrace libraries whose profiles
the host report misses.

To include the comparisons against libunwind, set `REF_LIBUNWIND_SO` to
its local shared library, and `REF_PTRACE_LIBDIR` and `REF_COREDUMP_LIBDIR`
to the directory containing its companion, generic and local libraries.

Measured on December 21, 2026 with Rust 1.100.1, LLVM 23.1.5 and cargo-llvm-cov
0.9.4, with the default differential test and no optional reference
library settings. The first column is the
`rust-coverage.json` report and the second the final `coverage.json`.
Counts are Rust source lines hit over lines measured, excluding test code.
A dash means the crate is built only into the C libraries.

| Crate | Rust tests | Rust tests and C fixtures |
| --- | ---: | ---: |
| Workspace | 13,533 / 22,708 (59.6%) | 20,099 / 26,018 (77.3%) |
| `libunwind-cabi` | — | 242 / 256 (94.5%) |
| `libunwind-cabi-aarch64` | — | 462 / 568 (81.3%) |
| `libunwind-cabi-arm` | — | 134 / 206 (65.0%) |
| `libunwind-cabi-loongarch64` | — | 295 / 445 (66.3%) |
| `libunwind-cabi-riscv` | 108 / 496 (21.8%) | 405 / 496 (81.7%) |
| `libunwind-cabi-s390x` | — | 301 / 426 (70.7%) |
| `libunwind-cabi-x86` | — | 169 / 195 (86.7%) |
| `libunwind-cabi-x86_64` | — | 194 / 229 (84.7%) |
| `libunwind-coredump-cabi` | — | 456 / 538 (84.8%) |
| `libunwind-ptrace-cabi` | — | 360 / 445 (80.9%) |
| `reunwind-arch-aarch64` | 574 / 659 (87.1%) | 583 / 659 (88.5%) |
| `reunwind-arch-arm` | 853 / 908 (93.9%) | 887 / 908 (97.7%) |
| `reunwind-arch-loongarch64` | 617 / 657 (93.9%) | 625 / 657 (95.1%) |
| `reunwind-arch-riscv` | 788 / 843 (93.5%) | 790 / 843 (93.7%) |
| `reunwind-arch-s390x` | 194 / 238 (81.5%) | 217 / 238 (91.2%) |
| `reunwind-arch-x86` | 304 / 315 (96.5%) | 304 / 315 (96.5%) |
| `reunwind-arch-x86_64` | 639 / 1,844 (34.7%) | 1,679 / 1,844 (91.1%) |
| `reunwind-cabi-build` | 103 / 223 (46.2%) | 103 / 223 (46.2%) |
| `reunwind-cabi-common` | 1,950 / 3,153 (61.8%) | 2,863 / 3,153 (90.8%) |
| `reunwind-common-aarch64` | 40 / 66 (60.6%) | 36 / 66 (54.5%) |
| `reunwind-common-arm` | 229 / 1,036 (22.1%) | 903 / 1,036 (87.2%) |
| `reunwind-common-loongarch64` | 0 / 56 (0.0%) | 36 / 56 (64.3%) |
| `reunwind-common-riscv` | 25 / 75 (33.3%) | 62 / 75 (82.7%) |
| `reunwind-common-s390x` | 0 / 45 (0.0%) | 29 / 45 (64.4%) |
| `reunwind-common-x86` | 34 / 747 (4.6%) | 672 / 747 (90.0%) |
| `reunwind-common-x86_64` | 0 / 33 (0.0%) | 30 / 33 (90.9%) |
| `reunwind-core` | 282 / 364 (77.5%) | 289 / 364 (79.4%) |
| `reunwind-dwarf` | 2,559 / 2,926 (87.5%) | 2,565 / 2,926 (87.7%) |
| `reunwind-elf` | 1,259 / 1,430 (88.0%) | 1,312 / 1,430 (91.7%) |
| `reunwind-os` | 1,597 / 1,952 (81.8%) | 1,718 / 1,952 (88.0%) |
| `reunwind-panic` | — | 0 / 2 (0.0%) |
| `reunwind-ptrace` | 328 / 335 (97.9%) | 328 / 335 (97.9%) |
| `elf-unwind-audit` | 1,050 / 4,307 (24.4%) | 1,050 / 4,307 (24.4%) |

The combined report merges every instrumented binary. When two binaries
compile a function differently, it can count fewer lines than the Rust
tests alone, as for `reunwind-common-aarch64`. LLVM omits naked assembly and
exported data from these counts.

### Local library only

To measure only the calls into the staged local shared library, run the
following in the same shell after `verify-phase0.sh`.

```bash
(
    set -e
    stage="$CARGO_TARGET_DIR/abi-stage"
    profiles="$(mktemp -d)"
    export LLVM_PROFILE_FILE="$profiles/%p-%m.profraw" LD_LIBRARY_PATH="$stage/lib"
    for fixture in test-local test-phase3-apis test-resume-signal-local test-sigprof test-dyn-cache-local; do
        "$stage/bin/$fixture"
    done
    llvm_bin="$(rustc --print target-libdir)/../bin"
    "$llvm_bin/llvm-profdata" merge --sparse "$profiles"/*.profraw -o "$profiles/local.profdata"
    "$llvm_bin/llvm-cov" export -format=lcov -instr-profile="$profiles/local.profdata" \
        "$stage/lib/libunwind.so.11" >"$CARGO_TARGET_DIR/local.lcov"
)
```

## Native targets

Collect a native baseline with the GNU target and QEMU. For AArch64, run

```bash
(
    set -e
    export CARGO_TARGET_DIR="$(mktemp -d)"
    cargo llvm-cov show-env --target aarch64-unknown-linux-gnu --sh >"$CARGO_TARGET_DIR/coverage.env"
    source "$CARGO_TARGET_DIR/coverage.env"
    ./scripts/verify-aarch64-native.sh
    cargo llvm-cov report --target aarch64-unknown-linux-gnu --show-missing-lines
    cargo llvm-cov report --target aarch64-unknown-linux-gnu --json --summary-only \
        --output-path "$CARGO_TARGET_DIR/coverage.json"
)
```

For the other targets, substitute the Rust target and the matching
`verify-<arch>-native.sh`. The counts come from the C and upstream fixtures
that each verifier runs under QEMU. Their register, mask and stack
assertions also exercise the assembly context capture and resume.

With Rust 1.100.1 and the GNU s390x linker, the instrumented shared libraries
contained counters but lacked the LLVM profile initialization constructor.
For that toolchain, add the following after sourcing the coverage environment.
The object is linked only into the coverage build.

```bash
cat > "$CARGO_TARGET_DIR/profile-init.c" <<'EOF'
extern void __llvm_profile_initialize(void);
__attribute__((constructor))
static void initialize_guest_profile(void) { __llvm_profile_initialize(); }
EOF
"${S390X_CC:-s390x-linux-gnu-gcc}" -fPIC -c "$CARGO_TARGET_DIR/profile-init.c" \
    -o "$CARGO_TARGET_DIR/profile-init.o"
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Clink-arg=$CARGO_TARGET_DIR/profile-init.o"
```

### AArch64

Measured on December 9, 2026.

| Native AArch64 scope | C fixtures |
|---|---:|
| Local C ABI and resume (`mod.rs` and `resume.rs`) | 241 / 279 (86.38%) |
| Address space and cache controls (`address_space.rs`) | 143 / 155 (92.26%) |
| Backtrace entry points (`backtrace.rs`) | 55 / 57 (96.49%) |
| Register-state iteration and application (`reg_state.rs`) | 47 / 53 (88.68%) |
| Procedure metadata and DWARF table helpers (`metadata.rs`) | 233 / 257 (90.66%) |
| Debug-frame discovery and search (`debug_frame.rs`) | 136 / 155 (87.74%) |
| Dynamic registration and lookup (`dynamic.rs`) | 78 / 88 (88.64%) |
| Generic C ABI (`libunwind-cabi-aarch64/src`) | 394 / 473 (83.30%) |
| Native cursor (`reunwind-arch-aarch64/src/local.rs`) | 467 / 534 (87.45%) |
| Leaf stack-pointer recovery (`local/fallback.rs`) | 100 / 115 (86.96%) |
| Signal vector records (`context/linux.rs`) | 57 / 66 (86.36%) |

### RV64 LP64D

Measured on December 9, 2026.

| Native RV64 scope | Rust lines covered by C fixtures |
|---|---:|
| Local C ABI, backtrace and resume (`libunwind-cabi/src/riscv64`) | 220 / 254 |
| Native cursor (`reunwind-arch-riscv/src/local.rs`) | 102 / 114 |
| RV64 generic C ABI and callback cursor (`libunwind-cabi-riscv/src`) | 351 / 412 |
| Shared native generic forwarding (`reunwind-cabi-common/src/native_generic.rs`) | 30 / 58 |

### Armv7 hard-float

Measured on December 9, 2026.

| Native Arm scope | Rust lines covered by C fixtures |
|---|---:|
| Arm core, including EHABI, Linux signal frames, and VFP | 654 / 810 |
| Local metadata (`libunwind-cabi/src/arm/metadata.rs`) | 319 / 395 |
| Local dynamic registration (`libunwind-cabi/src/arm/dynamic.rs`) | 70 / 82 |
| Local backtrace entry points (`libunwind-cabi/src/arm/backtrace.rs`) | 44 / 49 |
| Generic cursor (`reunwind-common-arm/src/remote.rs`, generic library build) | 453 / 544 |

### i386

Measured on December 9, 2026. On December 13, the two native companion verifiers
covered 16 of 17 lines in [the i386 register map](../crates/reunwind-ptrace/src/native/x86.rs),
including both XMM ranges. Only the EFLAGS case was unexecuted.

| Native i386 scope | Rust lines covered by C fixtures |
|---|---:|
| i386 core and Linux signal frames | 213 / 249 |
| Local metadata (`libunwind-cabi/src/x86/metadata.rs`) | 204 / 210 |
| Local context access and resume (`reunwind-common-x86/src/remote/context.rs`) | 51 / 72 |
| Local backtrace entry points (`libunwind-cabi/src/x86/backtrace.rs`) | 35 / 40 |
| Generic cursor (`reunwind-common-x86/src/remote.rs`, generic library build) | 393 / 489 |

### s390x

Measured on December 9, 2026. The suite runs the local and generic C fixtures, the
statically linked caller and 11 upstream runtime tests under QEMU.

| Native s390x scope | Rust lines covered by C fixtures |
|---|---:|
| Core register recovery and Linux signal frames | 200 / 212 |
| Native cursor | 82 / 92 |
| Local C ABI, backtrace and resume | 198 / 233 |
| Generic callback cursor | 234 / 313 |
