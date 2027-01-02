#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Differential test: run tests/c-abi/test_diff_oracle.c against the staged reunwind
# libraries and against a reference libunwind, then compare the two outputs.
#
# Reference selection:
#   REF_LIBUNWIND_SO=<path>  use that library (strict mode unless DIFF_TEST_MODE=legacy)
#   default                  build the pinned vendor/libunwind out of tree with meson
#                            with debug_frame enabled (strict mode)
#   fallback                 without meson and ninja, use an installed libunwind
#                            (legacy mode)
#
# Strict mode requires byte-identical output except for documented deviations in
# docs/deviations.md:
#   elf-symbol-ranking  In system libraries with separate debuginfo, reunwind prefers
#                       STB_GLOBAL/STB_GNU_UNIQUE > STB_WEAK > STB_LOCAL on equal-offset
#                       ties, naming public symbols (e.g. `kill+0xb`) over glibc's
#                       internal STB_LOCAL aliases (`__GI___kill+0xb`) at the same
#                       address and offset. Strict mode accepts that difference only when
#                       two corresponding `lib` lines differ solely by the glibc
#                       `__GI_(__)?` prefix; identical lines stay untouched, and the
#                       frame index, base name, offset, signal flag, and all non-library
#                       frames are still compared byte-for-byte.
#
# Legacy mode is for installed releases older than the pinned submodule. It tolerates
# only behavior that upstream changed after those releases, each tied to its commit:
#   a35ff787 (v1.8.0)  a symbol covers an IP only within its st_size; older releases name
#                      the glibc rt_sigreturn trampoline after the preceding symbol
#                      (e.g. __sigaction+0x50).
#   8eab953b           the rt_sigreturn trampoline is recognized by its instructions and
#                      reported as a signal frame; older releases report sig=0 there.
#   ca855cb4 (v1.8.0)  symbols come from separate debuginfo found by build ID; older
#                      releases name system-library functions by their exported .dynsym
#                      alias (kill instead of __GI___kill).
# Signal flags of all other frames, every frame of the test executable, and the
# strerror, regname and is_fpreg tables are still compared exactly.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
STAGE="$TARGET_DIR/abi-stage"
REF_BUILD="$TARGET_DIR/libunwind-ref-debug-frame"

if [ ! -f "$STAGE/lib/libunwind.so.11" ]; then
    echo "ERROR: $STAGE/lib/libunwind.so.11 not found; run ./scripts/verify-phase0.sh first." >&2
    exit 1
fi

# Build the pinned upstream libunwind outside the submodule so its checkout stays clean.
build_pinned_reference() {
    command -v meson >/dev/null 2>&1 && command -v ninja >/dev/null 2>&1 || return 1
    if [ ! -f "$ROOT/vendor/libunwind/meson.build" ]; then
        echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
        exit 1
    fi
    local log="$TARGET_DIR/libunwind-ref.log"
    if [ ! -f "$REF_BUILD/build.ninja" ]; then
        rm -rf "$REF_BUILD"
        if ! meson setup "$REF_BUILD" "$ROOT/vendor/libunwind" -Ddocumentation=disabled -Ddebug_frame=enabled >"$log" 2>&1; then
            cat "$log" >&2
            echo "ERROR: meson setup of the pinned libunwind failed" >&2
            exit 1
        fi
    fi
    if ! ninja -C "$REF_BUILD" src/libunwind.so.11.0.0 src/libunwind-x86_64.so.11.0.0 >"$log" 2>&1; then
        cat "$log" >&2
        echo "ERROR: building the pinned libunwind failed" >&2
        exit 1
    fi
}

MODE="${DIFF_TEST_MODE:-}"
REF_SO="${REF_LIBUNWIND_SO:-}"
if [ -n "$REF_SO" ]; then
    MODE="${MODE:-strict}"
elif build_pinned_reference; then
    REF_SO="$REF_BUILD/src/libunwind.so.11"
    "$ROOT/scripts/check-symbols.sh" "$REF_SO" "$REF_BUILD/src/libunwind-x86_64.so.11"
    MODE="${MODE:-strict}"
else
    for cand in \
        /lib/x86_64-linux-gnu/libunwind.so.11 \
        /usr/lib64/libunwind.so.11 \
        /lib/x86_64-linux-gnu/libunwind.so.8 \
        /usr/lib/x86_64-linux-gnu/libunwind.so.8 \
        /usr/lib64/libunwind.so.8; do
        if [ -f "$cand" ]; then
            REF_SO="$cand"
            break
        fi
    done
    MODE="${MODE:-legacy}"
fi

if [ -z "$REF_SO" ] || [ ! -f "$REF_SO" ]; then
    echo "SKIP: No reference libunwind found: install meson and ninja, or set REF_LIBUNWIND_SO=/path/to/libunwind.so.N."
    exit 0
fi
case "$MODE" in
    strict | legacy) ;;
    *)
        echo "ERROR: DIFF_TEST_MODE must be strict or legacy, not '$MODE'" >&2
        exit 2
        ;;
esac

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
REF_DIR="$(cd "$(dirname "$REF_SO")" && pwd)"

echo "==> Differential test ($MODE): reunwind vs $REF_SO"
CFLAGS=(-std=c11 -O1 -fno-omit-frame-pointer -fno-optimize-sibling-calls -Wall -Wextra -Werror)
cc "${CFLAGS[@]}" -I"$STAGE/include" "$ROOT/tests/c-abi/test_diff_oracle.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl \
    -o "$WORKDIR/oracle-rust"
cc "${CFLAGS[@]}" -I"$STAGE/include" "$ROOT/tests/c-abi/test_diff_oracle.c" \
    "$REF_SO" -Wl,-rpath,"$REF_DIR" -ldl \
    -o "$WORKDIR/oracle-ref"

# The libraries may share a SONAME; make sure each oracle loads the intended one.
check_loaded() {
    local bin="$1" soname="$2" dir="$3"
    local loaded
    loaded=$(LD_LIBRARY_PATH="$dir" ldd "$bin")
    if ! grep -qF "$soname => $dir/" <<<"$loaded"; then
        echo "ERROR: $bin does not load $soname from $dir" >&2
        echo "$loaded" >&2
        exit 1
    fi
}
REF_SONAME="$(readelf -d "$REF_SO" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')"
check_loaded "$WORKDIR/oracle-rust" libunwind.so.11 "$STAGE/lib"
check_loaded "$WORKDIR/oracle-ref" "$REF_SONAME" "$REF_DIR"

# Run the same x86-64 C probes against both implementations. The probes
# check the documented differences directly, outside the text comparison.
for fixture in test_eh_frame_hdr test_expression_stack test_native_cache test_plt_entry test_overlapping_fdes test_no_frame_header; do
    extra=()
    if [[ $fixture == test_no_frame_header ]]; then extra=(-Wl,--no-eh-frame-hdr); fi
    # The address of an IFUNC is its .iplt stub only in a non-PIE.
    if [[ $fixture == test_plt_entry ]]; then extra=(-fuse-ld=lld -no-pie); fi
    # GNU ld 2.42 does not adjust a PC-relative operand in a CFI expression when it merges
    # CIEs, so the operand no longer points to its symbol.
    if [[ $fixture == test_expression_stack ]]; then extra=(-fuse-ld=lld); fi
    if [[ $fixture == test_overlapping_fdes ]]; then
        extra=(-fuse-ld=lld "$ROOT/tests/c-abi/overlapping_fdes.S")
    fi
    cc "${CFLAGS[@]}" "${extra[@]}" -DUNW_LOCAL_ONLY -pthread -I"$STAGE/include" "$ROOT/tests/c-abi/$fixture.c" \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -o "$WORKDIR/$fixture"
    LD_LIBRARY_PATH="$STAGE/lib" "$WORKDIR/$fixture"
    if [[ $fixture == test_overlapping_fdes ]]; then
        # Keep the live index and record bytes, but hide the section bounds
        # needed to verify an enclosing match (overlapping-fdes).
        objcopy --rename-section .eh_frame=.unnamed "$WORKDIR/$fixture" "$WORKDIR/no-section"
        LD_LIBRARY_PATH="$STAGE/lib" "$WORKDIR/no-section" --no-section
    fi
    if [[ $MODE == strict && $REF_SONAME == libunwind.so.11 ]]; then
        check_loaded "$WORKDIR/$fixture" "$REF_SONAME" "$REF_DIR"
        LD_LIBRARY_PATH="$REF_DIR" "$WORKDIR/$fixture" --pinned
    fi
done

# Use the requested mold for these two non-PIEs only. A marked binary may
# retain an indirect jump if glibc maps the target outside rel32 range.
if [[ -n ${REUNWIND_MOLD:-} ]]; then
    if [[ ! -f $REUNWIND_MOLD || ! -x $REUNWIND_MOLD ]]; then
        echo "ERROR: REUNWIND_MOLD must name a mold executable: $REUNWIND_MOLD" >&2
        exit 1
    fi
    ln -s "$(realpath "$REUNWIND_MOLD")" "$WORKDIR/ld.mold"
    tunables=glibc.cpu.prefer_map_32bit_exec=1:glibc.cpu.plt_rewrite=1
    for kind in indirect rewritten; do
        extra=()
        if [[ $kind == rewritten ]]; then extra=(-Wl,-z,mark-plt); fi
        bin="$WORKDIR/mold-$kind"
        cc "${CFLAGS[@]}" -B"$WORKDIR" -fuse-ld=mold -fno-pie -no-pie \
            -Wl,--fatal-warnings,-z,now,-z,separate-code "${extra[@]}" \
            -DUNW_LOCAL_ONLY -I"$STAGE/include" "$ROOT/tests/c-abi/test_mold_plt.c" \
            -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -o "$bin"
        GLIBC_TUNABLES="$tunables" LD_LIBRARY_PATH="$STAGE/lib" "$bin" "$kind"
        if [[ $MODE == strict && $REF_SONAME == libunwind.so.11 ]]; then
            check_loaded "$bin" "$REF_SONAME" "$REF_DIR"
            GLIBC_TUNABLES="$tunables" LD_LIBRARY_PATH="$REF_DIR" "$bin" "$kind" --pinned
        fi
    done
else
    echo "SKIP: live mold PLT checks (REUNWIND_MOLD unset)"
fi

LD_LIBRARY_PATH="$STAGE/lib" "$WORKDIR/oracle-rust" >"$WORKDIR/out-rust.txt"
LD_LIBRARY_PATH="$REF_DIR" "$WORKDIR/oracle-ref" >"$WORKDIR/out-ref.txt"

if [ "$MODE" = legacy ]; then
    # See the header comment for the upstream commits behind each rewrite.
    normalize_legacy() {
        awk '
            /^=== / { after_handler = 0 }
            /^  #[0-9]+ / {
                if (after_handler) {
                    # The rt_sigreturn trampoline (a35ff787, 8eab953b).
                    sub(/ [^ ]+ sig=[01] lib$/, " <trampoline> lib")
                    after_handler = 0
                } else if (/ lib$/) {
                    # System-library symbol names (ca855cb4).
                    sub(/ [^ ]+ sig=/, " <lib> sig=")
                }
                if ($2 ~ /^sig_handler\+/) after_handler = 1
            }
            { print }
        ' "$1"
    }
    normalize_legacy "$WORKDIR/out-ref.txt" >"$WORKDIR/cmp-ref.txt"
    normalize_legacy "$WORKDIR/out-rust.txt" >"$WORKDIR/cmp-rust.txt"
else
    # elf-symbol-ranking: accept a glibc internal STB_LOCAL `__GI_` / `__GI___`
    # alias prefix on a reference `lib` frame only when stripping it makes that
    # line identical to the corresponding reunwind line. Identical lines stay
    # untouched so equal `__GI_*` names do not become false mismatches.
    awk '
        FNR == NR { rust[FNR] = $0; next }
        {
            line = $0
            if (line != rust[FNR] &&
                line ~ /^  #[0-9]+ __GI_(__)?[^ ]+\+0x[0-9a-f]+ sig=[01] lib$/) {
                candidate = line
                sub(/ __GI_(__)?/, " ", candidate)
                if (candidate == rust[FNR]) {
                    line = candidate
                }
            }
            print line
        }
    ' "$WORKDIR/out-rust.txt" "$WORKDIR/out-ref.txt" >"$WORKDIR/cmp-ref.txt"
    cp "$WORKDIR/out-rust.txt" "$WORKDIR/cmp-rust.txt"
fi

if diff -u "$WORKDIR/cmp-ref.txt" "$WORKDIR/cmp-rust.txt"; then
    echo "PASS: reunwind output matches $REF_SO ($MODE)"
else
    echo "FAIL: differential output mismatch between $REF_SO and reunwind ($MODE)" >&2
    exit 1
fi
