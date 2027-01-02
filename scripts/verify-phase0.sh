#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
UPSTREAM="$ROOT/vendor/libunwind"
UPSTREAM_TESTS="$UPSTREAM/tests"
ABI_BASELINE="$UPSTREAM/src/abi/x86_64/linux-gnu"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
PROFILE="${REUNWIND_PROFILE:-debug}"
if [ "$PROFILE" = "release" ]; then
    CARGO_PROFILE_ARGS=(--release)
else
    CARGO_PROFILE_ARGS=()
fi

if [[ $# == 0 ]]; then
    echo "==> 1. Format, lint, and deviation docs checks"
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    "$ROOT/scripts/list-deviations.sh" --check
    # The RISC-V psABI renumbers sections between editions (vendor/README.md).
    find crates tools tests/c-abi -type f \( -name '*.rs' -o -name '*.[ch]' \) -exec awk '
        /RISC-V (ELF )?psABI (v[0-9.]+ )?§/ ||
        (FILENAME ~ /riscv/ && /(^|[/*(] *|LP64D )psABI (v[0-9.]+ )?[(]?§/) {
            print FILENAME ":" FNR ": cite the RISC-V psABI section by name: " $0
            bad = 1
        }
        END { exit bad }
    ' {} +

    echo "==> 2. Rust unit tests"
    cargo test --workspace

    echo "==> 3. Build C ABI shared & static libraries (profile=$PROFILE, target_dir=$TARGET_DIR)"
    cargo build --workspace "${CARGO_PROFILE_ARGS[@]}"
    STAGE="$TARGET_DIR/abi-stage"
elif [[ $# == 1 && $1 == --smoke ]]; then
    echo "==> Build the x86-64 C ABI libraries for the smoke test"
    cargo build --locked -p libunwind-cabi -p libunwind-cabi-x86_64 "${CARGO_PROFILE_ARGS[@]}"
    STAGE="$TARGET_DIR/abi-smoke"
else
    echo "Usage: $0 [--smoke]" >&2
    exit 2
fi

rm -rf "$STAGE"
mkdir -p "$STAGE/lib/pkgconfig" "$STAGE/include" "$STAGE/bin"

"$ROOT/scripts/stage-headers.sh" "$STAGE/include"
diff -ru --exclude=.reunwind-headers "$ROOT/crates/libunwind-cabi/include" "$STAGE/include"
# Upstream tests include "compiler.h" and "unw_test.h" besides the public headers;
# expose only those files rather than upstream's private include directory.
UPSTREAM_TEST_INCLUDE="$STAGE/upstream-test-include"
mkdir -p "$UPSTREAM_TEST_INCLUDE"
cp "$UPSTREAM/include/compiler.h" "$UPSTREAM_TESTS/unw_test.h" "$UPSTREAM_TEST_INCLUDE/"
sed -e "s|@PREFIX@|$STAGE|g" "$ROOT/pkgconfig/libunwind.pc.in" >"$STAGE/lib/pkgconfig/libunwind.pc"
sed -e "s|@PREFIX@|$STAGE|g" -e "s|@ARCH@|x86_64|g" \
    "$ROOT/pkgconfig/libunwind-generic.pc.in" >"$STAGE/lib/pkgconfig/libunwind-generic.pc"

cp "$TARGET_DIR/$PROFILE/libunwind.so" "$STAGE/lib/libunwind.so.11.0.0"
ln -s libunwind.so.11.0.0 "$STAGE/lib/libunwind.so.11"
ln -s libunwind.so.11 "$STAGE/lib/libunwind.so"
cp "$TARGET_DIR/$PROFILE/libunwind.a" "$STAGE/lib/libunwind.a"

cp "$TARGET_DIR/$PROFILE/libunwind_x86_64.so" "$STAGE/lib/libunwind-x86_64.so.11.0.0"
ln -s libunwind-x86_64.so.11.0.0 "$STAGE/lib/libunwind-x86_64.so.11"
ln -s libunwind-x86_64.so.11 "$STAGE/lib/libunwind-x86_64.so"
cp "$TARGET_DIR/$PROFILE/libunwind_x86_64.a" "$STAGE/lib/libunwind-x86_64.a"

echo "==> 4. SONAME, DT_NEEDED, and dynamic symbol namespace check"
"$ROOT/scripts/check-symbols.sh" \
    "$STAGE/lib/libunwind.so.11" \
    "$STAGE/lib/libunwind-x86_64.so.11"

if ! readelf -d "$STAGE/lib/libunwind-x86_64.so.11" | grep -q 'Shared library: \[libunwind.so.11\]'; then
    echo "ERROR: libunwind-x86_64.so.11 is missing DT_NEEDED libunwind.so.11" >&2
    exit 1
fi
echo "OK: libunwind-x86_64.so.11 records DT_NEEDED libunwind.so.11"

echo "==> 5. Clean-room C ABI compile, layout, and link tests (shared & static)"
export LD_LIBRARY_PATH="$STAGE/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -DUNW_LOCAL_ONLY \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_layout_and_symbols.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -ldl -o "$STAGE/bin/test-local"
"$STAGE/bin/test-local"

cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-pie -no-pie -DUNW_LOCAL_ONLY \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_layout_and_symbols.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -ldl -o "$STAGE/bin/test-local-nopie"
"$STAGE/bin/test-local-nopie"

cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_layout_and_symbols.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 \
    -o "$STAGE/bin/test-generic"
"$STAGE/bin/test-generic"

cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -DUNW_LOCAL_ONLY \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_layout_and_symbols.c" \
    "$STAGE/lib/libunwind.a" \
    -Wl,--export-dynamic-symbol=unw_backtrace2 -ldl -o "$STAGE/bin/test-local-static"
"$STAGE/bin/test-local-static"

cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_layout_and_symbols.c" \
    "$STAGE/lib/libunwind-x86_64.a" \
    -o "$STAGE/bin/test-generic-static"
"$STAGE/bin/test-generic-static"

cc -std=c11 -Wall -Wextra -Werror \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_perf_probe.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 \
    -o "$STAGE/bin/test-perf-probe"
"$STAGE/bin/test-perf-probe"

cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -rdynamic -pthread \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_remote_unwind.c" \
    "$UPSTREAM_TESTS/x64-test-dwarf-expressions.S" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -ldl \
    -o "$STAGE/bin/test-remote-unwind"
LD_LIBRARY_PATH="$STAGE/lib" "$STAGE/bin/test-remote-unwind"

cc -std=c11 -O2 -Wall -Wextra -Werror -I"$STAGE/include" tests/c-abi/test_damaged_image.c \
    -L"$STAGE/lib" -Wl,-rpath-link,"$STAGE/lib" -lunwind-x86_64 \
    -o "$STAGE/bin/test-damaged-image"
LD_LIBRARY_PATH="$STAGE/lib" "$STAGE/bin/test-damaged-image"

cc -std=c11 -O2 -Wall -Wextra -Werror -I"$STAGE/include" tests/c-abi/test_odd_states.c \
    -L"$STAGE/lib" -lunwind -o "$STAGE/bin/test-odd-states"
LD_LIBRARY_PATH="$STAGE/lib" "$STAGE/bin/test-odd-states"

if [[ $PROFILE != release ]]; then
    echo "==> Debug-only cursor overlap misuse check"
    cc -std=c11 -O0 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -I"$STAGE/include" tests/c-abi/test_cursor_overlap.c \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -pthread \
        -o "$STAGE/bin/test-cursor-overlap"
    LD_LIBRARY_PATH="$STAGE/lib" timeout 120 "$STAGE/bin/test-cursor-overlap"
fi

# Co-linking BOTH static archives together (generic + local) must succeed without duplicates.
cc -std=c11 -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-init-remote.c" \
    "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" \
    -o "$STAGE/bin/upstream-test-init-remote-static"
"$STAGE/bin/upstream-test-init-remote-static"
echo "PASS: upstream test-init-remote (static libunwind-x86_64.a + libunwind.a)"

cc -std=c11 -Wall -Wextra -Werror -DUNW_LOCAL_ONLY -I"$STAGE/include" \
    tests/c-abi/test_eh_frame_hdr.c -L"$STAGE/lib" -lunwind -o "$STAGE/bin/test-eh-frame-hdr"
"$STAGE/bin/test-eh-frame-hdr"

cc -std=c11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -fasynchronous-unwind-tables \
    -I"$STAGE/include" tests/c-abi/test_local_stack.c "$STAGE/lib/libunwind.a" \
    -o "$STAGE/bin/test-local-stack"
"$STAGE/bin/test-local-stack" "$PROFILE"

cc -std=c11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
    -Wl,--export-dynamic-symbol=sigprof_active -I"$STAGE/include" \
    tests/c-abi/test_sigprof.c -L"$STAGE/lib" -lunwind -ldl -pthread -o "$STAGE/bin/test-sigprof"
cc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC tests/c-abi/sigprof_allocator.c \
    -o "$STAGE/lib/sigprof-allocator.so"
cc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC -fomit-frame-pointer \
    -fasynchronous-unwind-tables -fno-optimize-sibling-calls -Wl,--eh-frame-hdr \
    tests/c-abi/unlinked.c -o "$STAGE/lib/unlinked.so"
"$STAGE/bin/test-sigprof" "$STAGE/lib/unlinked.so"
(
    export LD_BIND_NOW=1 LD_PRELOAD="$STAGE/lib/sigprof-allocator.so"
    status=0
    "$STAGE/bin/test-sigprof" --check-allocator || status=$?
    if [[ $status != 14 ]]; then
        echo "ERROR: SIGPROF allocator check returned $status (expected 14)" >&2
        exit 1
    fi
    "$STAGE/bin/test-sigprof"
)

if [[ ${1:-} == --smoke ]]; then
    echo "==> x86-64 C ABI smoke test passed."
    exit 0
fi

cp "$TARGET_DIR/$PROFILE/libunwind_coredump.so" "$STAGE/lib/libunwind-coredump.so.0"
ln -s libunwind-coredump.so.0 "$STAGE/lib/libunwind-coredump.so"
cp "$TARGET_DIR/$PROFILE/libunwind_coredump.a" "$STAGE/lib/libunwind-coredump.a"
sed "s|@PREFIX@|$STAGE|g" pkgconfig/libunwind-coredump.pc.in >"$STAGE/lib/pkgconfig/libunwind-coredump.pc"
"$ROOT/scripts/check-symbols.sh" --coredump "$STAGE/lib/libunwind-coredump.so.0"
if command -v abidw >/dev/null; then
    "$ROOT/scripts/check-native-abi.sh" "$ABI_BASELINE/libunwind-coredump.abi" \
        "$STAGE/lib/libunwind-coredump.so.0" "$STAGE/libunwind-coredump.abi"
else
    echo "SKIP: x86-64 coredump ABI XML comparison (abidw unavailable)"
fi
if command -v gdb >/dev/null; then
    "$ROOT/scripts/verify-coredump.sh"
else
    echo "SKIP: x86-64 core walks (GDB unavailable)"
fi
cp "$TARGET_DIR/$PROFILE/libunwind_ptrace.so" "$STAGE/lib/libunwind-ptrace.so.0.0.0"
ln -s libunwind-ptrace.so.0.0.0 "$STAGE/lib/libunwind-ptrace.so.0"
ln -s libunwind-ptrace.so.0 "$STAGE/lib/libunwind-ptrace.so"
cp "$TARGET_DIR/$PROFILE/libunwind_ptrace.a" "$STAGE/lib/libunwind-ptrace.a"
sed "s|@PREFIX@|$STAGE|g" pkgconfig/libunwind-ptrace.pc.in >"$STAGE/lib/pkgconfig/libunwind-ptrace.pc"
"$ROOT/scripts/check-symbols.sh" --ptrace "$STAGE/lib/libunwind-ptrace.so.0"
for needed in libunwind.so.11 libunwind-x86_64.so.11; do
    readelf -d "$STAGE/lib/libunwind-ptrace.so.0" | grep -F "Shared library: [$needed]"
done
read -ra ptrace_flags <<<"$(PKG_CONFIG_LIBDIR="$STAGE/lib/pkgconfig" pkg-config --cflags --libs libunwind-ptrace)"
ptrace_sources=(tests/c-abi/test_ptrace.c tests/c-abi/x86_64_ptrace_accessors.c tests/c-abi/x86_64_ptrace_frames.S)
for mode in shared debug-frame debuglink static; do
    flags=("${ptrace_flags[@]}")
    if [[ $mode == debug-frame ]]; then flags+=(-DPTRACE_DEBUG_FRAME); fi
    if [[ $mode == debuglink ]]; then flags+=(-DPTRACE_TEST_DEBUGLINK); fi
    if [[ $mode == static ]]; then
        flags=(-I"$STAGE/include" "$STAGE/lib/libunwind-ptrace.a" "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a")
    fi
    cc -std=c11 -O2 -Wall -Wextra -Werror -DPTRACE_BACKEND_TEST "${ptrace_sources[@]}" \
        "${flags[@]}" -o "$STAGE/bin/ptrace-$mode"
    fixture_env=()
    if [[ $mode == debuglink ]]; then
        objcopy --only-keep-debug "$STAGE/bin/ptrace-$mode" "$STAGE/bin/ptrace.debug"
        objcopy --strip-all --add-gnu-debuglink="$STAGE/bin/ptrace.debug" "$STAGE/bin/ptrace-$mode"
        fixture_env=(PTRACE_TEST_DEBUG_FILE="$STAGE/bin/ptrace.debug")
    fi
    env -u PTRACE_TEST_DEBUG_FILE "${fixture_env[@]}" timeout "${PTRACE_TIMEOUT:-120}" "$STAGE/bin/ptrace-$mode"
done
extended=tests/c-abi/test_x86_64_extended.c
cc -std=c11 -O2 -Wall -Wextra -Werror "$extended" -I"$STAGE/include" -L"$STAGE/lib" -lunwind-coredump \
    -lunwind-ptrace -lunwind-x86_64 -lunwind -o "$STAGE/bin/test-extended"
cc -std=c11 -O2 -Wall -Wextra -Werror "$extended" -I"$STAGE/include" "$STAGE/lib/libunwind-coredump.a" \
    "$STAGE/lib/libunwind-ptrace.a" "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" \
    -o "$STAGE/bin/test-extended-static"
extended_dir=$(mktemp -d "$STAGE/extended.XXXXXX")
(
    cd "$extended_dir"
    "$STAGE/bin/test-extended"
    "$STAGE/bin/test-extended-static"
    if [[ -n ${REF_COREDUMP_LIBDIR:-} && -n ${REF_PTRACE_LIBDIR:-} ]]; then
        LD_LIBRARY_PATH="$REF_COREDUMP_LIBDIR:$REF_PTRACE_LIBDIR" "$STAGE/bin/test-extended" --reference
    else
        echo "SKIP: pinned walks through opmask and APX registers (REF_COREDUMP_LIBDIR or REF_PTRACE_LIBDIR unset)"
    fi
)
rmdir "$extended_dir"
if [[ -n ${REF_PTRACE_LIBDIR:-} ]]; then
    for so in libunwind-ptrace.so.0 libunwind-x86_64.so.11 libunwind.so.11; do
        test -f "$REF_PTRACE_LIBDIR/$so" || {
            echo "Missing pinned library $so" >&2
            exit 1
        }
    done
    cc -std=c11 -O2 tests/c-abi/test_ptrace.c tests/c-abi/x86_64_ptrace_frames.S \
        "${ptrace_flags[@]}" -o "$STAGE/bin/ptrace-diff"
    timeout "${PTRACE_TIMEOUT:-120}" "$STAGE/bin/ptrace-diff" >"$STAGE/ptrace-rust.txt"
    LD_LIBRARY_PATH="$REF_PTRACE_LIBDIR" timeout "${PTRACE_TIMEOUT:-120}" "$STAGE/bin/ptrace-diff" >"$STAGE/ptrace-reference.txt"
    diff -u "$STAGE/ptrace-reference.txt" "$STAGE/ptrace-rust.txt"
    mkdir -p "$STAGE/ptrace-mixed"
    ln -s "$STAGE/lib/libunwind-ptrace.so.0" "$STAGE/ptrace-mixed/"
    LD_LIBRARY_PATH="$STAGE/ptrace-mixed:$REF_PTRACE_LIBDIR" timeout "${PTRACE_TIMEOUT:-120}" "$STAGE/bin/ptrace-diff" \
        >"$STAGE/ptrace-mixed.txt"
    diff -u "$STAGE/ptrace-reference.txt" "$STAGE/ptrace-mixed.txt"
else
    echo "SKIP: pinned ptrace comparison (REF_PTRACE_LIBDIR unset)"
fi
if command -v abidw >/dev/null; then
    "$ROOT/scripts/check-native-abi.sh" "$ABI_BASELINE/libunwind-ptrace.abi" \
        "$STAGE/lib/libunwind-ptrace.so.0" "$STAGE/libunwind-ptrace.abi"
else
    echo "SKIP: x86-64 ptrace ABI XML comparison (abidw unavailable)"
fi

cp "$TARGET_DIR/$PROFILE/libunwind_setjmp.so" "$STAGE/lib/libunwind-setjmp.so.0.0.0"
ln -s libunwind-setjmp.so.0.0.0 "$STAGE/lib/libunwind-setjmp.so.0"
ln -s libunwind-setjmp.so.0 "$STAGE/lib/libunwind-setjmp.so"
cp "$TARGET_DIR/$PROFILE/libunwind_setjmp.a" "$STAGE/lib/libunwind-setjmp.a"
sed "s|@PREFIX@|$STAGE|g" pkgconfig/libunwind-setjmp.pc.in >"$STAGE/lib/pkgconfig/libunwind-setjmp.pc"
expected_pc_version="$(sed -n "s/^[[:space:]]*version:[[:space:]]*'\([^']*\)'.*/\1/p" "$UPSTREAM/meson.build" | head -n1)"
test -n "$expected_pc_version"
for pkg in libunwind libunwind-generic libunwind-coredump libunwind-ptrace libunwind-setjmp; do
    actual_pc_version="$(PKG_CONFIG_LIBDIR="$STAGE/lib/pkgconfig" pkg-config --modversion "$pkg")"
    if [ "$actual_pc_version" != "$expected_pc_version" ]; then
        echo "ERROR: $pkg pkg-config version mismatch: expected '$expected_pc_version', got '$actual_pc_version'" >&2
        exit 1
    fi
    PKG_CONFIG_LIBDIR="$STAGE/lib/pkgconfig" pkg-config --atleast-version=1.11 "$pkg"
done
"$ROOT/scripts/check-symbols.sh" --setjmp-x86_64 "$STAGE/lib/libunwind-setjmp.so.0"
if command -v abidw >/dev/null; then
    "$ROOT/scripts/check-native-abi.sh" "$ABI_BASELINE/libunwind-setjmp.abi" \
        "$STAGE/lib/libunwind-setjmp.so.0" "$STAGE/libunwind-setjmp.abi"
else
    echo "SKIP: x86-64 setjmp ABI XML comparison (abidw unavailable)"
fi
read -ra setjmp_flags <<<"$(PKG_CONFIG_LIBDIR="$STAGE/lib/pkgconfig" pkg-config --cflags --libs libunwind-setjmp)"
cc -std=c11 -O2 -Wall -Wextra -Werror tests/c-abi/test_setjmp.c -Wl,--no-as-needed \
    "${setjmp_flags[@]}" -pthread -o "$STAGE/bin/test-setjmp"
"$STAGE/bin/test-setjmp"

cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-omit-frame-pointer \
    -DUNW_LOCAL_ONLY -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_phase3_apis.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl -lpthread \
    -o "$STAGE/bin/test-phase3-apis"
"$STAGE/bin/test-phase3-apis"

cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -DUNW_LOCAL_ONLY \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_resume_signal.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/test-resume-signal-local"
"$STAGE/bin/test-resume-signal-local"

cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_resume_signal.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/test-resume-signal-generic"
"$STAGE/bin/test-resume-signal-generic"

cc -std=c11 -O2 -fomit-frame-pointer -g -Wall -Wextra -Werror -fno-optimize-sibling-calls \
    -DUNW_LOCAL_ONLY -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_resume_signal.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/test-resume-signal-local-opt"
"$STAGE/bin/test-resume-signal-local-opt"

cc -std=c11 -O2 -fomit-frame-pointer -g -Wall -Wextra -Werror -fno-optimize-sibling-calls \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_resume_signal.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/test-resume-signal-generic-opt"
"$STAGE/bin/test-resume-signal-generic-opt"

for variant in local generic; do
    flags=(-DUNW_LOCAL_ONLY) libs=(-lunwind)
    if [[ "$variant" == generic ]]; then flags=() libs=(-lunwind-x86_64 -lunwind); fi
    cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls "${flags[@]}" \
        -I"$STAGE/include" "$ROOT/tests/c-abi/test_cancel.c" \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" "${libs[@]}" -pthread -o "$STAGE/bin/test-cancel-$variant"
    "$STAGE/bin/test-cancel-$variant"
done

if command -v objcopy >/dev/null 2>&1; then
    mkdir -p "$STAGE/bin/.debug"
    cp "$STAGE/bin/test-phase3-apis" "$STAGE/bin/test-phase3-apis-stripped"
    objcopy --only-keep-debug "$STAGE/bin/test-phase3-apis-stripped" \
        "$STAGE/bin/.debug/test-phase3-apis-stripped.debug"
    objcopy --strip-all "$STAGE/bin/test-phase3-apis-stripped"
    objcopy --add-gnu-debuglink="$STAGE/bin/.debug/test-phase3-apis-stripped.debug" \
        "$STAGE/bin/test-phase3-apis-stripped"
    "$STAGE/bin/test-phase3-apis-stripped"
    echo "PASS: .gnu_debuglink separate debuginfo symbol resolution (stripped binary)"
fi

source "$ROOT/scripts/build-name-fixtures.sh"
build_name_fixtures "$STAGE/bin" "$ROOT/tests/c-abi/test_name_lookup.c"
NAME_LOOKUP_CFLAGS=(-std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -pthread -I"$STAGE/include")
cc "${NAME_LOOKUP_CFLAGS[@]}" -DUNW_LOCAL_ONLY "$ROOT/tests/c-abi/test_name_lookup.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl \
    -o "$STAGE/bin/test-name-lookup-local"
"$STAGE/bin/test-name-lookup-local" "${NAME_FIXTURES[@]}"
cc "${NAME_LOOKUP_CFLAGS[@]}" "$ROOT/tests/c-abi/test_name_lookup.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind -ldl \
    -o "$STAGE/bin/test-name-lookup-generic"
"$STAGE/bin/test-name-lookup-generic" "${NAME_FIXTURES[@]}"
# Detect early cancellation and generic lookups bypassing the local registry.
for api in local generic; do
    flags=(-DUNW_LOCAL_ONLY)
    if [[ $api == generic ]]; then flags=(-lunwind-x86_64); fi
    cc "${NAME_LOOKUP_CFLAGS[@]}" -O2 -pthread -Wl,--export-dynamic-symbol=process_vm_readv \
        tests/c-abi/test_jit_cancel.c -L"$STAGE/lib" "${flags[@]}" -lunwind \
        -o "$STAGE/bin/test-jit-cancel-$api"
    LD_LIBRARY_PATH="$STAGE/lib" "$STAGE/bin/test-jit-cancel-$api"
done

# Neither weak _ULx86_64 name lookup dependency is present in this link.
cc "${NAME_LOOKUP_CFLAGS[@]}" -pthread -Wl,--export-dynamic-symbol=process_vm_readv \
    tests/c-abi/test_jit_standalone.c \
    "$STAGE/lib/libunwind-x86_64.a" -o "$STAGE/bin/test-jit-standalone"
"$STAGE/bin/test-jit-standalone"

# The standalone fixture supplies its own registration list. Run it as a
# shared link too: the Rust generic library then walks that external
# version-0 list both on its matched local library and on libunwind's
# local library, where completed registrations remain visible at either
# generation parity. (The full name-lookup fixture is not run mixed: it
# probes an unterminated JIT name at a guard page, which libunwind's
# local name lookup faults on by design of its intern_string copy.)
cc "${NAME_LOOKUP_CFLAGS[@]}" -pthread -Wl,--export-dynamic-symbol=process_vm_readv \
    tests/c-abi/test_jit_standalone.c \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -Wl,--no-as-needed -lunwind \
    -o "$STAGE/bin/test-jit-standalone-shared"
"$STAGE/bin/test-jit-standalone-shared"
if [[ -n ${REF_PTRACE_LIBDIR:-} ]]; then
    mkdir -p "$STAGE/jit-mixed"
    ln -sfn "$STAGE/lib/libunwind-x86_64.so.11" "$STAGE/jit-mixed/libunwind-x86_64.so.11"
    ln -sfn "$REF_PTRACE_LIBDIR/libunwind.so.11" "$STAGE/jit-mixed/libunwind.so.11"
    LD_LIBRARY_PATH="$STAGE/jit-mixed" "$STAGE/bin/test-jit-standalone-shared" --pinned-local
else
    echo "SKIP: mixed x86-64 JIT and foreign cursor checks (REF_PTRACE_LIBDIR unset)"
fi
scripts/verify-mixed-flush.sh x86_64 "$STAGE" "${REF_PTRACE_LIBDIR:-}"

if [[ $PROFILE == release ]]; then
    # Exercise the benchmark runner without imposing a timing threshold.
    "$ROOT/scripts/bench-jit-name.py" --stage "$STAGE"
fi

# Both static archives, in either order, share one dynamic registration list.
cc "${NAME_LOOKUP_CFLAGS[@]}" "$ROOT/tests/c-abi/test_name_lookup.c" \
    "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" -ldl \
    -o "$STAGE/bin/test-name-lookup-generic-static"
"$STAGE/bin/test-name-lookup-generic-static" "${NAME_FIXTURES[@]}"
cc "${NAME_LOOKUP_CFLAGS[@]}" "$ROOT/tests/c-abi/test_name_lookup.c" \
    "$STAGE/lib/libunwind.a" "$STAGE/lib/libunwind-x86_64.a" -ldl \
    -o "$STAGE/bin/test-name-lookup-generic-static-rev"
"$STAGE/bin/test-name-lookup-generic-static-rev" "${NAME_FIXTURES[@]}"

# Separate debuginfo in the global directory, populated by binding a fake tree over
# /usr/lib/debug in a mount namespace (deviations debuglink-global-dir and
# build-id-debug-file-match).
if [ -d /usr/lib/debug ] && unshare -rm true 2>/dev/null; then
    DD="$(realpath "$STAGE/bin")/debug-dirs"
    rm -rf "$DD"
    mkdir -p "$DD/src" "$DD/global" "$DD/build-id" "$DD/stale/.debug"
    cc -std=c11 -g -Wall -Wextra -Werror -DUNW_LOCAL_ONLY -I"$STAGE/include" "$ROOT/tests/c-abi/test_debug_dirs.c" \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl -o "$STAGE/bin/test-debug-dirs"
    cc -std=c11 -Wall -Wextra -Werror -shared -fPIC -Wl,--build-id -DRU_LONGPATH_PROBE_LIB \
        "$ROOT/tests/c-abi/test_name_lookup.c" -o "$DD/src/libru-dd.so"
    # Another build: the same code with the local function renamed, so another build ID.
    cc -std=c11 -Wall -Wextra -Werror -shared -fPIC -Wl,--build-id -DRU_LONGPATH_PROBE_LIB \
        -Dru_longpath_local=ru_stale_local "$ROOT/tests/c-abi/test_name_lookup.c" \
        -o "$DD/src/libru-dd-stale.so"
    build_id_file() { readelf -n "$1" | awk '/Build ID:/ { print substr($3, 1, 2) "/" substr($3, 3) ".debug" }'; }
    BID="$(build_id_file "$DD/src/libru-dd.so")"
    LOCAL_ADDR="$(nm "$DD/src/libru-dd.so" | awk '$3 == "ru_longpath_local" { print $1 }')"
    if [ -z "$BID" ] || [ "$BID" = "$(build_id_file "$DD/src/libru-dd-stale.so")" ] ||
        [ -z "$LOCAL_ADDR" ] ||
        [ "$LOCAL_ADDR" != "$(nm "$DD/src/libru-dd-stale.so" | awk '$3 == "ru_stale_local" { print $1 }')" ]; then
        echo "FAIL: the stale build must differ only in its build ID and local function name" >&2
        exit 1
    fi
    objcopy --only-keep-debug "$DD/src/libru-dd.so" "$DD/src/libru-dd.debug"
    objcopy --only-keep-debug "$DD/src/libru-dd-stale.so" "$DD/src/libru-dd-stale.debug"
    # Each case gets its own image directory and fake /usr/lib/debug.
    objcopy --strip-all "$DD/src/libru-dd.so" "$DD/build-id/libru-dd.so"
    mkdir -p "$DD/build-id/root/.build-id/${BID%/*}"
    cp "$DD/src/libru-dd.debug" "$DD/build-id/root/.build-id/$BID"
    objcopy --strip-all --add-gnu-debuglink="$DD/src/libru-dd.debug" "$DD/src/libru-dd.so" \
        "$DD/global/libru-dd.so"
    mkdir -p "$DD/global/root$DD/global"
    cp "$DD/src/libru-dd.debug" "$DD/global/root$DD/global/"
    objcopy --strip-all --add-gnu-debuglink="$DD/src/libru-dd.debug" "$DD/src/libru-dd.so" \
        "$DD/stale/libru-dd.so"
    cp "$DD/src/libru-dd.debug" "$DD/stale/.debug/"
    mkdir -p "$DD/stale/root/.build-id/${BID%/*}"
    cp "$DD/src/libru-dd-stale.debug" "$DD/stale/root/.build-id/$BID"
    cp -a "$DD/stale" "$DD/missing"
    objcopy --remove-section=.note.gnu.build-id "$DD/src/libru-dd-stale.debug" \
        "$DD/missing/root/.build-id/$BID"
    # Like GDB, resolve the build ID when both files declare two-byte note
    # alignment. The stripped DSO has no debuglink to fall back on.
    mkdir -p "$DD/unaligned/root/.build-id/${BID%/*}"
    objcopy --strip-all --set-section-alignment .note.gnu.build-id=2 \
        "$DD/src/libru-dd.so" "$DD/unaligned/libru-dd.so"
    objcopy --set-section-alignment .note.gnu.build-id=2 \
        "$DD/src/libru-dd.debug" "$DD/unaligned/root/.build-id/$BID"
    for case in build-id global stale missing unaligned; do
        # Expand positional arguments inside the mount namespace.
        # shellcheck disable=SC2016
        unshare -rm sh -c 'mount --bind "$1" /usr/lib/debug && exec "$2" "$3" ru_longpath_local' \
            sh "$DD/$case/root" "$STAGE/bin/test-debug-dirs" "$DD/$case/libru-dd.so"
    done
    cc -std=c11 -g -Wall -Wextra -Werror -DDELETED_REMOTE -I"$STAGE/include" \
        tests/c-abi/test_debug_dirs.c -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
        -lunwind-ptrace -lunwind-x86_64 -lunwind -ldl -o "$STAGE/bin/test-deleted"
    for id in sha1 0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef bad-bias combined; do
        want=ru_longpath_local
        layout=separate-code
        if [[ $id == bad-bias ]]; then
            id=sha1
            want=--missing
        fi
        if [[ $id == combined ]]; then
            id=sha1
            layout=noseparate-code
        fi
        cc -std=c11 -shared -fPIC -Wl,--build-id="$id",-z,"$layout" -DRU_LONGPATH_PROBE_LIB \
            tests/c-abi/test_name_lookup.c -o "$DD/deleted.so"
        key="$(build_id_file "$DD/deleted.so")"
        mkdir -p "$DD/build-id/root/.build-id/${key%/*}"
        objcopy --only-keep-debug "$DD/deleted.so" "$DD/build-id/root/.build-id/$key"
        if [[ $want == --missing ]]; then
            # System V gABI Ch. 5. Keep the ID but move the executable
            # PT_LOAD so the queried PC cannot lie in the stated segment.
            python3 - "$DD/build-id/root/.build-id/$key" <<'PYTHON'
import struct
import sys
from pathlib import Path
file = Path(sys.argv[1])
data = bytearray(file.read_bytes())
offset, = struct.unpack_from('<Q', data, 32)
size, count = struct.unpack_from('<HH', data, 54)
for ph in range(offset, offset + size * count, size):
    kind, flags = struct.unpack_from('<II', data, ph)
    if kind == 1 and flags & 1:
        struct.pack_into('<Q', data, ph + 16, 1 << 40)
file.write_bytes(data)
PYTHON
        fi
        objcopy --strip-all "$DD/deleted.so"
        # shellcheck disable=SC2016
        unshare -rm sh -c 'mount --bind "$1" /usr/lib/debug && exec "$2" "$3" "$4" "$5"' \
            sh "$DD/build-id/root" "$STAGE/bin/test-deleted" "$DD/deleted.so" "$want" "$layout"
    done
    echo "PASS: separate debuginfo in /usr/lib/debug (build ID, <dir>/<link>, stale and missing build IDs)"
else
    echo "SKIP: separate debuginfo in /usr/lib/debug (needs /usr/lib/debug and unshare -rm)"
fi

# Dynamic registration takes effect without unw_flush_cache (dyn-registration-flushes-cache).
DYN_CACHE_CFLAGS=(-std=c11 -pthread -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-omit-frame-pointer
    -I"$STAGE/include")
cc "${DYN_CACHE_CFLAGS[@]}" -DUNW_LOCAL_ONLY "$ROOT/tests/c-abi/test_dyn_cache.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -o "$STAGE/bin/test-dyn-cache-local"
"$STAGE/bin/test-dyn-cache-local"
cc "${DYN_CACHE_CFLAGS[@]}" "$ROOT/tests/c-abi/test_dyn_cache.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind -o "$STAGE/bin/test-dyn-cache-generic"
"$STAGE/bin/test-dyn-cache-generic"
cc "${DYN_CACHE_CFLAGS[@]}" "$ROOT/tests/c-abi/test_dyn_cache.c" \
    "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" -o "$STAGE/bin/test-dyn-cache-generic-static"
"$STAGE/bin/test-dyn-cache-generic-static"

# The fixture uses local ELF helpers and a generic remote cursor
# with a custom .debug_frame provider.
cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-omit-frame-pointer \
    -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_debug_frame.c" \
    "$ROOT/tests/c-abi/debug_frame_fixture.S" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/test-debug-frame"
"$STAGE/bin/test-debug-frame"
# lld starts the code segment in the file page of the read-only segment before it, so the
# load bias must come from the segment holding the IP.
cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-omit-frame-pointer \
    -fuse-ld=lld -I"$STAGE/include" \
    "$ROOT/tests/c-abi/test_debug_frame.c" \
    "$ROOT/tests/c-abi/debug_frame_fixture.S" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/test-debug-frame-lld"
"$STAGE/bin/test-debug-frame-lld"

fixture="$STAGE/bin/test-debug-frame"
objcopy --only-keep-debug "$fixture" "$fixture.debug"
objcopy --strip-all "$fixture" "$fixture.stripped"
"$fixture.stripped" --missing
objcopy --add-gnu-debuglink="$fixture.debug" "$fixture.stripped" "$fixture.split"
"$fixture.split"
# Compress .debug_frame in the executable and in its separate file, as an ELF (System V gABI
# Ch. 4) and a GNU (.zdebug_frame) compressed section. A damaged stream has no table.
compress_frames() {
    objcopy --compress-debug-sections="$1" "$2" "$3"
    readelf -SW "$3" 2>/dev/null | grep -Eq '\.zdebug_frame|\.debug_frame .* C ' || {
        echo "objcopy left .debug_frame of $2 uncompressed" >&2
        exit 1
    }
}
for format in zlib zlib-gnu zstd; do
    compress_frames "$format" "$fixture" "$fixture.$format"
    "$fixture.$format"
    compress_frames "$format" "$fixture.debug" "$fixture.$format.debug"
    objcopy --add-gnu-debuglink="$fixture.$format.debug" "$fixture.stripped" "$fixture.$format.split"
    "$fixture.$format.split"
done
# GDB Manual §18.4: MiniDebugInfo, which holds the only CFI of this copy.
embed_debuginfo() {
    xz -c "$1" >"$1.xz"
    objcopy --add-section .gnu_debugdata="$1.xz" "$2" "$3"
}
embed_debuginfo "$fixture.debug" "$fixture.stripped" "$fixture.mini"
"$fixture.mini"
# An intact final index of the expected size must not hide an earlier
# end of stream or invalid bytes between streams (XZ format §2).
{
    cat "$fixture.debug.xz"
    printf junk
    cat "$fixture.debug.xz"
} >"$fixture.extra.xz"
objcopy --add-section .gnu_debugdata="$fixture.extra.xz" "$fixture.stripped" "$fixture.extra"
"$fixture.extra" --missing
python3 - "$fixture.zlib-gnu" "$fixture.damaged" "$fixture.trailing" <<'EOF'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
# RFC 1950 §2.2: the stream ends with its Adler-32. .zdebug_frame is not aligned, so find it
# through its section header (System V gABI Ch. 4).
shoff = int.from_bytes(data[40:48], "little")
count, names = (int.from_bytes(data[at : at + 2], "little") for at in (60, 62))
field = lambda i, at, n: int.from_bytes(data[shoff + 64 * i + at :][:n], "little")
name = lambda i: bytes(data[field(names, 24, 8) + field(i, 0, 4) :].split(b"\0", 1)[0])
section = next(i for i in range(count) if name(i) == b".zdebug_frame")
# Include one more file byte after the intact stream in the section.
size_at = shoff + 64 * section + 32
size = field(section, 32, 8)
assert field(section, 24, 8) + size < len(data)
trailing = data.copy()
trailing[size_at:size_at + 8] = (size + 1).to_bytes(8, "little")
open(sys.argv[3], "wb").write(trailing)
data[field(section, 24, 8) + size - 1] ^= 1
open(sys.argv[2], "wb").write(data)
EOF
chmod +x "$fixture.damaged" "$fixture.trailing"
"$fixture.damaged" --missing
"$fixture.trailing" --missing

# Keep the sample addresses fixed across the process and its core.
fixture="$STAGE/bin/test-relative-fde"
cc -std=c11 -Wall -Wextra -Werror -no-pie -Wl,-z,lazy -I"$STAGE/include" \
    tests/c-abi/test_relative_fde.c -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
    -lunwind-ptrace -lunwind-coredump -lunwind-x86_64 -lunwind -o "$fixture"
"$fixture"
python3 - "$fixture" <<'PY'
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
# System V gABI Ch. 4, ELF64 section headers and section name table.
shoff, = struct.unpack_from("<Q", data, 40)
stride, count, names = struct.unpack_from("<HHH", data, 58)
headers = [struct.unpack_from("<IIQQQQ", data, shoff + i*stride) for i in range(count)]
strings = headers[names][4]
sections = {}
for name, _, _, addr, offset, size in headers:
    start = strings + name
    sections[data[start:data.index(0, start)].decode()] = addr, offset, size
# System V gABI Ch. 5, DT_PLTGOT. Exercise the split GOT case.
_, dyn, size = sections[".dynamic"]
got = dict(struct.iter_unpack("<QQ", data[dyn:dyn+size]))[3]
assert got != sections[".got"][0]
# LSB Core 5.0 §§10.5.1 and 10.6.1. Only probe uses the zRS CIE.
frame, off, size = sections[".eh_frame"]
cie = data.index(b"\x01zRS\0\x01\x78\x10\x01\x1b", off, off+size) - 8
fde = cie + 4 + struct.unpack_from("<I", data, cie)[0]
back, rel, length = struct.unpack_from("<IiI", data, fde+4)
assert fde+4-back == cie and length == 3
pc = frame + fde+8-off + rel
for suffix, encoding, base in [("text", 0x2b, sections[".text"][0]), ("got", 0x3b, got)]:
    data[cie+17] = encoding
    struct.pack_into("<i", data, fde+8, pc-base)
    Path(f"{path}.{suffix}").write_bytes(data)
    if suffix == "text":
        # Force the unindexed fallback by damaging the header version.
        scan = data.copy()
        scan[sections[".eh_frame_hdr"][1]] = 0
        Path(f"{path}.scan").write_bytes(scan)
        # With no .text metadata, guessing the start of PT_LOAD is unsafe.
        missing = data.copy()
        missing[40:48] = bytes(8)
        missing[58:64] = bytes(6)
        Path(f"{path}.missing").write_bytes(missing)
# Hide all section headers without modifying the loaded segments.
data[40:48] = bytes(8)
data[58:64] = bytes(6)
Path(f"{path}.stripped").write_bytes(data)
PY
for variant in got stripped text scan missing; do
    binary="$fixture.$variant"
    chmod +x "$binary"
    args=()
    if [[ $variant == missing ]]; then args=(--missing); fi
    "$binary" "${args[@]}"
    if command -v gdb >/dev/null; then
        gdb -nx -batch -ex starti -ex "generate-core-file $fixture.core" "$binary"
        "$binary" "${args[@]}" "$fixture.core"
        rm -f "$fixture.core"
    fi
done

# A fixed link address lets the separate core reader query the same IP.
fixture="$STAGE/bin/test-debug-companions"
cc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-omit-frame-pointer \
    -no-pie -DCHECK_COMPANIONS -I"$STAGE/include" tests/c-abi/test_debug_frame.c \
    tests/c-abi/debug_frame_fixture.S -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
    -lunwind-ptrace -lunwind-coredump -lunwind-x86_64 -lunwind -o "$fixture"
objcopy --only-keep-debug "$fixture" "$fixture.debug"
objcopy --strip-all --add-gnu-debuglink="$fixture.debug" "$fixture" "$fixture.split"
"$fixture.split"
compress_frames zlib "$fixture" "$fixture.zlib"
"$fixture.zlib"
if command -v gdb >/dev/null; then
    gdb -nx -batch -ex starti -ex "generate-core-file $fixture.core" "$fixture.split"
    "$fixture.split" --core "$fixture.core"
    "$fixture.zlib" --core "$fixture.core"
    rm -f "$fixture.core"
fi

# One address space for two processes, and for two core files, of programs that
# differ only in the frame size.
for companion in ptrace coredump; do
    flags=()
    [[ $companion == coredump ]] && flags=(-DCORES)
    frames=()
    cores=()
    for size in 32 128; do
        fixture="$STAGE/bin/shared-space-$companion-$size"
        cc -std=c11 -O2 -Wall -Wextra -Werror -no-pie -fasynchronous-unwind-tables -DFRAME=$size \
            "${flags[@]}" -I"$STAGE/include" tests/c-abi/test_shared_space.c -L"$STAGE/lib" \
            -Wl,-rpath,"$STAGE/lib" "-lunwind-$companion" -lunwind-x86_64 -lunwind -o "$fixture"
        frames+=("$fixture" "$size")
        if [[ $companion == coredump ]] && command -v gdb >/dev/null; then
            gdb -nx -batch -ex run -ex "generate-core-file $fixture.core" --args "$fixture" --stop
            cores+=("$fixture.core")
        fi
    done
    if [[ $companion == ptrace || ${#cores[@]} != 0 ]]; then
        "${frames[0]}" "${frames[@]}" "${cores[@]}"
        rm -f "${cores[@]}"
    else
        echo "SKIP: core files in a shared address space (gdb unavailable)"
    fi
done

for namespace in local generic; do
    fixture="$STAGE/bin/test-find-debug-frame-$namespace"
    if [[ $namespace == local ]]; then
        flags=(-DUNW_LOCAL_ONLY)
        libs=(-lunwind)
    else
        flags=()
        libs=(-lunwind-x86_64 -lunwind)
    fi
    cc -std=c11 -O2 -Wall -Wextra -Werror -fPIE -pie "${flags[@]}" -I"$STAGE/include" \
        tests/c-abi/test_find_debug_frame.c tests/c-abi/find_debug_frame.S \
        -L"$STAGE/lib" "${libs[@]}" -ldl -o "$fixture"
    "$fixture"
    objcopy --only-keep-debug "$fixture" "$fixture.debug"
    objcopy --strip-debug "$fixture" "$fixture.stripped"
    "$fixture.stripped" --missing
    objcopy --add-gnu-debuglink="$fixture.debug" "$fixture.stripped" "$fixture.split"
    "$fixture.split"
    for format in zlib zstd; do
        compress_frames "$format" "$fixture" "$fixture.$format"
        "$fixture.$format"
    done
    embed_debuginfo "$fixture.debug" "$fixture.stripped" "$fixture.mini"
    "$fixture.mini"
done

echo "==> 6. Upstream libunwind test compile, link, and runtime checks"
cc -std=c11 -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-strerror.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 \
    -o "$STAGE/bin/upstream-test-strerror"
"$STAGE/bin/upstream-test-strerror" -v >/dev/null
echo "PASS: upstream test-strerror (libunwind-x86_64.so.11)"

cc -std=c11 -DUNW_LOCAL_ONLY -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-strerror.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-test-strerror-local"
"$STAGE/bin/upstream-test-strerror-local" -v >/dev/null
echo "PASS: upstream test-strerror (libunwind.so.11)"

cc -std=c11 -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-proc-info.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 \
    -o "$STAGE/bin/upstream-test-proc-info"
"$STAGE/bin/upstream-test-proc-info" -v >/dev/null
echo "PASS: upstream test-proc-info (libunwind-x86_64.so.11)"

cc -std=c11 -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-init-remote.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-test-init-remote"
"$STAGE/bin/upstream-test-init-remote"
echo "PASS: upstream test-init-remote (shared libunwind-x86_64.so.11 + libunwind.so.11)"

cc -std=c11 -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gx64-test-dwarf-expressions.c" \
    "$UPSTREAM_TESTS/x64-test-dwarf-expressions.S" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gx64-test-dwarf-expressions"
"$STAGE/bin/upstream-Gx64-test-dwarf-expressions"
echo "PASS: upstream Gx64-test-dwarf-expressions"

cc -std=c11 -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Lx64-test-dwarf-expressions.c" \
    "$UPSTREAM_TESTS/x64-test-dwarf-expressions.S" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Lx64-test-dwarf-expressions"
"$STAGE/bin/upstream-Lx64-test-dwarf-expressions"
echo "PASS: upstream Lx64-test-dwarf-expressions"

cc -std=c11 -D_GNU_SOURCE -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-nomalloc.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl \
    -o "$STAGE/bin/upstream-Ltest-nomalloc"
"$STAGE/bin/upstream-Ltest-nomalloc"
echo "PASS: upstream Ltest-nomalloc (zero malloc during local unwind)"

cc -std=c11 -D_GNU_SOURCE -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-nomalloc.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind -ldl \
    -o "$STAGE/bin/upstream-Gtest-nomalloc"
"$STAGE/bin/upstream-Gtest-nomalloc"
echo "PASS: upstream Gtest-nomalloc (zero malloc during generic local unwind)"

cc -std=c11 -D_GNU_SOURCE -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-mem.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-test-mem"
"$STAGE/bin/upstream-test-mem"
echo "PASS: upstream test-mem (local unwind under RLIMIT_AS = 0)"

# Upstream runs the two mem-validate tests on x86_64 only with CONSERVATIVE_CHECKS;
# reunwind always validates local memory accesses.
cc -std=c11 -D_GNU_SOURCE -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-mem-validate.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Ltest-mem-validate"
"$STAGE/bin/upstream-Ltest-mem-validate" >/dev/null
echo "PASS: upstream Ltest-mem-validate (PROT_NONE stack page, closed descriptors)"

cc -std=c11 -D_GNU_SOURCE -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-mem-validate-fd-leak.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -lpthread \
    -o "$STAGE/bin/upstream-Ltest-mem-validate-fd-leak"
"$STAGE/bin/upstream-Ltest-mem-validate-fd-leak" >/dev/null
echo "PASS: upstream Ltest-mem-validate-fd-leak (no descriptors leaked by exited threads)"

cc -std=c11 -D_GNU_SOURCE -DHAVE_SIGALTSTACK -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-bt.c" "$UPSTREAM_TESTS/ident.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gtest-bt"
"$STAGE/bin/upstream-Gtest-bt"
echo "PASS: upstream Gtest-bt (normal + SIGTERM + SIGSEGV + sigaltstack)"

cc -std=c11 -D_GNU_SOURCE -DHAVE_SIGALTSTACK -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-bt.c" "$UPSTREAM_TESTS/ident.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-bt"
"$STAGE/bin/upstream-Ltest-bt"
echo "PASS: upstream Ltest-bt (normal + SIGTERM + SIGSEGV + sigaltstack)"

cc -std=c11 -DUNW_LOCAL_ONLY -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/x64-test-rbp-fallback.c" \
    "$UPSTREAM_TESTS/x64-test-rbp-fallback-asm.S" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-x64-test-rbp-fallback"
"$STAGE/bin/upstream-x64-test-rbp-fallback"
echo "PASS: upstream x64-test-rbp-fallback"

cc -std=c11 -D_GNU_SOURCE -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-nocalloc.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl -lpthread \
    -o "$STAGE/bin/upstream-Ltest-nocalloc"
"$STAGE/bin/upstream-Ltest-nocalloc"
echo "PASS: upstream Ltest-nocalloc (zero malloc/calloc with 100 TSDs)"

cc -std=c11 -D_GNU_SOURCE -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-resume-sig.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gtest-resume-sig"
"$STAGE/bin/upstream-Gtest-resume-sig"
echo "PASS: upstream Gtest-resume-sig"

cc -std=c11 -D_GNU_SOURCE -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-resume-sig.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-resume-sig"
"$STAGE/bin/upstream-Ltest-resume-sig"
echo "PASS: upstream Ltest-resume-sig"

cc -std=gnu11 -D_GNU_SOURCE -DHAVE__BUILTIN___CLEAR_CACHE \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-dyn1.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gtest-dyn1"
"$STAGE/bin/upstream-Gtest-dyn1"
echo "PASS: upstream Gtest-dyn1 (UNW_DYN_ALIAS cloned JIT frames)"

cc -std=gnu11 -D_GNU_SOURCE -DHAVE__BUILTIN___CLEAR_CACHE \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-dyn1.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-dyn1"
"$STAGE/bin/upstream-Ltest-dyn1"
echo "PASS: upstream Ltest-dyn1 (UNW_DYN_ALIAS cloned JIT frames)"

cc -std=c11 -D_GNU_SOURCE -DHAVE_SIGALTSTACK -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-trace.c" "$UPSTREAM_TESTS/ident.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gtest-trace"
"$STAGE/bin/upstream-Gtest-trace"
echo "PASS: upstream Gtest-trace (unw_step vs backtrace vs unw_backtrace vs unw_backtrace2)"

cc -std=c11 -D_GNU_SOURCE -DHAVE_SIGALTSTACK -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-trace.c" "$UPSTREAM_TESTS/ident.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-trace"
"$STAGE/bin/upstream-Ltest-trace"
echo "PASS: upstream Ltest-trace (unw_step vs backtrace vs unw_backtrace vs unw_backtrace2)"

cc -std=c11 -D_GNU_SOURCE -DUNW_LOCAL_ONLY -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-init-local-signal.c" \
    "$UPSTREAM_TESTS/Ltest-init-local-signal-lib.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-init-local-signal"
"$STAGE/bin/upstream-Ltest-init-local-signal"
echo "PASS: upstream Ltest-init-local-signal"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-concurrent.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind -pthread \
    -o "$STAGE/bin/upstream-Gtest-concurrent"
timeout 120 "$STAGE/bin/upstream-Gtest-concurrent"
echo "PASS: upstream Gtest-concurrent"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-concurrent.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -pthread \
    -o "$STAGE/bin/upstream-Ltest-concurrent"
timeout 120 "$STAGE/bin/upstream-Ltest-concurrent"
echo "PASS: upstream Ltest-concurrent"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Lrs-race.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -pthread \
    -o "$STAGE/bin/upstream-Lrs-race"
timeout 120 "$STAGE/bin/upstream-Lrs-race"
echo "PASS: upstream Lrs-race"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-async-sig.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -pthread \
    -o "$STAGE/bin/upstream-test-async-sig"
timeout 60 "$STAGE/bin/upstream-test-async-sig"
echo "PASS: upstream test-async-sig"

cc -std=gnu11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/x64-unwind-badjmp-signal-frame.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-x64-unwind-badjmp-signal-frame"
"$STAGE/bin/upstream-x64-unwind-badjmp-signal-frame"
echo "PASS: upstream x64-unwind-badjmp-signal-frame"

cc -std=gnu11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-get_proc_name.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gtest-get_proc_name"
"$STAGE/bin/upstream-Gtest-get_proc_name"
echo "PASS: upstream Gtest-get_proc_name"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Gtest-sig-context.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -lunwind \
    -o "$STAGE/bin/upstream-Gtest-sig-context"
"$STAGE/bin/upstream-Gtest-sig-context"
echo "PASS: upstream Gtest-sig-context"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-sig-context.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-sig-context"
"$STAGE/bin/upstream-Ltest-sig-context"
echo "PASS: upstream Ltest-sig-context"

cc -std=c11 -g -D_GNU_SOURCE -fno-optimize-sibling-calls \
    -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/Ltest-varargs.c" \
    -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
    -o "$STAGE/bin/upstream-Ltest-varargs"
"$STAGE/bin/upstream-Ltest-varargs"
echo "PASS: upstream Ltest-varargs"

cc -std=c11 -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
    "$UPSTREAM_TESTS/test-static-link-loc.c" \
    "$UPSTREAM_TESTS/test-static-link-gen.c" \
    "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" \
    -ldl -pthread -o "$STAGE/bin/upstream-test-static-link"
"$STAGE/bin/upstream-test-static-link"
echo "PASS: upstream test-static-link (co-linked libunwind-x86_64.a + libunwind.a)"

if cc -static -x c - -ldl -pthread -o /dev/null <<<"int main(void) { return 0; }" 2>/dev/null; then
    cc -std=c11 -static -fno-optimize-sibling-calls -I"$STAGE/include" -I"$UPSTREAM_TEST_INCLUDE" \
        "$UPSTREAM_TESTS/test-static-link-loc.c" \
        "$UPSTREAM_TESTS/test-static-link-gen.c" \
        "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" \
        -ldl -pthread -o "$STAGE/bin/upstream-test-static-link-full"
    "$STAGE/bin/upstream-test-static-link-full"
    echo "PASS: upstream test-static-link (-static)"
else
    echo "SKIP: upstream test-static-link (-static libc unavailable)"
fi

if command -v abidw >/dev/null 2>&1; then
    echo "==> 7. Generate libabigail ABI XML descriptors & check upstream ELF symbol baselines"
    abidw "$STAGE/lib/libunwind.so.11" \
        --no-show-locs --no-comp-dir-path --no-corpus-path \
        --drop-undefined-syms --drop-private-types \
        --out-file "$STAGE/libunwind.abi"
    abidw "$STAGE/lib/libunwind-x86_64.so.11" \
        --no-show-locs --no-comp-dir-path --no-corpus-path \
        --drop-undefined-syms --drop-private-types \
        --out-file "$STAGE/libunwind-x86_64.abi"
    abi_symbols() {
        grep -E "soname=|<elf-symbol " "$1" | grep -v "is-defined='no'" |
            sed -e "s/version='[^']*'/version='*'/" -e "s/ alias='[^']*'//g" \
                -e "s/ tracking-non-reachable-types='yes'//"
    }
    for lib in libunwind libunwind-x86_64; do
        # The checked-in upstream XML uses Meson's x86-64 default. Enabling
        # debug_frame adds a function with the same ELF binding and visibility
        # as dwarf_find_unwind_table in each namespace.
        abi_symbols "$ABI_BASELINE/$lib.abi" | awk '
            /_UIx86_64_debug_level/ { next }
            /_dwarf_find_unwind_table/ {
                symbol = $0
                sub(/_dwarf_find_unwind_table/, "_dwarf_find_debug_frame", symbol)
                print symbol
            }
            { print }
        ' >"$STAGE/$lib.expected-symbols"
        diff -u "$STAGE/$lib.expected-symbols" <(abi_symbols "$STAGE/$lib.abi")
    done
    echo "OK: x86-64 ABI XML matches the debug-frame-enabled SONAMEs and defined symbols"
else
    echo "SKIP: x86-64 local and generic ABI XML comparisons (abidw unavailable)"
fi

echo "==> 8. Differential test against the pinned upstream libunwind"
"$ROOT/scripts/diff-test.sh"

echo "==> Verification succeeded."
