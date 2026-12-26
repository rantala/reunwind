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
    echo "==> 1. Format and lint checks"
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings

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
# Upstream tests include "compiler.h" besides the public headers; expose only that file
# rather than upstream's private include directory.
UPSTREAM_TEST_INCLUDE="$STAGE/upstream-test-include"
mkdir -p "$UPSTREAM_TEST_INCLUDE"
cp "$UPSTREAM/include/compiler.h" "$UPSTREAM_TEST_INCLUDE/"
sed -e "s|@PREFIX@|$STAGE|g" "$ROOT/pkgconfig/libunwind.pc.in" > "$STAGE/lib/pkgconfig/libunwind.pc"
sed -e "s|@PREFIX@|$STAGE|g" -e "s|@ARCH@|x86_64|g" \
    "$ROOT/pkgconfig/libunwind-generic.pc.in" > "$STAGE/lib/pkgconfig/libunwind-generic.pc"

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

echo "==> Verification succeeded."
