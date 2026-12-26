#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Builds the x86-64 libraries with the step trace (docs/building.md) and checks that the remote
# walks of test_remote_unwind.c report each method they use, and that
# annotate-unwind-steps.sh finds a frame in the trace.
#
# Usage: scripts/verify-step-trace.sh

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
target=${CARGO_TARGET_DIR:-$root/target}/step-trace
out=$target/check
mkdir -p "$out/lib"

RUSTFLAGS="${RUSTFLAGS:-} --cfg unwind_step_trace" CARGO_TARGET_DIR=$target \
    cargo test --locked --quiet -p reunwind-core source
RUSTFLAGS="${RUSTFLAGS:-} --cfg unwind_step_trace" CARGO_TARGET_DIR=$target \
    cargo build --locked --quiet -p libunwind-cabi -p libunwind-cabi-x86_64
scripts/stage-headers.sh "$out/include"
cp "$target/debug/libunwind.so" "$out/lib/libunwind.so.11"
cp "$target/debug/libunwind_x86_64.so" "$out/lib/libunwind-x86_64.so.11"
ln -sf libunwind-x86_64.so.11 "$out/lib/libunwind-x86_64.so"
cc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -rdynamic -pthread \
    -I"$out/include" tests/c-abi/test_remote_unwind.c \
    vendor/libunwind/tests/x64-test-dwarf-expressions.S -L"$out/lib" \
    -Wl,-rpath-link,"$out/lib" -lunwind-x86_64 -ldl -o "$out/remote"
LD_LIBRARY_PATH="$out/lib" "$out/remote" 2>"$out/trace"

for source in eh_frame debug_frame dynamic signal frame_pointer prologue_scan stack_top none; do
    grep -Eq "^unwind-step: x86_64 0x[0-9a-f]+ 0x[0-9a-f]+ -?[0-9]+ $source\$" "$out/trace" || {
        echo "No step reports $source" >&2
        exit 1
    }
done
printf 'unwind-step: x86_64 0x20 0x1235 1 eh_frame\n' >"$out/one"
printf '+\t            1234 f+0x4 (a)\n+\t            1235 g (a)\n' |
    scripts/annotate-unwind-steps.sh "$out/one" >"$out/annotated"
diff "$out/annotated" - <<'EOF'
+	            1234 f+0x4 (a)  <eh_frame>
+	            1235 g (a)
EOF
echo "PASS: unw_step reports its unwind sources"
