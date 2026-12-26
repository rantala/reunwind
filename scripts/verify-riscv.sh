#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Checks the RV64 GNU/Linux C headers and GCC save/restore helper CFI when the cross
# toolchain is installed, then runs the RV64 core and shared tests under QEMU with musl.
#
# Environment: RISCV_CC (default riscv64-linux-gnu-gcc; may include arguments, e.g.
# "clang --target=riscv64-linux-gnu --sysroot=/path"), RISCV_QEMU (default qemu-riscv64),
# RISCV_SYSROOT (default /usr/riscv64-linux-gnu, for qemu -L), CARGO_TARGET_DIR.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
UPSTREAM="$ROOT/vendor/libunwind"

read -r -a cc <<<"${RISCV_CC:-riscv64-linux-gnu-gcc}"
qemu="${RISCV_QEMU:-qemu-riscv64}"
sysroot="${RISCV_SYSROOT:-/usr/riscv64-linux-gnu}"
build_dir="${CARGO_TARGET_DIR:-"$ROOT/target"}/riscv-checks"

if command -v "${cc[0]}" >/dev/null 2>&1; then
    mkdir -p "$build_dir"
    "$ROOT/scripts/stage-headers.sh" "$build_dir/include"
    # Upstream tests include "compiler.h"; expose only that file, not upstream's private headers.
    mkdir -p "$build_dir/upstream-test-include"
    cp "$UPSTREAM/include/compiler.h" "$build_dir/upstream-test-include/"

    echo "==> RV64 GNU/Linux header layout"
    "${cc[@]}" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$build_dir/include" \
        tests/c-abi/test_riscv_layout.c -o "$build_dir/test-layout"
    "$qemu" -L "$sysroot" "$build_dir/test-layout"

    echo "==> Compile upstream RISC-V tests against the public headers"
    "${cc[@]}" -std=gnu11 -D_GNU_SOURCE -I"$build_dir/include" -I"$build_dir/upstream-test-include" \
        -fsyntax-only "$UPSTREAM/tests/Ltest-sig-first-insn.c"

    libgcc="$("${cc[@]}" -print-libgcc-file-name)"
    if [[ -f "$libgcc" ]]; then
        echo "==> Step through the RV64 libgcc save and restore CFI"
        fixture="$(cd "$build_dir" && pwd)/libgcc-save-restore.so"
        "${cc[@]}" -nostdlib -shared -Wl,--no-relax -Wl,-u,__riscv_save_0,-u,__riscv_restore_0 \
            "$libgcc" -o "$fixture"
        read -r save save_size restore < <(readelf --wide --symbols "$fixture" | awk '
            $8 == "__riscv_save_0" && $4 == "FUNC" { save = $2; size = $3 }
            $8 == "__riscv_restore_0" && $4 == "FUNC" { restore = $2 }
            END { if (save && size && restore) print save, size, restore }
        ')
        REUNWIND_RISCV_LIBGCC_IMAGE="$fixture" \
            REUNWIND_RISCV_LIBGCC_SAVE_ENTRY="$((16#$save))" \
            REUNWIND_RISCV_LIBGCC_SAVE_END="$((16#$save + save_size))" \
            REUNWIND_RISCV_LIBGCC_RESTORE_ENTRY="$((16#$restore))" \
            QEMU="$qemu" "$ROOT/scripts/cargo-test-qemu.sh" riscv64gc-unknown-linux-musl \
            -p reunwind-arch-riscv --test step unwinds_gcc_save_and_restore_helpers -- --ignored
    else
        echo "SKIP: GCC save/restore helper CFI: RV64 libgcc archive not found"
    fi
else
    echo "SKIP: RV64 C header layout and upstream test compile checks: ${cc[0]} not found" \
        "(install gcc-riscv64-linux-gnu)"
fi

echo "==> RV64 musl frame stepping under QEMU"
QEMU="$qemu" "$ROOT/scripts/cargo-test-qemu.sh" riscv64gc-unknown-linux-musl \
    -p reunwind-arch-riscv -p reunwind-dwarf -p reunwind-os-linux -p reunwind-elf -p reunwind-core
