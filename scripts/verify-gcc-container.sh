#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Build reunwind's native release C ABI libraries on the host (x86-64 or
# AArch64), then compile and run public header checks and C ABI fixtures inside
# an official gcc Docker image (default: gcc:latest).
#
# Usage:
#   scripts/verify-gcc-container.sh [--image IMAGE] [--stage DIR] [--summary FILE]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

image=gcc:latest
stage_arg=""
summary_file=""

usage() {
    sed -n '9,10p' "${BASH_SOURCE[0]}" >&2
    exit 2
}

while (($#)); do
    case "$1" in
        --image)
            (($# >= 2)) || usage
            image=$2
            shift 2
            ;;
        --stage)
            (($# >= 2)) || usage
            stage_arg=$2
            shift 2
            ;;
        --summary)
            (($# >= 2)) || usage
            summary_file=$2
            shift 2
            ;;
        -h | --help)
            sed -n '5,10p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) usage ;;
    esac
done

host_arch=$(uname -m)
case "$host_arch" in
    x86_64 | aarch64) arch=$host_arch ;;
    *)
        echo "verify-gcc-container.sh: unsupported host architecture $host_arch" >&2
        exit 2
        ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/reunwind-gcc-container.XXXXXX")
trap 'rm -rf "$work"' EXIT

export LC_ALL=C
export DEBUGINFOD_URLS=""

if [[ -n $stage_arg ]]; then
    stage=$(realpath "$stage_arg")
    for required in \
        "$stage/include/libunwind.h" \
        "$stage/lib/libunwind.so.11" \
        "$stage/lib/libunwind-$arch.so.11" \
        "$stage/lib/libunwind-ptrace.so.0" \
        "$stage/lib/libunwind-coredump.so.0" \
        "$stage/lib/libunwind-setjmp.so.0" \
        "$stage/lib/libunwind.a" \
        "$stage/lib/libunwind-$arch.a" \
        "$stage/lib/libunwind-ptrace.a" \
        "$stage/lib/libunwind-setjmp.a"; do
        [[ -e $required ]] || {
            echo "verify-gcc-container.sh: missing $required" >&2
            exit 1
        }
    done
else
    target_dir="$work/target"
    stage="$work/stage"
    mkdir -p "$stage/lib" "$stage/include"
    RUSTFLAGS=-Cforce-unwind-tables=yes CARGO_TARGET_DIR="$target_dir" \
        cargo build --release --locked \
        -p libunwind-cabi -p "libunwind-cabi-$arch" \
        -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi
    "$root/scripts/stage-headers.sh" "$stage/include"
    for name in unwind "unwind-$arch" unwind-ptrace unwind-coredump unwind-setjmp; do
        abi=11
        case "$name" in
            unwind-ptrace | unwind-coredump | unwind-setjmp) abi=0 ;;
        esac
        libname=${name//-/_}
        cp "$target_dir/release/lib$libname.so" "$stage/lib/lib$name.so.$abi"
        ln -s "lib$name.so.$abi" "$stage/lib/lib$name.so"
        cp "$target_dir/release/lib$libname.a" "$stage/lib/lib$name.a"
    done
fi

container_log="$work/container.log"
docker run --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
    -v "$root:$root:ro" -v "$stage:$stage:ro" -w "$root" \
    -e "STAGE=$stage" -e "ARCH=$arch" -e "LC_ALL=C" \
    "$image" bash -euo pipefail -c '
tmp=$(mktemp -d)
trap "rm -rf $tmp" EXIT

gcc_ver=$(gcc --version | head -n 1)
gxx_ver=$(g++ --version | head -n 1)
echo "GCC_VERSION=$gcc_ver"
echo "GXX_VERSION=$gxx_ver"

export LD_LIBRARY_PATH="$STAGE/lib"

# 1. Strict header compilation across C11, C23, and C++23.
cat >"$tmp/headers.c" <<EOF
#include <libunwind.h>
#include <libunwind-ptrace.h>
#include <libunwind-coredump.h>
int main(void) {
    unw_context_t uc;
    return unw_getcontext(&uc) < 0 ? 1 : 0;
}
EOF
for std in c11 c23; do
    for mode in "" -DUNW_LOCAL_ONLY; do
        gcc "-std=$std" -O2 -Wall -Wextra -Werror $mode -I"$STAGE/include" \
            "$tmp/headers.c" -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
            -lunwind -o "$tmp/headers-$std${mode:+_local}"
        "$tmp/headers-$std${mode:+_local}"
    done
done
for mode in "" -DUNW_LOCAL_ONLY; do
    g++ -std=c++23 -O2 -Wall -Wextra -Werror $mode -I"$STAGE/include" \
        -x c++ "$tmp/headers.c" -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
        -lunwind -o "$tmp/headers-cxx${mode:+_local}"
    "$tmp/headers-cxx${mode:+_local}"
done
echo "PASS: headers (C11, C23, C++23; default and UNW_LOCAL_ONLY)"

if [[ $ARCH == x86_64 ]]; then
    # Layout, symbols, and local/generic walks across optimization levels and LTO.
    # Official gcc images default to non-PIE, where taking the address of
    # unw_backtrace2 yields the executable PLT stub instead of libunwind.so.11.
    opts=("-O0" "-O2" "-O3" "-Os" "-Og" "-O2 -fomit-frame-pointer" "-O2 -flto")
    for opt in "${opts[@]}"; do
        read -r -a opt_flags <<<"$opt"
        tag=${opt// /_}
        gcc -std=c11 "${opt_flags[@]}" -fPIE -pie -Wall -Wextra -Werror \
            -fno-optimize-sibling-calls -DUNW_LOCAL_ONLY \
            -I"$STAGE/include" tests/c-abi/test_layout_and_symbols.c \
            -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl -o "$tmp/layout-local-$tag"
        "$tmp/layout-local-$tag"
        gcc -std=c11 "${opt_flags[@]}" -Wall -Wextra -Werror -fno-optimize-sibling-calls \
            -I"$STAGE/include" tests/c-abi/test_layout_and_symbols.c \
            -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -o "$tmp/layout-generic-$tag"
        "$tmp/layout-generic-$tag"
    done
    echo "PASS: test_layout_and_symbols (${#opts[@]} optimization profiles, local & generic)"
    gcc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -DUNW_LOCAL_ONLY \
        -I"$STAGE/include" tests/c-abi/test_layout_and_symbols.c \
        "$STAGE/lib/libunwind.a" -Wl,--export-dynamic-symbol=unw_backtrace2 -ldl \
        -o "$tmp/layout-local-static"
    "$tmp/layout-local-static"
    gcc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -I"$STAGE/include" tests/c-abi/test_layout_and_symbols.c \
        "$STAGE/lib/libunwind-x86_64.a" -o "$tmp/layout-generic-static"
    "$tmp/layout-generic-static"

    # Signal-stack high-water mark with container GCC caller frames.
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
        -fasynchronous-unwind-tables -I"$STAGE/include" \
        tests/c-abi/test_local_stack.c "$STAGE/lib/libunwind.a" \
        -o "$tmp/local-stack"
    "$tmp/local-stack" release

    # Signal resume (built at -O0 as in verify-phase0.sh; call_zero has no CFI).
    for variant in local generic; do
        flags=(-DUNW_LOCAL_ONLY)
        libs=(-lunwind)
        if [[ $variant == generic ]]; then
            flags=()
            libs=(-lunwind-x86_64 -lunwind)
        fi
        gcc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls "${flags[@]}" \
            -I"$STAGE/include" tests/c-abi/test_resume_signal.c \
            -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" "${libs[@]}" -o "$tmp/resume-$variant"
        "$tmp/resume-$variant"
    done

    # Phase 3 APIs, cancellation, and .eh_frame_hdr probing.
    gcc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls -fno-omit-frame-pointer \
        -DUNW_LOCAL_ONLY -I"$STAGE/include" tests/c-abi/test_phase3_apis.c \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind -ldl -lpthread -o "$tmp/test-phase3-apis"
    "$tmp/test-phase3-apis"
    for variant in local generic; do
        flags=(-DUNW_LOCAL_ONLY)
        libs=(-lunwind)
        if [[ $variant == generic ]]; then
            flags=()
            libs=(-lunwind-x86_64 -lunwind)
        fi
        gcc -std=c11 -g -Wall -Wextra -Werror -fno-optimize-sibling-calls "${flags[@]}" \
            -I"$STAGE/include" tests/c-abi/test_cancel.c \
            -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" "${libs[@]}" -pthread -o "$tmp/cancel-$variant"
        "$tmp/cancel-$variant"
    done
    gcc -std=c11 -Wall -Wextra -Werror -DUNW_LOCAL_ONLY -I"$STAGE/include" \
        tests/c-abi/test_eh_frame_hdr.c -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind \
        -o "$tmp/eh-frame-hdr"
    "$tmp/eh-frame-hdr"

    # Remote unwinding and DWARF expressions.
    gcc -std=c11 -Wall -Wextra -Werror -fno-optimize-sibling-calls -rdynamic -pthread \
        -I"$STAGE/include" tests/c-abi/test_remote_unwind.c \
        vendor/libunwind/tests/x64-test-dwarf-expressions.S \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-x86_64 -ldl -o "$tmp/remote"
    "$tmp/remote"

    # ptrace (shared & static).
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables -Wl,--eh-frame-hdr \
        -I"$STAGE/include" tests/c-abi/test_ptrace.c tests/c-abi/x86_64_ptrace_frames.S \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -Wl,-rpath-link,"$STAGE/lib" \
        -lunwind-ptrace -lunwind-x86_64 -lunwind -o "$tmp/ptrace-shared"
    timeout 120 "$tmp/ptrace-shared"
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables -Wl,--eh-frame-hdr \
        -I"$STAGE/include" tests/c-abi/test_ptrace.c tests/c-abi/x86_64_ptrace_frames.S \
        "$STAGE/lib/libunwind-ptrace.a" "$STAGE/lib/libunwind-x86_64.a" "$STAGE/lib/libunwind.a" \
        -o "$tmp/ptrace-static"
    timeout 120 "$tmp/ptrace-static"

    # setjmp (shared & static).
    gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-clobbered -fasynchronous-unwind-tables \
        tests/c-abi/test_setjmp.c -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -Wl,-rpath-link,"$STAGE/lib" \
        -Wl,--push-state,--no-as-needed -lunwind-setjmp -Wl,--pop-state -pthread -o "$tmp/setjmp-shared"
    timeout 60 "$tmp/setjmp-shared"
    gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-clobbered -fasynchronous-unwind-tables \
        tests/c-abi/test_setjmp.c -static "$STAGE/lib/libunwind-setjmp.a" "$STAGE/lib/libunwind.a" \
        -pthread -o "$tmp/setjmp-static"
    timeout 60 "$tmp/setjmp-static"

    # Sparse coredump records.
    gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$STAGE/include" tests/c-abi/coredump_records.c \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -Wl,-rpath-link,"$STAGE/lib" \
        -lunwind-coredump -lunwind-x86_64 -lunwind -o "$tmp/coredump-records"
    "$tmp/coredump-records"
else
    # AArch64 native walks across optimization levels and LTO.
    opts=("-O0" "-O2" "-O3" "-Os" "-Og" "-O2 -flto")
    for opt in "${opts[@]}"; do
        read -r -a opt_flags <<<"$opt"
        tag=${opt// /_}
        for variant in local generic; do
            flags=(-DUNW_LOCAL_ONLY=)
            libs=(-lunwind)
            if [[ $variant == generic ]]; then
                flags=()
                libs=(-lunwind-aarch64 -lunwind)
            fi
            gcc -std=gnu11 "${opt_flags[@]}" -Wall -Wextra -Werror -fno-optimize-sibling-calls \
                -fasynchronous-unwind-tables -pthread "${flags[@]}" -I"$STAGE/include" \
                tests/c-abi/test_aarch64_native.c -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
                "${libs[@]}" -o "$tmp/a64-native-$variant-$tag"
            "$tmp/a64-native-$variant-$tag"
        done
    done
    echo "PASS: test_aarch64_native (${#opts[@]} optimization profiles, local & generic)"

    # Static archive co-linking.
    gcc -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls -I"$STAGE/include" \
        tests/c-abi/test_aarch64_generic.c "$STAGE/lib/libunwind-aarch64.a" "$STAGE/lib/libunwind.a" \
        -o "$tmp/a64-generic-static"
    "$tmp/a64-generic-static"

    # Remaining AArch64 fixtures.
    gcc -std=gnu11 -O2 -Wall -Wextra -Werror -I"$STAGE/include" tests/c-abi/test_aarch64_remote.c \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -lunwind-aarch64 -o "$tmp/a64-remote"
    "$tmp/a64-remote"
    # GNU ld 2.46 drops the index on DW_CFA_AARCH64_set_ra_state.
    if ! command -v ld.lld >/dev/null; then
        apt-get update -qq
        apt-get install -y --no-install-recommends lld
    fi
    for name in metadata fpreg signal_fpreg local_only tables plt pac backtrace; do
        # Compare backtrace and unw_backtrace in the library, bypassing their
        # distinct PLT entries in a non-PIE executable.
        flags=()
        if [[ $name == backtrace ]]; then flags=(-fPIE -pie); fi
        if [[ $name == pac ]]; then flags=(-fuse-ld=lld); fi
        gcc -std=gnu11 -O2 "${flags[@]}" -Wall -Wextra -Werror -fno-optimize-sibling-calls \
            -fasynchronous-unwind-tables -pthread -DUNW_LOCAL_ONLY= -I"$STAGE/include" \
            "tests/c-abi/test_aarch64_$name.c" -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
            -lunwind -ldl -o "$tmp/test-aarch64-$name"
        "$tmp/test-aarch64-$name"
    done
    for name in cache reg_state dynamic; do
        for variant in local generic; do
            flags=(-DUNW_LOCAL_ONLY=)
            libs=(-lunwind)
            if [[ $variant == generic ]]; then
                flags=()
                libs=(-lunwind-aarch64 -lunwind)
            fi
            gcc -std=gnu11 -O2 -Wall -Wextra -Werror -fno-optimize-sibling-calls \
                -fasynchronous-unwind-tables -pthread "${flags[@]}" -I"$STAGE/include" \
                "tests/c-abi/test_native_$name.c" -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" \
                "${libs[@]}" -o "$tmp/a64-$name-$variant"
            "$tmp/a64-$name-$variant"
        done
    done

    # ptrace & setjmp (shared).
    gcc -std=c11 -O2 -Wall -Wextra -Werror -fasynchronous-unwind-tables -Wl,--eh-frame-hdr \
        -I"$STAGE/include" tests/c-abi/test_ptrace.c tests/c-abi/aarch64_ptrace_frames.S \
        -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -Wl,-rpath-link,"$STAGE/lib" \
        -lunwind-ptrace -lunwind-aarch64 -lunwind -o "$tmp/ptrace-shared"
    timeout 120 "$tmp/ptrace-shared"
    gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-clobbered -fasynchronous-unwind-tables \
        tests/c-abi/test_setjmp.c -L"$STAGE/lib" -Wl,-rpath,"$STAGE/lib" -Wl,-rpath-link,"$STAGE/lib" \
        -Wl,--push-state,--no-as-needed -lunwind-setjmp -Wl,--pop-state -pthread -o "$tmp/setjmp-shared"
    timeout 60 "$tmp/setjmp-shared"
fi
echo "PASS: all GCC container checks succeeded ($ARCH)"
' 2>&1 | tee "$container_log"

gcc_ver=$(sed -n 's/^GCC_VERSION=//p' "$container_log" | head -n 1)
gxx_ver=$(sed -n 's/^GXX_VERSION=//p' "$container_log" | head -n 1)
stack_line=$(sed -n 's/.*used \([0-9][0-9]* alternate-stack bytes\).*/\1/p' "$container_log" | head -n 1)

report="$work/summary.md"
{
    printf '### GCC container C ABI check (`%s`, `%s`)\n\n' "$image" "$arch"
    printf -- '- C compiler: `%s`\n' "${gcc_ver:-unknown}"
    printf -- '- C++ compiler: `%s`\n' "${gxx_ver:-unknown}"
    if [[ -n $stack_line ]]; then
        printf -- '- `test_local_stack.c` (release): %s\n' "$stack_line"
    fi
    printf -- '- Result: PASS\n\n'
} >"$report"

if [[ -n $summary_file ]]; then
    cat "$report" >>"$summary_file"
fi
