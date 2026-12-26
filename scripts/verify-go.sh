#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Walk the threads of a Go program through the Rust libunwind-ptrace. Takes PTRACE_TARGET,
# CC and PTRACE_RUNNER like verify-ptrace-native.sh, which builds the libraries.
set -euo pipefail

cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
target=${PTRACE_TARGET:-$host}
case "$target" in
    x86_64-*) arch=x86_64 goarch=amd64 ;;
    i686-*) arch=x86 goarch=386 ;;
    aarch64-*) arch=aarch64 goarch=arm64 ;;
    armv7-*) arch=arm goarch=arm ;;
    riscv64gc-*) arch=riscv goarch=riscv64 ;;
    s390x-*) arch=s390x goarch=s390x ;;
    loongarch64-*) arch=loongarch64 goarch=loong64 ;;
    *)
        echo "Unsupported native Linux target $target" >&2
        exit 1
        ;;
esac
command -v go >/dev/null || {
    echo "verify-go.sh needs Go" >&2
    exit 1
}
PTRACE_TARGET=$target scripts/verify-ptrace-native.sh --build-only
out=$(realpath "${CARGO_TARGET_DIR:-target}")/ptrace-native/$arch
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -I"$out/include" tests/c-abi/test_go_ptrace.c \
    -L"$out/lib" "-Wl,-rpath-link,$out/lib" -lunwind-ptrace "-lunwind-$arch" -lunwind -o "$out/walk-go"

export CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOARM=7
go build -o "$out/top-frame" tests/go/top_frame.go
go build -ldflags=-compressdwarf=false \
    -o "$out/top-frame-plain" tests/go/top_frame.go
for program in top-frame top-frame-plain; do
    if [[ -n ${PTRACE_RUNNER:-} ]]; then
        "$PTRACE_RUNNER" "$out/lib" "$out/walk-go" "$out/$program"
    else
        LD_LIBRARY_PATH="$out/lib" "$out/walk-go" "$out/$program"
    fi
done
echo "PASS: $arch walks of a $(go env GOVERSION) program"
