#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

[[ $(uname -sm) == "Linux x86_64" ]] || {
    echo "Package verification requires x86-64 Linux" >&2; exit 2
}

root=$(cd "$(dirname "$0")/.." && pwd)
if [[ ! -f "$root/vendor/libunwind/meson.build" ]]; then
    echo "The libunwind submodule is required. Run git submodule update --init vendor/libunwind." >&2
    exit 1
fi
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$root"
manifests=(crates/*/Cargo.toml tools/*/Cargo.toml)

# Use each archive's own registry dependencies and lockfile, including other
# workspace packages that have not yet been published.
cargo package --workspace --locked --no-verify --target-dir "$scratch" "$@"
cargo vendor --locked --versioned-dirs "$scratch/registry" >/dev/null
cd "$scratch"
mkdir .cargo
cat >.cargo/config.toml <<'CONFIG'
[source.crates-io]
replace-with = "extracted"
[source.extracted]
directory = "registry"
CONFIG

archives=(package/*.crate)
if ((${#archives[@]} != ${#manifests[@]})); then
    echo "Expected ${#manifests[@]} project crates, found ${#archives[@]} archives" >&2
    exit 1
fi
for archive in "${archives[@]}"; do
    tar -xf "$archive" -C registry
    id=$(basename "$archive" .crate)
    dir=registry/$id
    test -s "$dir/README.md"
    cmp "$root/LICENSE-MIT" "$dir/LICENSE-MIT"
    cmp "$root/LICENSE-APACHE" "$dir/LICENSE-APACHE"
    hash=$(sha256sum "$archive")
    printf '{"package":"%s","files":{}}\n' "${hash%% *}" >"$dir/.cargo-checksum.json"
done

export CARGO_TARGET_DIR="$scratch/target"
export CARGO_PROFILE_RELEASE_PANIC=abort
for archive in "${archives[@]}"; do
    id=$(basename "$archive" .crate)
    cargo build --frozen --release --manifest-path "registry/$id/Cargo.toml"
done

# Compile the documented C examples against the packaged headers and libraries.
read_example() {
    awk '/^```c$/ { body = 1; next } body && /^```$/ { exit } body { print }' "$1"
}
base=(registry/libunwind-cabi-[0-9]*)
read_example "${base[0]}/README.md" >walk.c
cc -I"${base[0]}/include" walk.c target/release/libunwind.a -o walk
./walk
elf=(registry/reunwind-elf-[0-9]*)
cargo run --frozen --release --manifest-path "${elf[0]}/Cargo.toml" \
    --example readelf -- -h ./walk
target/release/elf-unwind-audit file --no-readelf --no-llvm ./walk

mkdir lib
ln -s "$CARGO_TARGET_DIR/release/libunwind.so" lib/libunwind.so.11
ln -s libunwind.so.11 lib/libunwind.so
for dir in registry/libunwind-cabi-[a-z]*; do
    name=${dir#registry/libunwind-cabi-}
    arch=${name%%-*}
    read_example "$dir/README.md" >generic.c
    ln -s "$CARGO_TARGET_DIR/release/libunwind_${arch}.so" "lib/libunwind-$arch.so.11"
    ln -s "libunwind-$arch.so.11" "lib/libunwind-$arch.so"
    cc -I"$dir/include" generic.c -Llib "-lunwind-$arch" -lunwind -o generic
    LD_LIBRARY_PATH="$scratch/lib" ./generic
done
ptrace=(registry/libunwind-ptrace-cabi-[0-9]*)
ln -s "$CARGO_TARGET_DIR/release/libunwind_ptrace.so" lib/libunwind-ptrace.so.0
ln -s libunwind-ptrace.so.0 lib/libunwind-ptrace.so
cc -std=c11 -O2 -I"${ptrace[0]}/include" "$root/tests/c-abi/test_ptrace.c" \
    "$root/tests/c-abi/x86_64_ptrace_frames.S" -Llib -Wl,-rpath-link,lib \
    -lunwind-ptrace -lunwind-x86_64 -lunwind -o ptrace-walk
LD_LIBRARY_PATH="$scratch/lib" timeout "${PTRACE_TIMEOUT:-120}" ./ptrace-walk
ln -s "$CARGO_TARGET_DIR/release/libunwind_coredump.so" lib/libunwind-coredump.so.0
LD_LIBRARY_PATH="$scratch/lib" python3 "$root/tests/c-abi/coredump_boundaries.py" "$scratch"
printf 'Verified %d Cargo archives.\n' "${#archives[@]}"
