#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Build the x86-64 C libraries for FreeBSD and run the C ABI fixtures that apply there.
# On FreeBSD everything happens on the machine itself. Elsewhere, set FREEBSD_SYSROOT to
# cross-compile with Clang and LLD, and FREEBSD_RUNNER to a command, such as
# `ssh root@host`, that runs its last argument in a shell on a FreeBSD machine.
set -euo pipefail
cd "$(dirname "$0")/.."

target=x86_64-unknown-freebsd
profile=${REUNWIND_PROFILE:-debug}
target_dir=${CARGO_TARGET_DIR:-target}
cargo_args=()
if [[ $profile == release ]]; then cargo_args=(--release); fi

compiler=(cc)
# Rust omits unwind tables on FreeBSD by default when panics abort.
rustflags=-Cforce-unwind-tables=yes
if [[ $(uname -s) != FreeBSD ]]; then
    : "${FREEBSD_SYSROOT:?set it to the root of a FreeBSD amd64 base system}"
    : "${FREEBSD_RUNNER:?set it to a command that runs a shell command on FreeBSD}"
    compiler=(clang --target=x86_64-unknown-freebsd "--sysroot=$FREEBSD_SYSROOT" -fuse-ld=lld)
    export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER=clang
    export CC_x86_64_unknown_freebsd="${compiler[*]}"
    for flag in "${compiler[@]:1}"; do rustflags+=" -Clink-arg=$flag"; done
fi
export CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_RUSTFLAGS="$rustflags${RUSTFLAGS:+ $RUSTFLAGS}"
unset RUSTFLAGS

cargo build --locked --target "$target" "${cargo_args[@]}" -p libunwind-cabi -p libunwind-cabi-x86_64 \
    -p libunwind-ptrace-cabi -p libunwind-coredump-cabi -p libunwind-setjmp-cabi

stage=$target_dir/freebsd-stage
rm -rf "$stage"
mkdir -p "$stage/lib" "$stage/include" "$stage/bin"
scripts/stage-headers.sh "$stage/include"
mkdir "$stage/upstream-test-include"
cp vendor/libunwind/include/compiler.h "$stage/upstream-test-include/"
for soname in libunwind.so.11 libunwind-x86_64.so.11 libunwind-ptrace.so.0 \
    libunwind-coredump.so.0 libunwind-setjmp.so.0; do
    name=${soname%.so.*}
    built=$target_dir/$target/$profile/${name//-/_}
    cp "$built.so" "$stage/lib/$soname"
    ln -s "$soname" "$stage/lib/$name.so"
    cp "$built.a" "$stage/lib/$name.a"
done
scripts/check-symbols.sh "$stage/lib/libunwind.so.11" "$stage/lib/libunwind-x86_64.so.11"
scripts/check-symbols.sh --ptrace "$stage/lib/libunwind-ptrace.so.0"
scripts/check-symbols.sh --coredump "$stage/lib/libunwind-coredump.so.0"
scripts/check-symbols.sh --setjmp-freebsd "$stage/lib/libunwind-setjmp.so.0"

# Also used by build-name-fixtures.sh.
cc() {
    command "${compiler[@]}" "$@"
}

cat >"$stage/run.sh" <<'RUN'
set -eu
cd "$(dirname "$0")/bin"
export LD_LIBRARY_PATH="$PWD/../lib"
RUN
# As on Linux, position-independent programs do not resolve library functions to their own
# PLT entries.
pie=(-fPIE -pie)
# Build a program. usage: compile <name> <arguments of cc>
compile() {
    cc -std=c11 -g -Wall -Wextra -Werror "${pie[@]}" -fno-optimize-sibling-calls \
        -fasynchronous-unwind-tables -pthread -I"$stage/include" "${@:2}" -o "$stage/bin/$1"
}
# Build a fixture and add it to the run. usage: fixture <name> <arguments of the program> -- <arguments of cc>
fixture() {
    local name=$1 args=()
    shift
    while [[ $1 != -- ]]; do
        args+=("$1")
        shift
    done
    shift
    compile "$name" "$@"
    printf '%q ' timeout 300 "./$name" "${args[@]}" >>"$stage/run.sh"
    echo >>"$stage/run.sh"
}

shared=(-L"$stage/lib" -lunwind-x86_64 -lunwind)
static=("$stage/lib/libunwind-x86_64.a" "$stage/lib/libunwind.a")
local_shared=(-DUNW_LOCAL_ONLY -L"$stage/lib" -lunwind)
local_static=(-DUNW_LOCAL_ONLY "$stage/lib/libunwind.a")
tests=tests/c-abi
upstream=vendor/libunwind/tests

fixture test-local -- $tests/test_layout_and_symbols.c "${local_shared[@]}"
fixture test-local-static -- $tests/test_layout_and_symbols.c "${local_static[@]}" \
    -Wl,--export-dynamic-symbol=unw_backtrace2
fixture test-generic -- $tests/test_layout_and_symbols.c "${shared[@]}"
fixture test-generic-static -- $tests/test_layout_and_symbols.c "${static[@]}"
fixture test-perf-probe -- $tests/test_perf_probe.c "${shared[@]}"
fixture test-remote-unwind -- -rdynamic $tests/test_remote_unwind.c \
    $upstream/x64-test-dwarf-expressions.S "${shared[@]}"
fixture upstream-test-init-remote -- -w -I"$stage/upstream-test-include" \
    $upstream/test-init-remote.c "${static[@]}"
fixture test-eh-frame-hdr -- $tests/test_eh_frame_hdr.c "${local_shared[@]}"
fixture test-local-stack "$profile" -- -O2 $tests/test_local_stack.c "$stage/lib/libunwind.a"
cc -O2 -shared -fPIC -fomit-frame-pointer -fasynchronous-unwind-tables \
    -fno-optimize-sibling-calls $tests/unlinked.c -o "$stage/lib/unlinked.so"
fixture test-sigprof ../lib/unlinked.so -- -O2 $tests/test_sigprof.c "${local_shared[@]:1}"
fixture test-phase3-apis -- -fno-omit-frame-pointer $tests/test_phase3_apis.c "${local_shared[@]}"
for variant in local generic; do
    libs=("${local_shared[@]}")
    if [[ $variant == generic ]]; then libs=("${shared[@]}"); fi
    fixture "test-resume-signal-$variant" -- $tests/test_resume_signal.c "${libs[@]}"
    fixture "test-cancel-$variant" -- $tests/test_cancel.c "${libs[@]}"
    fixture "test-dyn-cache-$variant" -- -fno-omit-frame-pointer $tests/test_dyn_cache.c "${libs[@]}"
done
fixture test-debug-frame -- -fno-omit-frame-pointer $tests/test_debug_frame.c \
    $tests/debug_frame_fixture.S "${shared[@]}"
# Clang does not assemble the directives in test_expression_stack.c.
for name in native_cache overlapping_fdes no_frame_header; do
    extra=()
    if [[ $name == overlapping_fdes ]]; then extra=($tests/overlapping_fdes.S); fi
    if [[ $name == no_frame_header ]]; then extra=(-Wl,--no-eh-frame-hdr); fi
    fixture "test-$name" -- "$tests/test_$name.c" "${extra[@]}" "${local_shared[@]}"
done
pie=(-fno-pie)
fixture test-plt-entry -- $tests/test_plt_entry.c "${local_shared[@]}"
pie=(-fPIE -pie)

source scripts/build-name-fixtures.sh
# PATH_MAX is 1024.
build_name_fixtures "$stage/bin" $tests/test_name_lookup.c 3
names=("${NAME_FIXTURES[@]/#"$stage/bin"/.}")
fixture test-name-lookup-local "${names[@]}" -- $tests/test_name_lookup.c "${local_shared[@]}"
fixture test-name-lookup-generic "${names[@]}" -- $tests/test_name_lookup.c "${shared[@]}"
fixture test-name-lookup-generic-static "${names[@]}" -- $tests/test_name_lookup.c "${static[@]}"

for opt in -O0 -O2; do
    setjmp=("$opt" -DUNWIND_LONGJMP $tests/test_setjmp.c)
    fixture "test-setjmp$opt" -- "${setjmp[@]}" -L"$stage/lib" -lunwind-setjmp "${local_shared[@]:1}"
    fixture "test-setjmp-static$opt" -- "${setjmp[@]}" "$stage/lib/libunwind-setjmp.a" "$stage/lib/libunwind.a"
done
fixture upstream-test-setjmp -- -w -I"$stage/upstream-test-include" $upstream/test-setjmp.c \
    -L"$stage/lib" -lunwind-setjmp "${local_shared[@]:1}"

ptrace_sources=($tests/test_ptrace.c $tests/x86_64_ptrace_frames.S)
backend=(-O2 -DPTRACE_BACKEND_TEST "${ptrace_sources[@]}" $tests/x86_64_ptrace_accessors.c)
companion=(-L"$stage/lib" -lunwind-ptrace "${shared[@]}")
fixture ptrace-native -- -O2 -DPTRACE_NATIVE_COMPANION "${ptrace_sources[@]}" "${companion[@]}"
fixture ptrace-shared -- "${backend[@]}" "${companion[@]}"
fixture ptrace-debug-frame -- -DPTRACE_DEBUG_FRAME "${backend[@]}" "${companion[@]}"
fixture ptrace-static -- "${backend[@]}" "$stage/lib/libunwind-ptrace.a" "${static[@]}"
echo 'export PTRACE_TEST_DEBUG_FILE=$PWD/ptrace.debug' >>"$stage/run.sh"
fixture ptrace-debuglink -- -DPTRACE_TEST_DEBUGLINK "${backend[@]}" "${companion[@]}"
objcopy --only-keep-debug "$stage/bin/ptrace-debuglink" "$stage/bin/ptrace.debug"
objcopy --strip-all --add-gnu-debuglink="$stage/bin/ptrace.debug" "$stage/bin/ptrace-debuglink"

compile core-frames -O1 $tests/coredump_frames.c
compile core-walk -O2 $tests/test_coredump.c -L"$stage/lib" -lunwind-coredump "${shared[@]}"
compile core-walk-static -O2 $tests/test_coredump.c "$stage/lib/libunwind-coredump.a" "${static[@]}"
cat >>"$stage/run.sh" <<'RUN'
if [ "$(sysctl -n kern.corefile)" != %N.core ]; then
    echo "ERROR: kern.corefile must have its default value, %N.core" >&2
    exit 1
fi
ulimit -c unlimited
for mode in "" signal; do
    rm -f core-frames.core
    ./core-frames $mode || true
    timeout 300 ./core-walk core-frames.core >walk.txt || { cat walk.txt; exit 1; }
    cat walk.txt
    grep -q signal=1 walk.txt || [ -z "$mode" ]
    timeout 300 ./core-walk-static core-frames.core >walk-static.txt
    cmp walk.txt walk-static.txt
done
RUN

if [[ -n ${FREEBSD_RUNNER:-} ]]; then
    # shellcheck disable=SC2016 # Expanded on the other machine.
    run='dir=$(mktemp -d /tmp/reunwind.XXXXXX) && tar -C "$dir" -xf - && sh "$dir/run.sh"; status=$?; rm -rf "$dir"; exit $status'
    read -ra runner <<<"$FREEBSD_RUNNER"
    tar -C "$stage" -cf - run.sh bin lib | "${runner[@]}" "$run"
else
    sh "$stage/run.sh"
fi
echo "==> FreeBSD C ABI fixtures passed."
