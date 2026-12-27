#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Build the C libraries for FreeBSD and run the C ABI fixtures that apply there.
# On FreeBSD everything happens on the machine itself. Elsewhere, set FREEBSD_SYSROOT to
# cross-compile with Clang and LLD, and FREEBSD_RUNNER to a command, such as
# `ssh root@host`, that runs its last argument in a shell on a FreeBSD machine.
# FREEBSD_TARGET selects x86_64-unknown-freebsd, aarch64-unknown-freebsd,
# riscv64gc-unknown-freebsd, or armv7-unknown-freebsd. Rust has no prebuilt standard library for
# the last two, so building for them needs a nightly toolchain with the rust-src component.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $(uname -s) == FreeBSD ]]; then
    case $(uname -p) in
        amd64) host=x86_64 ;;
        riscv64) host=riscv64gc ;;
        *) host=$(uname -p) ;;
    esac
fi
target=${FREEBSD_TARGET:-${host:-x86_64}-unknown-freebsd}
arch=${target%%-*}
clang_target=$target
cargo=(cargo)
cargo_args=()
packages=(-plibunwind-{ptrace,coredump,setjmp}-cabi)
case $arch in
    x86_64 | aarch64) ;;
    riscv64gc)
        arch=riscv
        clang_target=riscv64-unknown-freebsd
        cargo=(cargo +nightly)
        cargo_args=(-Zbuild-std=core,alloc)
        ;;
    armv7)
        arch=arm
        # LLD needs the Arm EABI version of the target.
        clang_target=armv7-unknown-freebsd-gnueabihf
        cargo=(cargo +nightly)
        cargo_args=(-Zbuild-std=core,alloc)
        ;;
    *)
        echo "ERROR: No fixtures for $target" >&2
        exit 1
        ;;
esac
profile=${REUNWIND_PROFILE:-debug}
target_dir=${CARGO_TARGET_DIR:-target}
if [[ $profile == release ]]; then cargo_args+=(--release); fi
target_variable=${target^^}
target_variable=CARGO_TARGET_${target_variable//-/_}

compiler=(cc)
# Rust omits unwind tables on FreeBSD by default when panics abort.
rustflags=-Cforce-unwind-tables=yes
if [[ $(uname -s) != FreeBSD ]]; then
    : "${FREEBSD_SYSROOT:?set it to the root of a FreeBSD base system}"
    : "${FREEBSD_RUNNER:?set it to a command that runs a shell command on FreeBSD}"
    compiler=(clang "--target=$clang_target" "--sysroot=$FREEBSD_SYSROOT" -fuse-ld=lld)
    export "${target_variable}_LINKER=clang"
    export "CC_${target//-/_}=${compiler[*]}"
    for flag in "${compiler[@]:1}"; do rustflags+=" -Clink-arg=$flag"; done
fi
export "${target_variable}_RUSTFLAGS=$rustflags${RUSTFLAGS:+ $RUSTFLAGS}"
unset RUSTFLAGS

"${cargo[@]}" build --locked --target "$target" "${cargo_args[@]}" -p libunwind-cabi \
    -p "libunwind-cabi-$arch" "${packages[@]}"

stage=$target_dir/freebsd-stage
rm -rf "$stage"
mkdir -p "$stage/lib" "$stage/include" "$stage/bin"
scripts/stage-headers.sh "$stage/include"
mkdir "$stage/upstream-test-include"
cp vendor/libunwind/include/compiler.h "$stage/upstream-test-include/"
sonames=(libunwind.so.11 "libunwind-$arch.so.11")
for package in "${packages[@]}"; do
    package=${package#-p}
    sonames+=("${package%-cabi}.so.0")
done
for soname in "${sonames[@]}"; do
    name=${soname%.so.*}
    built=$target_dir/$target/$profile/${name//-/_}
    cp "$built.so" "$stage/lib/$soname"
    ln -s "$soname" "$stage/lib/$name.so"
    cp "$built.a" "$stage/lib/$name.a"
done
if [[ $arch == x86_64 ]]; then
    scripts/check-symbols.sh "$stage/lib/libunwind.so.11" "$stage/lib/libunwind-x86_64.so.11"
else
    scripts/check-symbols.sh "--$arch-native" "$stage/lib/libunwind.so.11"
    scripts/check-symbols.sh "--$arch-native-generic" "$stage/lib/libunwind-$arch.so.11"
fi
scripts/check-symbols.sh "--ptrace-$arch" "$stage/lib/libunwind-ptrace.so.0"
scripts/check-symbols.sh "--coredump-$arch" "$stage/lib/libunwind-coredump.so.0"
scripts/check-symbols.sh "--setjmp-freebsd-$arch" "$stage/lib/libunwind-setjmp.so.0"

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

shared=(-L"$stage/lib" "-lunwind-$arch" -lunwind)
static=("$stage/lib/libunwind-$arch.a" "$stage/lib/libunwind.a")
# compiler_builtins calls libm when it is built from source.
if [[ ${cargo_args[*]} == *build-std* ]]; then static+=(-lm); fi
local_shared=(-DUNW_LOCAL_ONLY= -L"$stage/lib" -lunwind)
local_static=(-DUNW_LOCAL_ONLY= "$stage/lib/libunwind.a")
tests=tests/c-abi
upstream=vendor/libunwind/tests

cc -O2 -shared -fPIC -fomit-frame-pointer -fasynchronous-unwind-tables \
    -fno-optimize-sibling-calls $tests/unlinked.c -o "$stage/lib/unlinked.so"

x86_64_fixtures() {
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
}

aarch64_fixtures() {
    local name variant libs opt=(-std=gnu11 -O2)
    fixture test-remote -- "${opt[@]}" $tests/test_aarch64_remote.c "${shared[@]}"
    for name in native metadata fpreg signal_fpreg phdr local_only tables plt pac live_vg backtrace layout; do
        fixture "test-aarch64-$name" -- "${opt[@]}" "$tests/test_aarch64_$name.c" "${local_shared[@]}"
    done
    echo './test-aarch64-phdr ../lib/unlinked.so' >>"$stage/run.sh"
    for name in generic native metadata fpreg tables pac; do
        fixture "test-aarch64-$name-generic" -- "${opt[@]}" "$tests/test_aarch64_$name.c" "${shared[@]}"
    done
    fixture test-generic-static -- "${opt[@]}" $tests/test_aarch64_generic.c "${static[@]}"
    for variant in local generic; do
        libs=("${local_shared[@]}")
        if [[ $variant == generic ]]; then libs=("${shared[@]}"); fi
        for name in cache reg_state dynamic; do
            fixture "test-$name-$variant" -- "${opt[@]}" "$tests/test_native_$name.c" "${libs[@]}"
        done
        fixture "test-no-frame-header-$variant" -- "${opt[@]}" $tests/test_no_frame_header.c \
            -Wl,--no-eh-frame-hdr "${libs[@]}"
        fixture "test-debug-frame-$variant" -- "${opt[@]}" $tests/test_find_debug_frame.c \
            $tests/find_debug_frame.S "${libs[@]}"
        fixture "test-cancel-$variant" -- $tests/test_cancel.c "${libs[@]}"
    done
    # aarch64-test-signal-frame and aarch64-test-vg-fallback skip themselves on FreeBSD.
    for name in test-reg-state test-iterate-phdr-reentry test-iterate-phdr-cache-null; do
        fixture "upstream-$name" -- "${opt[@]}" -w -DHAVE_LINK_H -I"$stage/upstream-test-include" \
            "$upstream/$name.c" "${local_shared[@]}"
    done
    fixture upstream-lr-fallback -- "${opt[@]}" -w -I"$stage/upstream-test-include" -I$upstream \
        $upstream/aarch64-test-lr-fallback.c $upstream/aarch64-test-lr-fallback-asm.S "${local_shared[@]}"
    for name in "" -DPTRACE_SIGNED_RA; do
        fixture "ptrace-native$name" -- -O2 -DPTRACE_NATIVE_COMPANION $name $tests/test_ptrace.c \
            $tests/aarch64_ptrace_frames.S -L"$stage/lib" -lunwind-ptrace "${shared[@]}"
    done
    fixture ptrace-static -- -O2 -DPTRACE_NATIVE_COMPANION $tests/test_ptrace.c \
        $tests/aarch64_ptrace_frames.S "$stage/lib/libunwind-ptrace.a" "${static[@]}"
    fixture ptrace-sve -- -O2 $tests/test_aarch64_ptrace_sve.c -L"$stage/lib" -lunwind-ptrace "${shared[@]}"
}

riscv_fixtures() {
    local name variant libs opt=(-std=gnu11 -O2)
    fixture test-remote -- "${opt[@]}" $tests/test_riscv_remote.c "${shared[@]}"
    fixture test-riscv-native -- "${opt[@]}" $tests/test_riscv_native.c "${local_shared[@]}"
    # FreeBSD does not enable vector registers.
    fixture test-riscv-vector-cfi 0 -- "${opt[@]}" $tests/test_riscv_vector_cfi.c "${local_shared[@]}"
    for variant in local generic; do
        libs=("${local_shared[@]}")
        if [[ $variant == generic ]]; then libs=("${shared[@]}"); fi
        for name in riscv_local_abi riscv_signal native64_proc_info native_cache native_reg_state native_dynamic cancel; do
            fixture "test-$name-$variant" -- "${opt[@]}" "$tests/test_$name.c" "${libs[@]}"
        done
        fixture "test-no-frame-header-$variant" -- "${opt[@]}" $tests/test_no_frame_header.c \
            -Wl,--no-eh-frame-hdr "${libs[@]}"
    done
    fixture test-riscv-generic -- "${opt[@]}" $tests/test_riscv_generic.c "${shared[@]}"
    fixture test-riscv-generic-static -- "${opt[@]}" $tests/test_riscv_generic.c "${static[@]}"
    fixture test-riscv-layout -- "${opt[@]}" $tests/test_riscv_layout.c "${shared[@]}"
    for name in Ltest-sig-first-insn test-reg-state test-iterate-phdr-reentry test-iterate-phdr-cache-null; do
        fixture "upstream-$name" -- "${opt[@]}" -w -DHAVE_LINK_H -I"$stage/upstream-test-include" \
            "$upstream/$name.c" "${local_shared[@]}"
    done
    fixture ptrace-native -- -O2 -DPTRACE_NATIVE_COMPANION $tests/test_ptrace.c \
        $tests/riscv64_ptrace_frames.S -L"$stage/lib" -lunwind-ptrace "${shared[@]}"
    fixture ptrace-static -- -O2 -DPTRACE_NATIVE_COMPANION $tests/test_ptrace.c \
        $tests/riscv64_ptrace_frames.S "$stage/lib/libunwind-ptrace.a" "${static[@]}"
}

arm_fixtures() {
    local name variant isa mode libs opt=(-std=gnu11 -O2 -funwind-tables)
    # The public Arm-state capture macro includes PC in STMIA.
    opt+=(-Wno-inline-asm)
    for name in remote remote_vfp; do
        fixture "test-arm-$name" --dwarf-step -- "${opt[@]}" "$tests/test_arm_$name.c" "${shared[@]}"
    done
    for isa in arm thumb; do
        fixture "test-arm-layout-$isa" -- "${opt[@]}" "-m$isa" $tests/test_arm_layout.c
    done
    for variant in local generic; do
        libs=("${local_shared[@]}")
        if [[ $variant == generic ]]; then libs=("${shared[@]}"); fi
        for isa in arm thumb; do
            name=test-arm-native-$variant-$isa
            fixture "$name" --vfp -- "${opt[@]}" "-m$isa" $tests/test_arm_native.c \
                $tests/arm_native_frames.S "${libs[@]}"
            for mode in exidx dwarf; do echo "./$name --$mode" >>"$stage/run.sh"; done
            name=test-arm-resume-$variant-$isa
            fixture "$name" ordinary -- "${opt[@]}" "-m$isa" $tests/test_arm_resume.c \
                $tests/arm_resume_frames.S "${libs[@]}"
            for mode in direct walk caller caller-direct; do echo "./$name $mode" >>"$stage/run.sh"; done
            echo "UNW_ARM_UNWIND_METHOD=1 ./$name second-signal" >>"$stage/run.sh"
            # libunwind-arm.h: METHOD_EXIDX | METHOD_LR.
            for mode in leaf-cant leaf-finish; do
                echo "UNW_ARM_UNWIND_METHOD=12 ./$name $mode" >>"$stage/run.sh"
            done
        done
        for name in arm_metadata native32_bias native_reg_state native_dynamic native_cache cancel; do
            if [[ $name == native_cache ]]; then echo 'export UNW_ARM_UNWIND_METHOD=1' >>"$stage/run.sh"; fi
            fixture "test-$name-$variant" -- "${opt[@]}" -marm "$tests/test_$name.c" "${libs[@]}"
            if [[ $name == native_cache ]]; then echo 'unset UNW_ARM_UNWIND_METHOD' >>"$stage/run.sh"; fi
        done
        echo "UNW_ARM_UNWIND_METHOD=1 ./test-arm_metadata-$variant --range" >>"$stage/run.sh"
        echo "UNW_ARM_UNWIND_METHOD=0 ./test-arm_metadata-$variant --by-ip" >>"$stage/run.sh"
    done
    fixture test-arm-generic -- "${opt[@]}" $tests/test_arm_generic.c "${shared[@]}"
    fixture test-arm-generic-static -- "${opt[@]}" $tests/test_arm_generic.c "${static[@]}"
    for name in Ltest-init-local-signal test-reg-state test-iterate-phdr-reentry test-iterate-phdr-cache-null; do
        libs=("${local_shared[@]}")
        if [[ $name == Ltest-init-local-signal ]]; then libs=("$upstream/$name-lib.c" "${libs[@]}"); fi
        fixture "upstream-$name" -- "${opt[@]}" -marm -w -DHAVE_LINK_H -I"$stage/upstream-test-include" \
            "$upstream/$name.c" "${libs[@]}"
    done
    fixture ptrace-native -- "${opt[@]}" -DPTRACE_NATIVE_COMPANION $tests/test_ptrace.c \
        $tests/arm_ptrace_frames.S -L"$stage/lib" -lunwind-ptrace "${shared[@]}"
    fixture ptrace-static -- "${opt[@]}" -DPTRACE_NATIVE_COMPANION $tests/test_ptrace.c \
        $tests/arm_ptrace_frames.S "$stage/lib/libunwind-ptrace.a" "${static[@]}"
}

setjmp_fixtures() {
    local opt setjmp isa isas=("")
    if [[ $arch == arm ]]; then isas=(-marm -mthumb); fi
    for opt in -O0 -O2; do
        for isa in "${isas[@]}"; do
            # shellcheck disable=SC2206 # An empty instruction set is no argument.
            setjmp=($opt $isa -funwind-tables -DUNWIND_LONGJMP $tests/test_setjmp.c)
            fixture "test-setjmp$opt$isa" -- "${setjmp[@]}" -L"$stage/lib" -lunwind-setjmp "${local_shared[@]:1}"
            fixture "test-setjmp-static$opt$isa" -- "${setjmp[@]}" "$stage/lib/libunwind-setjmp.a" \
                "${static[@]:1}"
            # Every object comes from an archive, so this also shows that libc.a fits in.
            pie=(-static)
            fixture "test-setjmp-full-static$opt$isa" -- "${setjmp[@]}" "$stage/lib/libunwind-setjmp.a" \
                "${static[@]:1}"
            pie=(-fPIE -pie)
        done
    done
    fixture upstream-test-setjmp -- -w -funwind-tables -I"$stage/upstream-test-include" \
        $upstream/test-setjmp.c -L"$stage/lib" -lunwind-setjmp "${local_shared[@]:1}"
}

core_fixtures() {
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
}

"${arch}_fixtures"
setjmp_fixtures
core_fixtures

if [[ -n ${FREEBSD_RUNNER:-} ]]; then
    # shellcheck disable=SC2016 # Expanded on the other machine.
    run='dir=$(mktemp -d /tmp/reunwind.XXXXXX) && tar -C "$dir" -xf - && sh "$dir/run.sh"; status=$?; rm -rf "$dir"; exit $status'
    read -ra runner <<<"$FREEBSD_RUNNER"
    tar -C "$stage" -cf - run.sh bin lib | "${runner[@]}" "$run"
else
    sh "$stage/run.sh"
fi
echo "==> FreeBSD C ABI fixtures passed."
