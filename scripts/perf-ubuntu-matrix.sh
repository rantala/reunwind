#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Differential perf DWARF unwinding against the toolchains and system libraries of
# several Ubuntu releases on x86-64.
#
#   scripts/perf-ubuntu-matrix.sh [release...]
#
# Releases (default: $RELEASES) are processed one at a time. The steps in $STEPS run in
# order, and then what is no longer needed is pruned:
#
#   build    Install gcc, g++, clang, make and, where the archive has them, lld, mold,
#            gold, Go, Rust, musl-gcc and the 32-bit libraries in an ubuntu:<release>
#            container, cached as the image
#            ru-perf-matrix:<release>. Build the workloads in
#            $PROGS that this toolchain can compile. Copy only the programs and the
#            shared objects they load (found with ldd, plus libgcc_s) to
#            $OUT/<release>/rootfs. Absolute symbolic links in the copy are made
#            relative, so that they stay inside it.
#   record   Record each program on the host with `perf record --call-graph dwarf`.
#            Dynamic programs start through the release's own dynamic loader with
#            LD_LIBRARY_PATH in the rootfs. A copy of the loader beside the programs
#            lets those that search next to /proc/self/exe find their plugins. The
#            release's libc, libstdc++, libgcc_s
#            and their CFI are what perf unwinds, and perf sees host paths for every
#            DSO. perf itself starts through the host's loader with --library-path,
#            so that the workload inherits LD_LIBRARY_PATH without an intermediate
#            process. Older perf builds can then replay these recordings without
#            picking a stale libc mapping left by an exec in a wrapper such as env
#            or sh. The summary flags any sample that reaches a C or C++ runtime
#            outside the rootfs. Build IDs are skipped except for programs with a
#            pre-strip symbol map (which record build IDs into perf.data with
#            --no-buildid-cache so compare.py --symbol-map can verify them): for
#            other workloads, collecting build IDs lets perf unwind every sample
#            with libdw, which elfutils 0.190 does not survive for
#            cfi-edge:deref_size.
#   compare  Report every recording with unwind.style=libunwind and the pinned
#            upstream libunwind ($REF_LIB) and reunwind ($RUST_LIB), and compare
#            the callchains sample by sample. With LIBDW=1 (default), also run
#            tools/compare.py with the reference library, which compares libunwind
#            with libdw on the same perf.data. A program:scenario entry also gets
#            that scenario's expected callchain checked with both libraries.
#            The two stack_dump controls must pass. Report other differences
#            for inspection, including known deviations from libunwind.
#   prune    (after compare, unless KEEP=1) Delete the recordings and reports of programs
#            with nonempty, matching reports and successful scenario checks,
#            and the rootfs once no recording needs it.
#
# The summary goes to $OUT/summary.txt. Differing samples are in
# $OUT/<release>/cmp/<program>.diff. Building requires Docker but not root on the
# host. Everything runs at idle CPU and I/O priority, with one container and one
# recording at a time. Remove the cached toolchain images with
# `docker image rm ru-perf-matrix:<release>`.
#
# Environment:
#   RELEASES  default "16.04 18.04 20.04 22.04 24.04 25.10 26.04 26.10 devel"
#   OUT       output directory (default /tmp/ru-ubuntu-matrix)
#   PERF      perf built with libunwind and libdw (default /tmp/perf-reunwind-build/perf)
#   REF_LIB   directory with the reference libunwind.so.11 (default /tmp/perfdiff/ref-lib)
#   RUST_LIB  directory with reunwind's libunwind.so.11
#             (default ${CARGO_TARGET_DIR:-target}/abi-stage/lib from verify-phase0.sh)
#   PROGS     perf-backtrace-test-progs checkout, as an absolute path
#             (default: the submodule vendor/perf-backtrace-test-progs)
#   STEPS     default "build record compare"
#   PROGRAMS  only these entries, each a program or program:scenario
#             (default: everything the release can build)
#   SCENARIO_ROUNDS  rounds for the program:scenario entries (default 40)
#   ROUNDS FREQ STACK EVENT MMAP_PAGES   recording parameters (defaults 1, 499, 65528,
#             cycles:u, 512; perf's default 129 pages lose samples with 64 KiB stack dumps)
#   JOBS      parallel reports in the compare step (default 1)
#   BUILD_CPUS  CPUs for the build container (default 4)
#   REBUILD=1   rebuild the rootfs even if it exists. Remove an image cached before
#               this script gained a toolchain package, or its programs are missing.
#   LIBDW=0     skip the extra libdw report (scenario checks still use libdw)
#   KEEP=1      keep every recording, report, and rootfs
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SELF="$ROOT/scripts/$(basename "$0")"

export RELEASES=${RELEASES:-16.04 18.04 20.04 22.04 24.04 25.10 26.04 26.10 devel}
export OUT=${OUT:-/tmp/ru-ubuntu-matrix}
export PERF=${PERF:-/tmp/perf-reunwind-build/perf}
export REF_LIB=${REF_LIB:-/tmp/perfdiff/ref-lib}
export RUST_LIB=${RUST_LIB:-${CARGO_TARGET_DIR:-$ROOT/target}/abi-stage/lib}
export PROGS=${PROGS:-$ROOT/vendor/perf-backtrace-test-progs}
export STEPS=${STEPS:-build record compare}
export PROGRAMS=${PROGRAMS:-}
export ROUNDS=${ROUNDS:-1}
export SCENARIO_ROUNDS=${SCENARIO_ROUNDS:-40}
export FREQ=${FREQ:-499}
export STACK=${STACK:-65528}
# perf-backtrace-test-progs/tools/run.sh: the saved return address occupies
# bytes 4088..4095. The short recording must end immediately before it.
SHORT_STACK=4088
export EVENT=${EVENT:-cycles:u}
export MMAP_PAGES=${MMAP_PAGES:-512}
export JOBS=${JOBS:-1}
export BUILD_CPUS=${BUILD_CPUS:-4}
export REBUILD=${REBUILD:-}
export LIBDW=${LIBDW:-1}
export KEEP=${KEEP:-}
IMAGE_REPO=ru-perf-matrix

# All work, including the extraction of build results, runs at idle priority.
renice -n 19 -p $$ >/dev/null 2>&1 || true
ionice -c 3 -p $$ >/dev/null 2>&1 || true

# Programs built in every release where the toolchain manages, grouped into sets for
# the summary. A name after a colon is the scenario to record instead of the program's
# default workload. Scenarios that need breakpoint events are left out. Programs that execute another image are left out, because the new
# image would start with the host's loader.
C_PROGS="c-gcc-O0 c-gcc-O1 c-gcc-O2 c-gcc-O3 c-gcc-Os c-gcc-Og
c-clang-O0 c-clang-O1 c-clang-O2 c-clang-O3 c-clang-Os c-clang-Oz
c-gcc-O2-fp c-clang-O2-fp c-gcc-O2-nopie c-gcc-O2-debugframe c-gcc-O2-debugframe-split
c-gcc-O2-debugframe-gz c-gcc-O2-fp-nocfi c-gcc-O2-lto c-clang-O2-lto
c-gcc-O2-gold c-gcc-O2-lld c-gcc-O2-mold c-gcc-O2-xonly-mold c-gcc-O2-debugframe-mold
c-gcc-O2-no-eh-frame-hdr c-gcc-O2-stripped c-clang-O2-gas c-clang-O2-lld
c-clang-O2-bbsections c-gcc-O2-minidebuginfo c-gcc-O2-align8-buildid
c-gcc-O2-debugframe-zlib-gnu c-gcc-O2-debugframe-zstd c-gcc-O2-debugframe-dwarf4
c-gcc-O2-debugframe-dwarf5 c-gcc-O2-debugframe-mold-objcopy c-gcc-O2-sectionless-bfd
c-gcc-O2-cfi-exe c-gcc-O2-cfi-dso c-gcc-O2-base-exe c-gcc-O2-base-dso
c-gcc-O2:c_signal c-gcc-O2:c_pthread c-gcc-O2:c_pthreads c-gcc-O2:c_shlib"
STATIC_PROGS="c-gcc-O2-static c-gcc-O2-static-mold c-gcc-O2-static-pie c-gcc-O2-static-hdr-bfd"
CORNER_PROGS="corner-gcc-O0 corner-gcc-O1 corner-gcc-O2 corner-gcc-O3 corner-gcc-Os corner-gcc-Og
corner-clang-O0 corner-clang-O1 corner-clang-O2 corner-clang-O3 corner-clang-Os corner-clang-Oz
corner-gcc-O2-fp corner-gcc-O2-debugframe corner-gcc-O2-fp-nocfi corner-gcc-O2-mold
corner-gcc-O2-stackclash"
CPP_PROGS="cpp-gcc-O0 cpp-gcc-O1 cpp-gcc-O2 cpp-gcc-O3 cpp-gcc-Os
cpp-clang-O0 cpp-clang-O1 cpp-clang-O2 cpp-clang-O3 cpp-clang-Os pthread-cancel"
RUST_PROGS="rust-debug rust-opt1 rust-release rust-opts rust-lto rust-release-fp"
GO_PROGS="go go-noopt gocgo"
MISC_PROGS="fault-entry splitstack-gcc splitstack-gcc-control dynamic-corner cfi-cycle
frame-sframe-mixed frame-sframe-only
dynamic-corner:jit_fp dynamic-corner:jit_nofp dynamic-corner:plain_dso inlines-cpp:cpp_inlines
noncontig-dso:noncontig_dso dso-reuse:dso_reuse cache-stress:cache_stress
ifunc-lazy:ifunc_lazy ifunc-lazy:ifunc_eager second-rx-segment:second_rx second-rx-control:second_rx
sig-nested:sig_nested sig-nested:swapcontext sig-nested:siglongjmp sig-nested:siglongjmp_same
libgcc-unwind:unwind_backtrace libgcc-unwind:unwind_search fallback-edge:sa_restorer
fp-stride-limit:mixed_cfi fp-stride-over:mixed_cfi fp-stride-control:mixed_cfi
fp-altstack:fp_altstack fp-altstack-control:fp_altstack fp-chain:fp_chain
fp-chain-control:fp_chain noreturn-end:noreturn_end"
# Hand-written call frame information: encodings, expressions and damaged indexes.
CFI_PROGS="cfi-edge:signal_entry cfi-edge:reg_ra cfi-edge:val_offset cfi-edge:deref_size
cfi-edge:def_cfa_after_expr cfi-edge:deep_state cfi-edge:fde_boundary cfi-edge:stack_dump
cfi-edge:stack_dump_short
cfi-edge-debugframe:signal_entry cfi-edge-debugframe:reg_ra cfi-edge-debugframe:val_offset
cfi-edge-debugframe:deref_size cfi-edge-debugframe:def_cfa_after_expr cfi-edge-debugframe:deep_state
cfi-expr-edge:expr_bra cfi-expr-edge:expr_addr cfi-expr-edge:cfa_exotic
cfi-expr-edge-split:expr_bra cfi-expr-edge-split:expr_addr cfi-expr-edge-split:cfa_exotic
cfi-reg-expr:expr_rip cfi-reg-expr:val_expr_rip cfi-reg-expr:val_expr_reg
cfi-reg-expr:val_expr_reg_opreg cfi-reg-expr:reg_chain
cfi-encoding-edge:restore cfi-encoding-edge:loop_ok cfi-encoding-edge:skip_end
cfi-encoding-edge:steps_over cfi-encoding-edge:stack_mid cfi-encoding-edge:stack_over
cfi-encoding-edge:eh_aug cfi-encoding-edge:zpr_uleb cfi-encoding-edge:sdata2
cfi-encoding-edge:aligned cfi-encoding-edge:expr_mod cfi-encoding-edge:div_zero
cfi-encoding-edge:mod_zero cfi-encoding-edge:code_align cfi-encoding-edge:ra_column
cfi-encoding-edge:data_align cfi-encoding-edge:cie_v3 cfi-encoding-edge:extended
cfi-encoding-edge:unaligned_cfa cfi-pcrel-sleb:pcrel_sleb cfi-pcrel-sleb:pcrel_sdata4
cfi-realign:realign_regs cfi-realign-control:realign_regs
cfi-register-swap:reg_swap cfi-register-stack:reg_swap cfi-setloc-debugframe:setloc_debugframe
cfi-sized-aug:sized_aug cfi-dwarf64:mixed_cfi
cfi-bridge-control:mixed_cfi cfi-bridge-fp:mixed_cfi cfi-bridge-frameless:mixed_cfi
cfi-debug-bridge-eh:mixed_cfi cfi-debug-bridge-both:mixed_cfi cfi-debug-bridge-hole:mixed_cfi
cfi-debug-bridge-side:mixed_cfi
fde-nested:fde_nested fde-nested:fde_nested_tail fde-nested-control:fde_nested
fde-nested-control:fde_nested_tail fde-nested-nohdr-inner:fde_nested
fde-nested-nohdr-inner:fde_nested_tail fde-nested-nohdr-outer:fde_nested
fde-nested-nohdr-outer:fde_nested_tail fde-overlap:fde_overlap fde-zero-range:mixed_cfi
eh-hdr-control:mixed_cfi eh-hdr-unsorted:mixed_cfi eh-hdr-short:mixed_cfi eh-hdr-long:mixed_cfi
eh-hdr-version:mixed_cfi eh-hdr-pcrel:mixed_cfi eh-hdr-datarel:mixed_cfi
eh-hdr-tombstone:mixed_cfi eh-tombstone-control:mixed_cfi eh-tombstone-far:mixed_cfi
eh-mold-empty-fde:mixed_cfi
eh-split-phdr-control:mixed_cfi eh-split-phdr-sstrip:mixed_cfi eh-omit-table:mixed_cfi
frame-lld-near:frame_lld frame-lld-id32:frame_lld frame-lld-wide:frame_lld frame-lld-far:frame_lld"
M32_PROGS="c-gcc-O2-m32 c-clang-O2-m32 c-gcc-O2-fp-m32 c-gcc-O2-debugframe-m32
c-gcc-O2-debugframe-split-m32 c-gcc-O2-debugframe-gz-m32
corner-gcc-O2-m32 corner-clang-O2-m32 corner-gcc-O2-fp-m32
c-gcc-O2-m32:c_signal c-gcc-O2-m32:c_shlib
edge-m32:ebp_zero_outer edge-m32:pc_thunk edge-m32:pc_thunk_nocfi edge-m32:vdso_syscall
edge-m32:x86_sa_restorer edge-m32:x86_sa_restorer_adj
datarel-m32:datarel datarel-m32:pcrel"
MUSL_PROGS="c-musl-O2 c-musl-O2:c_signal c-musl-O2:c_pthread c-musl-O2:c_shlib"
export ALL_PROGS
ALL_PROGS=$(echo $C_PROGS $STATIC_PROGS $CORNER_PROGS $CPP_PROGS $RUST_PROGS $GO_PROGS $MISC_PROGS \
    $CFI_PROGS $M32_PROGS $MUSL_PROGS)

program_set() {
    local p=$1 set
    for set in C STATIC CORNER CPP RUST GO MISC CFI M32 MUSL; do
        local list="${set}_PROGS"
        case " $(echo ${!list}) " in *" $p "*)
            echo "$set" | tr 'A-Z' 'a-z'
            return
            ;;
        esac
    done
    echo other
}

# Runs inside the container as root: install the toolchain.
INSTALL_SCRIPT='
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! apt-get update; then
    # End-of-life releases move to old-releases.ubuntu.com.
    sed -i -E "s#https?://(archive|security)\.ubuntu\.com#http://old-releases.ubuntu.com#g" \
        /etc/apt/sources.list /etc/apt/sources.list.d/*.sources 2>/dev/null
    apt-get update || exit 1
fi
apt-get install -y --no-install-recommends gcc g++ clang make binutils libc6-dev || exit 1
for p in lld mold binutils-gold golang-go rustc cargo gcc-multilib g++-multilib musl-tools llvm \
    python3 xz-utils zstd; do
    apt-get install -y --no-install-recommends "$p" || echo "optional package $p unavailable"
done
apt-get clean
rm -rf /var/lib/apt/lists/*
'

# Runs inside the container as root: build into /work/bin and stage the programs, the
# shared objects they load, and a description of the release in /stage.
BUILD_SCRIPT='
set -uo pipefail
mkdir -p /work/build /work/bin
tar -C /src --exclude=./bin --exclude=./build --exclude=./data --exclude=./.git -cf - . |
    tar -C /work -xf -
cd /work
# Cargo.lock version 4 needs cargo 1.78; the workload has no dependencies.
rm -f src/rust/Cargo.lock
# -buildvcs exists from Go 1.18.
cat >build/go <<EOF
#!/bin/sh
for a; do
    shift
    if [ "\$a" != -buildvcs=false ] || go help build | grep -q buildvcs; then set -- "\$@" "\$a"; fi
done
exec go "\$@"
EOF
chmod +x build/go
# musl-gcc links without the .eh_frame_hdr index that gcc on Alpine asks for.
cat >build/musl-gcc <<EOF
#!/bin/sh
exec musl-gcc "\$@" -Wl,--eh-frame-hdr
EOF
chmod +x build/musl-gcc
files=$(for p in $PROGRAMS_TO_BUILD; do echo ${p%%:*}; done | sort -u)
targets=""
for p in $files; do targets="$targets bin/$p"; done
nice -n 19 make -k -j"$(nproc)" GO=/work/build/go MUSL_CC=/work/build/musl-gcc \
    $targets >build/make.log 2>&1
# Without C++20 coroutines, build the C++ workload without its coroutine scenario.
sed -e "/#include <coroutine>/d" -e "/^struct Task {/,/^int main/{/^int main/!d}" \
    -e "/scenario_coroutine();/d" src/cpp/workload.cpp >build/workload-nocoro.cpp
for p in $files; do
    case $p in cpp-*) ;; *) continue ;; esac
    [ -x bin/$p ] && continue
    cxx=g++
    case $p in cpp-clang-*) cxx=clang++ ;; esac
    opt=-${p##*-}
    for std in c++20 c++2a c++17 c++14 c++11; do
        if nice -n 19 $cxx -std=$std $opt -g -pthread -o bin/$p build/workload-nocoro.cpp \
            >>build/make.log 2>&1; then
            echo "$p: built without the coroutine scenario (-std=$std)" >>build/notes.txt
            break
        fi
    done
done
for p in $PROGRAMS_TO_BUILD; do
    [ -x bin/${p%%:*} ] && echo $p
done >programs.txt
{
    echo "release: $(. /etc/os-release && echo "$VERSION_ID $VERSION_CODENAME")"
    echo "glibc: $(ldd --version | head -n1)"
    echo "gcc: $(gcc --version | head -n1)"
    echo "clang: $(clang --version | head -n1)"
    echo "binutils: $(ld --version | head -n1)"
    echo "lld: $(ld.lld --version 2>/dev/null | head -n1)"
    echo "mold: $(mold --version 2>/dev/null | head -n1)"
    echo "go: $(go version 2>/dev/null)"
    echo "rustc: $(rustc --version 2>/dev/null)"
} >toolchain.txt
# Shared objects: what ldd lists for each program, and libgcc_s, which glibc and
# libstdc++ open at run time.
libs=$({
    for f in bin/*; do
        ldd "$f" 2>/dev/null | awk "\$2 == \"=>\" && \$3 ~ /^\\// { print \$3 } \$1 ~ /^\\// { print \$1 }"
    done
    ldconfig -p | awk "\$1 == \"libgcc_s.so.1\" && /x86-64/ { print \$NF }"
} | sort -u)
loaders=$(for p in $files; do
    readelf -l bin/$p 2>/dev/null | sed -n "s/.*Requesting program interpreter: \(.*\)]\$/\1/p"
done | sort -u)
# Stage each file and every symbolic link on the way to it, with canonical directories,
# plus the directory links of merged-/usr releases.
for f in /lib64/ld-linux-x86-64.so.2 $loaders $libs; do
    n=0
    while [ $n -lt 16 ]; do
        echo "$(readlink -f "$(dirname "$f")")/$(basename "$f")"
        [ -L "$f" ] || break
        t=$(readlink "$f")
        case $t in /*) f=$t ;; *) f=$(dirname "$f")/$t ;; esac
        n=$((n + 1))
    done
done >build/stage.list
for d in /lib /lib32 /lib64 /bin; do [ -L $d ] && echo $d; done >>build/stage.list
for f in $libs; do readlink -f "$(dirname "$f")"; done | awk "!seen[\$0]++" >libdirs.txt
mkdir -p /stage/work
cp -a bin programs.txt toolchain.txt libdirs.txt build/make.log /stage/work/
[ -f build/notes.txt ] && cp build/notes.txt /stage/work/
for f in build/frame/*.syms.json; do
    [ -f "$f" ] || continue
    mkdir -p /stage/work/symmaps
    cp "$f" /stage/work/symmaps/
done
sort -u build/stage.list | tar -cf - -T - 2>/dev/null | tar -C /stage -xf -
find /stage -type l -lname "/*" | while read -r link; do
    ln -sfnr "/stage$(readlink "$link")" "$link"
done
'

ensure_image() {
    local rel=$1 image=$IMAGE_REPO:$1 ctr=ru-perf-matrix-install-$1
    if docker image inspect "$image" >/dev/null 2>&1; then
        return
    fi
    docker rm -f "$ctr" >/dev/null 2>&1 || true
    if ! docker run --platform linux/amd64 --name "$ctr" "ubuntu:$rel" \
        bash -c "$INSTALL_SCRIPT" >"$OUT/$rel/install.log" 2>&1; then
        docker rm -f "$ctr" >/dev/null 2>&1 || true
        echo "$rel: toolchain installation failed, see $OUT/$rel/install.log" >&2
        return 1
    fi
    docker commit "$ctr" "$image" >/dev/null || return 1
    docker rm "$ctr" >/dev/null
}

remove_tree() {
    if [ -e "$1" ]; then
        chmod -R u+w "$1"
        rm -rf "$1"
    fi
}

build_release() {
    local rel=$1 dir=$OUT/$1 ctr=ru-perf-matrix-build-$1 progs f
    mkdir -p "$dir"
    if [ -f "$dir/rootfs/work/programs.txt" ] && [ -z "$REBUILD" ]; then
        echo "$rel: reusing $dir/rootfs"
        cp "$dir/rootfs/work/programs.txt" "$dir/programs.txt" || return 1
        if [ -d "$dir/rootfs/work/symmaps" ] && [ ! -d "$dir/symmaps" ]; then
            cp -a "$dir/rootfs/work/symmaps" "$dir/symmaps"
        fi
        # A rootfs built before this script staged symbol maps has none.
        if grep -Eq '^eh-split-phdr-sstrip(:|$)' "$dir/rootfs/work/programs.txt" &&
            [ -z "$(symbol_map_of "$rel" eh-split-phdr-sstrip)" ]; then
            echo "$rel: no symbol map for eh-split-phdr-sstrip, rebuild with REBUILD=1" >&2
        fi
        return
    fi
    echo "$rel: building"
    ensure_image "$rel" || return 1
    progs=${PROGRAMS:-$ALL_PROGS}
    docker rm -f "$ctr" >/dev/null 2>&1 || true
    if ! docker run --platform linux/amd64 --cpus "$BUILD_CPUS" --name "$ctr" -v "$PROGS:/src:ro" \
        -e PROGRAMS_TO_BUILD="$(echo $progs)" "$IMAGE_REPO:$rel" \
        bash -c "$BUILD_SCRIPT" >"$dir/build.log" 2>&1; then
        docker rm -f "$ctr" >/dev/null 2>&1 || true
        echo "$rel: build failed, see $dir/build.log" >&2
        return 1
    fi
    remove_tree "$dir/rootfs"
    mkdir -p "$dir/rootfs"
    if ! docker cp "$ctr:/stage" - | tar -x -C "$dir/rootfs" --no-same-owner --strip-components=1; then
        docker rm "$ctr" >/dev/null
        remove_tree "$dir/rootfs"
        return 1
    fi
    docker rm "$ctr" >/dev/null
    # Keep the build description beside the rootfs, which pruning may remove.
    for f in programs.txt toolchain.txt make.log notes.txt; do
        [ ! -f "$dir/rootfs/work/$f" ] || cp "$dir/rootfs/work/$f" "$dir/$f"
    done
    remove_tree "$dir/symmaps"
    [ ! -d "$dir/rootfs/work/symmaps" ] || cp -a "$dir/rootfs/work/symmaps" "$dir/symmaps"
    if [ ! -s "$dir/rootfs/work/programs.txt" ]; then
        echo "$rel: nothing built, see $dir/build.log" >&2
        return 1
    fi
    echo "$rel: built $(wc -l <"$dir/rootfs/work/programs.txt") programs"
}

interp() {
    readelf -l "$1" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p'
}

# Library path of a release rootfs, in host paths.
release_libpath() {
    local root=$OUT/$1/rootfs d path=
    while read -r d; do
        path=${path:+$path:}$root$d
    done <"$root/work/libdirs.txt"
    echo "$path"
}

symbol_map_of() {
    local rel=$1 base=${2%%:*} f
    for f in "$OUT/$rel/symmaps/$base.syms.json" "$OUT/$rel/rootfs/work/symmaps/$base.syms.json"; do
        if [ -f "$f" ]; then
            echo "$f"
            return
        fi
    done
}

clear_reports() {
    local dir=$1 p=$2
    rm -f "$dir/cmp/$p.diff" "$dir/cmp/$p".{ref,rust}.{txt,err,status}
}

clear_results() {
    local dir=$1 p=$2
    clear_reports "$dir" "$p"
    rm -f "$dir/cmp/$p.summary" "$dir/cmp/$p".{ref,rust}.chain{,.status} "$dir/libdw/$p.txt"
}

record_one() {
    local rel=$1 p=${2/:/.} root=$OUT/$1/rootfs dir=$OUT/$1 bin loader beside libpath='' workload status
    local buildid_arg=--no-buildid stack=$STACK
    if [[ $2 == cfi-edge:stack_dump_short ]]; then stack=$SHORT_STACK; fi
    bin=$root/work/bin/${2%%:*}
    mkdir -p "$dir/data"
    # Invalidate an earlier pass even if the loader check fails before perf
    # starts. Preserve the previous capture as perf record would.
    clear_results "$dir" "$p"
    if [ -e "$dir/data/$p.data" ]; then mv "$dir/data/$p.data" "$dir/data/$p.data.old"; fi
    workload=("$bin" "$ROUNDS")
    [[ $2 != *:* ]] || workload=("$bin" "$SCENARIO_ROUNDS" "${2#*:}")
    if [ -n "$(interp "$bin")" ]; then
        loader=$(readlink -f "$root$(interp "$bin")")
        case $loader in "$root"/*) ;; *)
            echo "$rel/$p: loader $loader is outside $root" >"$dir/data/$p.rec.err"
            echo 1 >"$dir/data/$p.rec.status"
            return
            ;;
        esac
        libpath=$(release_libpath "$rel")
        beside=$root/work/bin/$(basename "$loader")
        [ -e "$beside" ] || cp "$loader" "$beside"
        workload=("$beside" "${workload[@]}")
    fi
    if [ -n "$(symbol_map_of "$rel" "$2")" ]; then
        # compare.py --symbol-map verifies the recorded build ID.
        buildid_arg=--no-buildid-cache
    fi
    # The workload inherits LD_LIBRARY_PATH, which unlike --library-path also survives
    # corner's fork+execv; perf gets its libunwind through --library-path instead.
    status=0
    LD_LIBRARY_PATH=$libpath "$PERF_LOADER" --library-path "$REF_LIB" "$PERF" record -q \
        "$buildid_arg" -m "$MMAP_PAGES" -e "$EVENT" -F "$FREQ" --call-graph "dwarf,$stack" \
        -o "$dir/data/$p.data" -- "${workload[@]}" >/dev/null 2>"$dir/data/$p.rec.err" || status=$?
    echo "$status" >"$dir/data/$p.rec.status"
}

compare_one() {
    local rel=$1 p=${2/:/.} dir=$OUT/$1 lib name status
    local data=$dir/data/$p.data cmp=$dir/cmp
    mkdir -p "$cmp"
    # Pruning a pass removes both files. Leave its reports intact on replay.
    if [[ ! -e $data && ! -e $dir/data/$p.rec.status ]] && passed "$dir" "$2"; then return 0; fi
    clear_results "$dir" "$p"
    [ -s "$data" ] || return 0
    for name in ref rust; do
        lib=$REF_LIB
        [ "$name" = rust ] && lib=$RUST_LIB
        status=0
        PERF_CONFIG=$OUT/perfconfig LD_LIBRARY_PATH=$lib "$PERF" script --ns -i "$data" \
            -F tid,time,ip,sym,symoff,dso >"$cmp/$p.$name.txt" 2>"$cmp/$p.$name.err" || status=$?
        echo "$status" >"$cmp/$p.$name.status"
    done
    diff "$cmp/$p.ref.txt" "$cmp/$p.rust.txt" |
        "$ROOT/scripts/annotate-unwind-steps.sh" "$cmp/$p.rust.err" >"$cmp/$p.diff" || true
    python3 -I - "$rel" "$p" "$(program_set "$2")" "$cmp" "$OUT/$rel/rootfs" \
        "$(cat "$dir/data/$p.rec.status" 2>/dev/null || echo 0)" >"$cmp/$p.summary" <<'PY'
import os
import re
import sys

rel, prog, pset, cmp, root, srec = sys.argv[1:]

def samples(name):
    with open(os.path.join(cmp, f"{prog}.{name}.txt"), errors="replace") as f:
        report = f.read()
    # perf still prints TIDs and timestamps when every callchain was
    # discarded. Keep the capture if neither library produced a frame.
    if not re.search(r"^\t[ \t]*[0-9a-fA-F]+[ \t]+\S+", report, re.M):
        return []
    return [s for s in report.split("\n\n") if s.strip()]

ref, rust = samples("ref"), samples("rust")
n = max(len(ref), len(rust))
differ = sum(1 for i in range(n) if i >= len(ref) or i >= len(rust) or ref[i] != rust[i])
status = {}
for name in ("ref", "rust"):
    with open(os.path.join(cmp, f"{prog}.{name}.status")) as f:
        status[name] = f.read().strip()
# Every C/C++ runtime library that a sample reaches must come from the release.
runtime = re.compile(r"/(ld-[^/]*\.so[^/]*|lib(c|m|dl|pthread|rt|stdc\+\+|gcc_s)[-.][^/]*)$")
foreign = set()
for chain in ref + rust:
    for line in chain.splitlines()[1:]:
        m = re.search(r"\(([^()]+)\)\s*$", line)
        if m and runtime.search(m.group(1)) and not m.group(1).startswith(root + "/"):
            foreign.add(m.group(1))
print(rel, prog, pset, n, differ, srec, status["ref"], status["rust"], len(foreign),
      ",".join(sorted(foreign)) or "-")
PY
    # Compare-only runs can reuse a capture made with the wrong stack size.
    if [[ $2 == cfi-edge:stack_dump_short ]] &&
        ! LD_LIBRARY_PATH=$REF_LIB "$PERF" evlist -v -i "$data" |
        grep -E "sample_stack_user: $SHORT_STACK(,|$)" >/dev/null; then
        for name in ref rust; do
            echo "$p: expected a $SHORT_STACK-byte stack dump, record again" >"$cmp/$p.$name.chain"
            echo 1 >"$cmp/$p.$name.chain.status"
        done
        return
    fi
    local symmap symmap_args=()
    symmap=$(symbol_map_of "$rel" "$2")
    [ -z "$symmap" ] || symmap_args=(--symbol-map "$symmap")
    if [[ $2 == *:* ]]; then
        for name in ref rust; do
            lib=$REF_LIB
            [ "$name" = rust ] && lib=$RUST_LIB
            status=0
            LD_LIBRARY_PATH=$lib python3 -I "$PROGS/tools/compare.py" --perf "$PERF" \
                "${symmap_args[@]}" --scenario "${2#*:}" "$data" \
                >"$cmp/$p.$name.chain" 2>&1 || status=$?
            echo "$status" >"$cmp/$p.$name.chain.status"
        done
    fi
    if [ "$LIBDW" != 0 ]; then
        mkdir -p "$dir/libdw"
        LD_LIBRARY_PATH=$REF_LIB python3 -I "$PROGS/tools/compare.py" --perf "$PERF" \
            "${symmap_args[@]}" "$data" >"$dir/libdw/$p.txt" 2>&1 || true
    fi
}

passed() {
    local dir=$1 p=${2/:/.} n differ srec sref srust nforeign name
    [ -s "$dir/cmp/$p.summary" ] || return 1
    read -r _ _ _ n differ srec sref srust nforeign _ <"$dir/cmp/$p.summary"
    [[ $n -gt 0 && $differ == 0 && $srec == 0 && $sref == 0 && $srust == 0 && $nforeign == 0 ]] || return 1
    if [[ $2 == *:* ]]; then
        # Two identical callchains can both violate the workload's contract.
        for name in ref rust; do
            grep -qx 0 "$dir/cmp/$p.$name.chain.status" || return 1
        done
    fi
}

finish_release() {
    local rel=$1 dir=$OUT/$1 entry p all_passed=1
    for entry in "${selected[@]}"; do
        p=${entry/:/.}
        if ! passed "$dir" "$entry"; then
            all_passed=0
            if [[ $entry == cfi-edge:stack_dump || $entry == cfi-edge:stack_dump_short ]]; then
                echo "$rel/$entry: stack dump check failed" >&2
                failed=1
            fi
        elif [ ! -e "$dir/data/$p.data" ]; then
            pruned+=("$rel/$entry")
            continue
        elif [ -z "$KEEP" ]; then
            rm -f "$dir/data/$p.data" "$dir/data/$p.rec.status"
            clear_reports "$dir" "$p"
            [ -s "$dir/data/$p.rec.err" ] || rm -f "$dir/data/$p.rec.err"
        fi
        cat "$dir/cmp/$p.summary" 2>/dev/null ||
            echo "$rel $p $(program_set "$entry") 0 0 norecord - - 0 -"
    done >>"$OUT/summary.raw"
    if [[ -z $KEEP && $all_passed == 1 ]] && ! compgen -G "$dir/data/*.data" >/dev/null &&
        ! compgen -G "$dir/data/*.rec.status" >/dev/null; then
        remove_tree "$dir/rootfs"
    fi
}

# Internal entry point for xargs.
if [ "${1:-}" = __compare ]; then
    compare_one "$2" "$3"
    exit
fi

[ $# -eq 0 ] || RELEASES="$*"
tools=(readelf python3)
if [[ " $STEPS " == *" build "* ]]; then tools+=(docker); fi
if [[ " $STEPS " == *" record "* || " $STEPS " == *" compare "* ]]; then tools+=(cmp); fi
for tool in "${tools[@]}"; do
    command -v "$tool" >/dev/null || {
        echo "ERROR: $tool not found" >&2
        exit 1
    }
done
if [ ! -e "$PROGS/Makefile" ]; then
    echo "ERROR: no test programs in $PROGS. Run git submodule update --init vendor/perf-backtrace-test-progs or set PROGS." >&2
    exit 1
fi
if [[ " $STEPS " == *" record "* || " $STEPS " == *" compare "* ]]; then
    unset LD_PRELOAD
    PERF_LOADER=$(interp "$PERF") || true
    if [ -z "$PERF_LOADER" ]; then
        echo "ERROR: $PERF has no program interpreter" >&2
        exit 1
    fi
    # A perf linked to the system libunwind can ignore both .so.11 trees.
    # Ask its loader to resolve the same dependencies as each replay.
    for lib in "$REF_LIB" "$RUST_LIB"; do
        loaded=$(LC_ALL=C LD_LIBRARY_PATH=$lib "$PERF_LOADER" --list "$PERF")
        for so in libunwind.so.11 libunwind-x86_64.so.11; do
            path=$(awk -v so="$so" '$1 == so && $2 == "=>" {
                sub(/^.*=> /, ""); sub(/ \(0x[[:xdigit:]]+\)$/, ""); print
            }' <<<"$loaded")
            if [[ ! $path -ef $lib/$so ]]; then
                echo "ERROR: $PERF did not load $so from $lib" >&2
                exit 1
            fi
            if [[ $lib == "$RUST_LIB" ]] && cmp -s "$REF_LIB/$so" "$RUST_LIB/$so"; then
                echo "ERROR: REF_LIB and RUST_LIB point to the same $so" >&2
                exit 1
            fi
        done
    done
fi
mkdir -p "$OUT"
printf '[unwind]\n\tstyle = libunwind\n' >"$OUT/perfconfig"

select_programs() {
    local rel=$1 p
    if [ ! -s "$OUT/$rel/programs.txt" ]; then
        echo "$rel: missing or empty programs.txt, run the build step" >&2
        return 1
    fi
    selected=()
    while read -r p; do
        if [ -z "$PROGRAMS" ] || [[ " $PROGRAMS " == *" $p "* ]]; then
            selected+=("$p")
        fi
    done <"$OUT/$rel/programs.txt"
    # A partial build (including a cached subset) can omit the controls.
    for p in cfi-edge:stack_dump cfi-edge:stack_dump_short; do
        if [[ -z $PROGRAMS || " $PROGRAMS " == *" $p "* ]] && [[ " ${selected[*]} " != *" $p "* ]]; then
            echo "$rel: missing $p in programs.txt, rebuild with REBUILD=1" >&2
            return 1
        fi
    done
    if ((${#selected[@]} == 0)); then
        echo "$rel: none of the selected programs were built" >&2
        return 1
    fi
}

PROGRAMS=${PROGRAMS//[[:space:]]/ }
failed=0
pruned=()
if [[ " $STEPS " == *" compare "* ]]; then : >"$OUT/summary.raw"; fi
for rel in $RELEASES; do
    for step in $STEPS; do
        if [[ $step == record || $step == compare ]] && ! select_programs "$rel"; then
            failed=1
            continue 2
        fi
        case $step in
            build)
                # Reuses a finished rootfs. A pruned release needs it again to record.
                if ! build_release "$rel"; then
                    failed=1
                    continue 2
                fi
                ;;
            record)
                if [ ! -d "$OUT/$rel/rootfs" ]; then
                    echo "$rel: no rootfs, run the build step" >&2
                    failed=1
                    continue 2
                fi
                echo "$rel: recording"
                for p in "${selected[@]}"; do record_one "$rel" "$p"; done
                ;;
            compare)
                echo "$rel: comparing"
                printf '%s\n' "${selected[@]}" | xargs -P "$JOBS" -n1 "$SELF" __compare "$rel"
                ;;
            *)
                echo "ERROR: unknown step $step" >&2
                exit 2
                ;;
        esac
    done
    if [[ " $STEPS " == *" compare "* ]]; then finish_release "$rel"; fi
done

case " $STEPS " in *" compare "*) ;; *) exit "$failed" ;; esac

# Summary: per release and program set, then every program with a difference.
summary=$OUT/summary.txt
python3 -I - "$OUT/summary.raw" "$OUT" >"$summary" <<'PY'
import collections
import os
import re
import sys

raw, out = sys.argv[1:]
rows = [line.split() for line in open(raw) if line.strip()]
table = collections.OrderedDict()
bad = []
for rel, prog, pset, n, differ, srec, sref, srust, nforeign, foreign in rows:
    t = table.setdefault((rel, pset), [0, 0, 0, 0])
    t[0] += 1
    t[1] += int(n)
    t[2] += int(differ)
    t[3] += int(differ) > 0
    if int(differ) or srec != "0" or sref != "0" or srust != "0" or nforeign != "0":
        bad.append((rel, prog, n, differ, srec, sref, srust, foreign))

print(f"{'release':8} {'set':7} {'progs':>5} {'samples':>8} {'differ':>7} {'progs-differ':>12}")
for (rel, pset), (progs, n, differ, pdiff) in table.items():
    print(f"{rel:8} {pset:7} {progs:5} {n:8} {differ:7} {pdiff:12}")
print()
print("Programs with differing samples, a failed recording or report (exit status),")
print("or runtime DSOs outside the rootfs:")
print(f"{'release':8} {'program':42} {'samples':>7} {'differ':>6} record ref rust foreign")
for rel, prog, n, differ, srec, sref, srust, foreign in bad:
    print(f"{rel:8} {prog:42} {n:>7} {differ:>6} {srec:>6} {sref:>3} {srust:>4} {foreign}")

# Expected callchains of each scenario, one row per expected chain (multi-chain
# scenarios include the leaf name in brackets), plus any checker errors.
def parse_chain(path, prog):
    with open(path, errors="replace") as f:
        lines = [line.rstrip("\r\n") for line in f]
    status_path = f"{path}.status"
    status = None
    if os.path.exists(status_path):
        with open(status_path, errors="replace") as f:
            status = f.read().strip()

    esc = re.escape(prog)
    re_lm_hdr = re.compile(rf"^{esc}: \d+ sample\(s\) in (.+)$")
    re_lm_none = re.compile(rf"^{esc}: no samples in (.+)$")
    re_lm_lu = re.compile(r"^  libunwind: (.+)$")
    re_lm_miss = re.compile(r"^  libunwind: missing (\d+ sample\(s\))$")
    re_sc_lu = re.compile(rf"^{esc}(?: (\S+))? libunwind: (.+)$")
    re_sc_dw = re.compile(rf"^{esc}(?: (\S+))? libdw: (\d+)/(\d+) chains matched$")
    re_sc_miss = re.compile(r"^  missing (\d+ sample\(s\)) from libunwind output$")
    re_sip = re.compile(rf"^{esc} sample IPs: (.+)$")
    re_prog_msg = re.compile(rf"^{esc}: (.+)$")
    re_tids = re.compile(r"^\d+ worker TID\(s\) sampled$")

    entries = []
    issues = []
    cur_leaf = None
    saw_libdw = False
    in_traceback = False
    for line in lines:
        if in_traceback:
            # The exception is the first line after the indented stack.
            if line and not line[0].isspace():
                issues.append(line)
                in_traceback = False
            continue
        if "libdw:" in line:
            saw_libdw = True
        if m := re_lm_hdr.match(line):
            cur_leaf = m.group(1)
        elif m := re_lm_none.match(line):
            leaf = m.group(1)
            entries.append((leaf, f"no samples in {leaf}"))
            cur_leaf = None
        elif m := re_lm_miss.match(line):
            if entries:
                leaf, text = entries[-1]
                entries[-1] = (leaf, f"{text}; missing {m.group(1)}")
            else:
                issues.append(f"missing {m.group(1)}")
        elif m := re_lm_lu.match(line):
            entries.append((cur_leaf, m.group(1).strip()))
        elif m := re_sc_lu.match(line):
            leaf, rest = m.group(1), m.group(2).strip()
            if leaf is None and (
                "<unparsed> frame(s)" in rest or "breakpoint samples" in rest
            ):
                issues.append(rest)
            else:
                entries.append((leaf, rest.replace(" chains matched", "")))
        elif m := re_sc_dw.match(line):
            leaf, matched, total = m.groups()
            if matched != total or total == "0":
                label = f"libdw [{leaf}]" if leaf else "libdw"
                issues.append(f"{label} matched {matched}/{total} chains")
        elif m := re_sc_miss.match(line):
            if entries:
                leaf, text = entries[-1]
                entries[-1] = (leaf, f"{text}; missing {m.group(1)}")
            else:
                issues.append(f"missing {m.group(1)}")
        elif m := re_sip.match(line):
            issues.append(f"sample IPs: {m.group(1)}")
        elif m := re_prog_msg.match(line):
            msg = m.group(1)
            if msg.startswith("perf script (libdw) failed:"):
                issues.append("libdw replay failed")
            elif not re_tids.match(msg):
                issues.append(msg)
        elif line.startswith("Traceback "):
            in_traceback = True
        elif line.startswith(("symbol map ", "usage: ")) or ": error: " in line:
            issues.append(line.strip())

    if status not in (None, "", "0"):
        if not entries:
            if issues:
                entries.append((None, f"error (exit {status}): {issues.pop(0)}"))
            else:
                entries.append((None, f"error (exit {status})"))
        elif not issues:
            issues.append(f"checker exited {status}" + (" (includes libdw)" if saw_libdw else ""))
    elif not entries:
        entries.append((None, "no result"))

    return entries, issues

print()
print("Expected callchains (tools/compare.py --scenario):")
print(f"{'release':8} {'program.scenario':42} reference | reunwind")
for rel, prog, *_ in rows:
    parsed = {}
    for name in ("ref", "rust"):
        path = os.path.join(out, rel, "cmp", f"{prog}.{name}.chain")
        if os.path.exists(path):
            parsed[name] = parse_chain(path, prog)
    if not parsed:
        continue
    keyed = {}
    order = []
    for name, (entries, _) in parsed.items():
        seen = collections.Counter()
        kmap = {}
        for leaf, text in entries:
            key = (leaf, seen[leaf])
            seen[leaf] += 1
            kmap[key] = text
            if key not in order:
                order.append(key)
        keyed[name] = kmap
    multi = len(order) > 1
    for idx, key in enumerate(order):
        leaf, _ = key
        label = prog
        if multi:
            label = f"{prog} [{leaf}]" if leaf else f"{prog} [#{idx + 1}]"
        cols = [keyed[name].get(key, "no result") for name in ("ref", "rust") if name in parsed]
        print(f"{rel:8} {label:42} {' | '.join(cols)}")
    if any(issues for _, issues in parsed.values()):
        cols = [
            "; ".join(parsed[name][1]) or "ok"
            for name in ("ref", "rust")
            if name in parsed
        ]
        print(f"{rel:8} {prog + ' [check]':42} {' | '.join(cols)}")

# libunwind (reference library) vs libdw: the tools/compare.py summary row.
print()
print("libunwind vs libdw (tools/compare.py, reference library):")
print(f"{'release':8} {'program':42} samples same lu<dw dw<lu diverge complete(lu/dw)")
for rel, prog, *_ in rows:
    path = os.path.join(out, rel, "libdw", f"{prog}.txt")
    row = "-"
    if os.path.exists(path):
        for line in open(path, errors="replace"):
            fields = line.split()
            if fields and fields[0] == prog and len(fields) >= 8:
                row = " ".join(fields[1:6]) + " " + "".join(fields[6:8])
                break
    print(f"{rel:8} {prog:42} {row}")
PY
if ((${#pruned[@]})); then
    printf '\nPreviously passed and pruned, not replayed:\n' >>"$summary"
    printf '  %s\n' "${pruned[@]}" >>"$summary"
fi
cat "$summary"
exit "$failed"
