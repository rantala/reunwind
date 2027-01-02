#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Run cross-built tests on an emulated machine with a real Linux kernel. qemu-user
# builds its own signal frames and has no ptrace, so it cannot check either.
#
# Usage:
#   scripts/qemu-vm.sh prepare GUEST       download an Ubuntu 24.04 kernel and BusyBox, or
#                                          build the kernel from KERNEL_SOURCE
#   scripts/qemu-vm.sh start GUEST [DIR...]
#                                          boot. The guest sees this checkout, the cross
#                                          sysroot and each DIR at their host paths, and
#                                          can write to each DIR.
#   scripts/qemu-vm.sh stop GUEST
#   scripts/qemu-vm.sh link GUEST FILE     create FILE, which stands in for qemu-user in
#                                          ARM_QEMU and the like: [-L DIR] [-E NAME=VALUE]...
#                                          PROGRAM [ARG]... A run with -cpu uses qemu-user.
#   scripts/qemu-vm.sh link-runner GUEST FILE
#                                          create FILE for PTRACE_RUNNER and
#                                          ARM_COMPAT_RUNNER: LIBDIR PROGRAM
#
# Guests: arm, aarch64, aarch64-64k (64 KiB pages), aarch64-max (SVE and SME), loongarch64,
# ppc64, ppc64le, riscv64, s390x and x86_64. The aarch64 guest also runs armhf programs. Files are kept in
# QEMU_VM_DIR (default: target/qemu-vm).
# Needs curl, cpio, dpkg-deb, modprobe, zstd and the qemu-system emulator.
#
# Set KERNEL_SOURCE to a Linux tree to build a minimal kernel for any guest (required for
# aarch64-max, loongarch64, ppc64 and x86_64, which have no Ubuntu 24.04 port kernel here). Override
# the compiler with KERNEL_CC. For loongarch64, BUSYBOX overrides the automatic Debian sid
# busybox-static download, and LOONGARCH64_EFI sets the firmware (default:
# /usr/share/qemu-efi-loongarch64/QEMU_EFI.fd).
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
die() {
    echo "qemu-vm.sh: $*" >&2
    exit 1
}
usage() {
    sed -n '8,32p' "${BASH_SOURCE[0]}" >&2
    exit 2
}

(($# >= 2)) || usage
command=$1
guest=$2
shift 2

console=ttyAMA0
flavour=generic
deb_mirror=${QEMU_VM_MIRROR:-http://ports.ubuntu.com}
deb_suites=(noble-updates noble)
require_kernel_source=0
native_libs=()
# To build the kernel: its name for the architecture, cross compiler and image.
kernel_build=()
kernel_config=()
case "$guest" in
    arm)
        deb=armhf
        user=qemu-arm
        triplets=(arm-linux-gnueabihf)
        # Without highmem=off, this kernel finds no PCI bus.
        machine=(qemu-system-arm -M "virt,highmem=off,acpi=off" -cpu cortex-a15)
        kernel_build=(arm "${KERNEL_CC:-arm-linux-gnueabihf-gcc}" arch/arm/boot/zImage)
        kernel_config=(
            CONFIG_MMU=y
            CONFIG_ARCH_MULTIPLATFORM=y
            CONFIG_ARCH_MULTI_V7=y
            CONFIG_ARCH_VIRT=y
            CONFIG_AEABI=y
            # armhf glibc still calls the time32 futex syscall.
            CONFIG_COMPAT_32BIT_TIME=y
            CONFIG_ARM_THUMB=y
            CONFIG_VFP=y
            CONFIG_VFPv3=y
            CONFIG_NEON=y
            CONFIG_USE_OF=y
            CONFIG_ARM_AMBA=y
        )
        ;;
    aarch64 | aarch64-64k | aarch64-max)
        deb=arm64
        user=qemu-aarch64
        triplets=(aarch64-linux-gnu arm-linux-gnueabihf)
        [[ $guest == aarch64-64k ]] && flavour=generic-64k
        # Cortex-A72 also runs AArch32 programs.
        machine=(qemu-system-aarch64 -M "virt,acpi=off" -cpu cortex-a72)
        kernel_build=(arm64 "${KERNEL_CC:-aarch64-linux-gnu-gcc}" arch/arm64/boot/Image)
        if [[ $guest == aarch64-64k ]]; then
            kernel_config=(CONFIG_ARM64_64K_PAGES=y)
        else
            # The armhf compatibility tests use the same time32 futex as Armv7.
            kernel_config=(CONFIG_COMPAT=y CONFIG_COMPAT_32BIT_TIME=y)
        fi
        if [[ $guest == aarch64-max ]]; then
            machine=(qemu-system-aarch64 -M "virt,acpi=off" -cpu max)
            require_kernel_source=1
        fi
        ;;
    loongarch64)
        deb=loong64
        deb_mirror=${QEMU_VM_DEBIAN_MIRROR:-https://deb.debian.org/debian}
        deb_suites=(sid)
        require_kernel_source=1
        user=qemu-loongarch64
        triplets=(loongarch64-linux-gnu)
        console=ttyS0
        machine=(qemu-system-loongarch64 -M virt -cpu max
            -bios "${LOONGARCH64_EFI:-/usr/share/qemu-efi-loongarch64/QEMU_EFI.fd}")
        kernel_build=(loongarch "${KERNEL_CC:-${LOONGARCH64_CC:-loongarch64-linux-gnu-gcc}}"
            arch/loongarch/boot/vmlinux.efi)
        ;;
    ppc64 | ppc64le)
        if [[ $guest == ppc64 ]]; then
            deb=ppc64
            deb_mirror=${QEMU_VM_DEBIAN_MIRROR:-https://deb.debian.org/debian-ports}
            deb_suites=(sid)
            require_kernel_source=1
            kernel_config=(CONFIG_CPU_BIG_ENDIAN=y)
        else
            deb=ppc64el
            deb_mirror=${QEMU_VM_MIRROR:-https://ports.ubuntu.com}
            kernel_config=(CONFIG_CPU_LITTLE_ENDIAN=y)
        fi
        user=qemu-$guest
        triplets=("powerpc64${guest#ppc64}-linux-gnu")
        console=hvc0
        machine=(qemu-system-ppc64 -M pseries -cpu power9)
        kernel_build=(powerpc "${KERNEL_CC:-${triplets[0]}-gcc}" vmlinux)
        kernel_config+=(
            CONFIG_PPC64=y
            CONFIG_PPC_PSERIES=y
            CONFIG_PPC_OF_BOOT_TRAMPOLINE=y
            CONFIG_PPC_RADIX_MMU=y
            CONFIG_PPC_RADIX_MMU_DEFAULT=y
            CONFIG_PPC_64K_PAGES=y
            CONFIG_HVC_CONSOLE=y
            CONFIG_ALTIVEC=y
            CONFIG_VSX=y
        )
        ;;
    riscv64)
        deb=riscv64
        user=qemu-riscv64
        triplets=(riscv64-linux-gnu)
        console=ttyS0
        machine=(qemu-system-riscv64 -M "virt,acpi=off" -cpu "rv64,v=true")
        kernel_build=(riscv "${KERNEL_CC:-riscv64-linux-gnu-gcc}" arch/riscv/boot/Image)
        kernel_config=(
            CONFIG_MMU=y
            CONFIG_ARCH_VIRT=y
            CONFIG_FPU=y
            # QEMU 8.2 describes the ISA only with the legacy riscv,isa property.
            CONFIG_RISCV_ISA_FALLBACK=y
            CONFIG_RISCV_ISA_C=y
            CONFIG_RISCV_ISA_V=y
            CONFIG_RISCV_ISA_V_DEFAULT_ENABLE=y
        )
        ;;
    s390x)
        deb=s390x
        user=qemu-s390x
        triplets=(s390x-linux-gnu)
        console=ttysclp0
        machine=(qemu-system-s390x -M s390-ccw-virtio -cpu max)
        kernel_build=(s390 "${KERNEL_CC:-s390x-linux-gnu-gcc}" arch/s390/boot/bzImage)
        kernel_config=(
            CONFIG_S390_GUEST=y
            CONFIG_SCLP_TTY=y
            CONFIG_SCLP_CONSOLE=y
            CONFIG_SCLP_VT220_TTY=y
            CONFIG_SCLP_VT220_CONSOLE=y
        )
        ;;
    x86_64)
        deb=amd64
        deb_mirror=${QEMU_VM_MIRROR:-http://archive.ubuntu.com/ubuntu}
        require_kernel_source=1
        user=
        triplets=()
        native_libs=(/usr/lib/x86_64-linux-gnu)
        console=ttyS0
        machine=(qemu-system-x86_64 -M q35 -cpu max)
        kernel_build=(x86_64 "${KERNEL_CC:-gcc}" arch/x86/boot/bzImage)
        kernel_config=(
            CONFIG_X86_64=y
            CONFIG_IA32_EMULATION=y
            CONFIG_PCI_DIRECT=y
            CONFIG_SERIO=n
        )
        ;;
    *) usage ;;
esac
base=${QEMU_VM_DIR:-$repo/target/qemu-vm}
mkdir -p "$base/$guest"
dir=$(cd "$base/$guest" && pwd)
jobs="$dir/jobs"

# Print the pool path, SHA-256 and dependencies of a package in the newest listed suite.
package_field() {
    awk -v want="$1" -v field="$2" '
        /^Package: / { hit = ($2 == want) }
        hit && index($0, field ": ") == 1 { print substr($0, length(field) + 3); exit }
    ' "$dir/packages"
}

fetch() {
    local package=$1 path
    path=$(package_field "$package" Filename)
    [[ -n $path ]] || die "no package $package for $deb"
    curl -fsS --retry 3 -o "$dir/package.deb" "$mirror/$path"
    echo "$(package_field "$package" SHA256)  $dir/package.deb" | sha256sum -c --quiet
    dpkg-deb -x "$dir/package.deb" "${2:-$dir/root}"
    rm "$dir/package.deb"
}

build_kernel() {
    local arch=$1 cc=$2 image=$3 cross="" base_cc=${2##*/} make
    [[ -f ${KERNEL_SOURCE:-}/Kbuild ]] || die "set KERNEL_SOURCE to a Linux source tree"
    [[ $base_cc == *-gcc* ]] && cross=${cc%gcc*}
    make=(make -s -C "$KERNEL_SOURCE" "O=$dir/build" "ARCH=$arch" "CC=$cc"
        "CROSS_COMPILE=$cross")
    mkdir -p "$dir/build"
    {
        cat "$repo/scripts/qemu-vm.config"
        ((${#kernel_config[@]} == 0)) || printf '%s\n' "${kernel_config[@]}"
    } >"$dir/build/allconfig"
    "${make[@]}" "KCONFIG_ALLCONFIG=$dir/build/allconfig" allnoconfig
    "${make[@]}" "-j$(nproc)" "${image##*/}"
    cp "$dir/build/$image" "$dir/kernel"
    version=$("${make[@]}" kernelrelease)
}

prepare() {
    local mirror=$deb_mirror suite image version module
    local initrd="$dir/initrd"
    if ((require_kernel_source)) && [[ ! -f ${KERNEL_SOURCE:-}/Kbuild ]]; then
        die "set KERNEL_SOURCE to a Linux source tree for $guest"
    fi
    rm -rf "${dir:?}/root" "${dir:?}/initrd"
    mkdir -p "$initrd"/{bin,modules}
    # Another guest cannot run a LoongArch64 BusyBox.
    if [[ $guest == loongarch64 && -n ${BUSYBOX:-} ]]; then
        [[ -x $BUSYBOX ]] || die "BUSYBOX is not executable: $BUSYBOX"
        cp "$BUSYBOX" "$initrd/bin/busybox"
    else
        for suite in "${deb_suites[@]}"; do
            curl -fsS --retry 3 "$mirror/dists/$suite/main/binary-$deb/Packages.xz" | xz -d
        done >"$dir/packages"
        fetch busybox-static
        cp "$(find "$dir/root" -type f -path '*/bin/busybox' -print -quit)" "$initrd/bin/busybox"
    fi
    if [[ $guest == ppc64le || $guest == ppc64 ]]; then
        # The guest recorder and native replay both use this perf sysroot.
        # Keep its headers and libraries separate from the initramfs.
        local pkg
        rm -rf "${dir:?}/perf/root"
        mkdir -p "$dir/perf/root"
        for pkg in libelf-dev libelf1t64 zlib1g-dev zlib1g libzstd-dev libzstd1 liblzma-dev liblzma5; do
            fetch "$pkg" "$dir/perf/root"
        done
    fi
    ln -s busybox "$initrd/bin/sh"
    if ((require_kernel_source)) || [[ -n ${KERNEL_SOURCE:-} ]]; then
        build_kernel "${kernel_build[@]}"
    else
        image=$(package_field "linux-image-$flavour" Depends |
            grep -o "linux-image-[0-9][^ ,]*" | head -n 1)
        [[ -n $image ]] || die "no kernel for $guest"
        version=${image#linux-image-}
        fetch "$image"
        fetch "linux-modules-$version"
        depmod -b "$dir/root" "$version" 2>/dev/null ||
            depmod -b "$dir/root/usr" "$version"
        local count=100
        for name in 9pnet_virtio 9p; do
            while read -r _ module _; do
                count=$((count + 1))
                case "$module" in
                    *.zst) zstd -dqc "$module" >"$initrd/modules/$count.ko" ;;
                    *) cp "$module" "$initrd/modules/$count.ko" ;;
                esac
            done < <(modprobe -d "$dir/root" -S "$version" --show-depends "$name" | grep '^insmod')
        done
        cp "$(find "$dir/root" -name "vmlinu[xz]-$version")" "$dir/kernel"
    fi
    cat >"$initrd/init" <<'INIT'
#!/bin/sh
b=/bin/busybox
$b mkdir -p /proc /sys /dev /tmp /host /jobs /lib /etc
$b ln -s lib /lib64
$b mount -t proc proc /proc
$b mount -t sysfs sysfs /sys
$b mount -t devtmpfs dev /dev
$b mkdir -p /dev/shm /dev/pts
$b mount -t tmpfs shm /dev/shm
$b mount -t devpts pts /dev/pts
$b mount -t tmpfs tmp /tmp
$b ip link set lo up
for module in /modules/*.ko; do $b insmod "$module" 2>/dev/null; done
$b mount -t 9p -o ro,trans=virtio,version=9p2000.L,msize=524288,cache=loose host /host
$b mount -t 9p -o trans=virtio,version=9p2000.L,msize=524288 jobs /jobs
while read -r tag path; do
    $b mkdir -p "$path"
    case $tag in
        host) $b mount -o bind "/host$path" "$path" ;;
        *) $b mount -t 9p -o trans=virtio,version=9p2000.L,msize=524288 "$tag" "$path" ;;
    esac
done </jobs/paths
files='*'
while read -r path; do
    # Of a sysroot that is not native, /lib needs only the program interpreter.
    $b ln -s "$path"/lib/$files /lib/ 2>/dev/null || true
    $b ln -s "$path/lib" "/lib/${path##*/}"
    files='ld-linux*'
done </jobs/sysroots
while read -r path; do
    # Native multiarch library directory (for example /usr/lib/x86_64-linux-gnu).
    $b ln -s "$path" "/lib/${path##*/}"
    for file in "$path"/ld-linux*.so.*; do
        [ -e "$file" ] && $b ln -s "$file" /lib/
    done
done </jobs/native-libs
echo "guest: $($b uname -rm)"
: >/jobs/ready
while :; do
    for job in /jobs/*.job; do
        [ -e "$job" ] || continue
        name=${job%.job}
        $b mv "$job" "$name.running"
        ($b sh "$name.running" </dev/null >"$name.out" 2>"$name.err"
            echo $? >"$name.status"
            $b mv "$name.status" "$name.rc") &
    done
    [ -e /jobs/stop ] && $b poweroff -f
    $b usleep 10000
done
INIT
    chmod +x "$initrd/init"
    (cd "$initrd" && find . | cpio -o -H newc --quiet) >"$dir/initrd.cpio"
    rm -rf "${dir:?}/root" "${dir:?}/initrd" "$dir/packages" "${dir:?}/build" "$dir/initrd.gz"
    echo "Prepared $guest with Linux $version in $dir"
}

running() {
    [[ -f $dir/pid ]] && kill -0 "$(<"$dir/pid")" 2>/dev/null
}

start() {
    [[ -f $dir/initrd.cpio ]] || die "run '$0 prepare $guest' first"
    ! running || die "$guest is already running"
    rm -rf "${jobs:?}"
    mkdir -p "$jobs"
    local triplet path writable=()
    echo "host $repo" >"$jobs/paths"
    for path in "$@"; do
        path=$(realpath "$path")
        echo "dir${#writable[@]} $path" >>"$jobs/paths"
        writable+=(-virtfs "local,path=$path,mount_tag=dir${#writable[@]},security_model=none,multidevs=remap")
    done
    : >"$jobs/sysroots"
    for triplet in "${triplets[@]}"; do
        [[ -d /usr/$triplet ]] || continue
        echo "host /usr/$triplet" >>"$jobs/paths"
        echo "/usr/$triplet" >>"$jobs/sysroots"
    done
    : >"$jobs/native-libs"
    for path in "${native_libs[@]}"; do
        [[ -d $path ]] || continue
        echo "host $path" >>"$jobs/paths"
        echo "$path" >>"$jobs/native-libs"
    done
    "${machine[@]}" -m 1G -smp 2 -nodefaults -no-user-config -display none -no-reboot \
        -serial "file:$dir/console" -kernel "$dir/kernel" -initrd "$dir/initrd.cpio" \
        -append "console=$console quiet panic=-1 mitigations=off apparmor=0 audit=0 nokaslr cgroup_disable=memory rcupdate.rcu_expedited=1 nowatchdog" \
        -virtfs "local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap" \
        "${writable[@]}" \
        -virtfs "local,path=$jobs,mount_tag=jobs,security_model=none" \
        </dev/null >"$dir/qemu.log" 2>&1 &
    echo $! >"$dir/pid"
    disown
    for ((i = 0; i < 6000; i++)); do
        if [[ -e $jobs/ready ]]; then
            echo "Started $guest"
            return
        fi
        running || break
        sleep 0.02
    done
    cat "$dir/qemu.log" "$dir/console" >&2
    stop
    die "$guest did not boot"
}

stop() {
    running || return 0
    : >"$jobs/stop"
    for ((i = 0; i < 250; i++)); do
        running || return 0
        sleep 0.02
    done
    kill "$(<"$dir/pid")"
}

# Run the program with stdout, stderr and the status passed on.
run() {
    local environment=() name status
    # The guest's CPU is fixed. Leave tests of other CPUs to qemu-user.
    if [[ " $* " == *" -cpu "* ]]; then
        [[ -n $user ]] || die "-cpu is not supported on $guest"
        exec "$user" "$@"
    fi
    while (($#)); do
        case "$1" in
            -L) shift 2 ;;
            -E)
                environment+=("$2")
                shift 2
                ;;
            *) break ;;
        esac
    done
    # qemu-user passes on the environment. The tests use it for these settings.
    for name in "${!UNW_@}"; do environment=("$name=${!name}" "${environment[@]}"); done
    running || die "$guest is not running"
    name=$(mktemp -u "$jobs/XXXXXXXXXX")
    {
        printf 'cd %q || exit 125\nexec' "$PWD"
        ((${#environment[@]} == 0)) || printf ' /bin/busybox env'
        (($# == 0)) || printf ' %q' "${environment[@]}" "$@"
        echo
    } >"$name.tmp"
    mv "$name.tmp" "$name.job"
    while [[ ! -e $name.rc ]]; do
        running || die "$guest stopped"
        sleep 0.01
    done
    cat "$name.out"
    cat "$name.err" >&2
    status=$(<"$name.rc")
    rm "$name".*
    return "$status"
}

case "$command" in
    prepare) prepare ;;
    start) start "$@" ;;
    stop) stop ;;
    run) run "$@" ;;
    link | link-runner)
        (($# == 1)) || usage
        {
            echo '#!/usr/bin/env bash'
            printf 'export QEMU_VM_DIR=%q\n' "$(dirname "$dir")"
            printf 'exec %q run %q' "$repo/scripts/qemu-vm.sh" "$guest"
            if [[ $command == link ]]; then
                echo ' "$@"'
            else
                echo ' -E "LD_LIBRARY_PATH=$1" "${@:2}"'
            fi
        } >"$1"
        chmod +x "$1"
        ;;
    *) usage ;;
esac
