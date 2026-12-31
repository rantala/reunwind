#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
#
# Disable fsync and back scratch build directories with tmpfs on disposable
# Linux CI runners. Pass --no-tmpfs to configure git, dpkg, apt and the root
# mount without mounting tmpfs; otherwise /tmp/ci-tmpfs backs TMPDIR and each
# directory passed as an argument.
set -euo pipefail

[[ ${CI:-} == true ]] || {
    echo "ci-fast-io.sh: refusing to alter host mounts outside CI" >&2
    exit 1
}
[[ $(uname -s) == Linux ]] || exit 0

use_tmpfs=1
if [[ ${1:-} == --no-tmpfs ]]; then
    use_tmpfs=0
    shift
fi

# Skip Git object fsyncs on scratch clones and submodule checkouts.
git config --global core.fsync none

# Skip dpkg fsync/sync and needless Recommended packages or translations.
if [[ -d /etc/dpkg/dpkg.cfg.d ]]; then
    sudo tee /etc/dpkg/dpkg.cfg.d/99-ci-unsafe-io >/dev/null <<'EOF'
force-unsafe-io
EOF
fi
if [[ -d /etc/apt/apt.conf.d ]]; then
    sudo tee /etc/apt/apt.conf.d/99-ci-fast >/dev/null <<'EOF'
APT::Install-Recommends "0";
APT::Install-Suggests "0";
Acquire::Languages "none";
EOF
fi

# Relax ext4 write barriers and journal commits on the root filesystem.
sudo mount -o remount,barrier=0,commit=600,noatime / 2>/dev/null ||
    sudo mount -o remount,noatime / 2>/dev/null || true

((use_tmpfs)) || exit 0

# Back scratch build and temp directories with one tmpfs pool so fsync and
# file I/O stay in memory without LD_PRELOAD conflicts with ABI/sanitizer tests.
base=/tmp/ci-tmpfs
mkdir -p "$base"
if ! mountpoint -q "$base"; then
    sudo mount -t tmpfs -o "mode=0755,uid=$(id -u),gid=$(id -g)" tmpfs "$base"
fi
mkdir -p "$base/tmp"
chmod 1777 "$base/tmp"
if [[ -n ${GITHUB_ENV:-} ]]; then
    echo "TMPDIR=$base/tmp" >>"$GITHUB_ENV"
fi

i=0
for dir in "$@"; do
    i=$((i + 1))
    mkdir -p "$dir" "$base/dir-$i"
    if ! mountpoint -q "$dir"; then
        sudo mount --bind "$base/dir-$i" "$dir"
    fi
done
