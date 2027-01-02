#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2027 Tommi Rantala <tt.rantala@gmail.com>
# Pin the same linker for the live PLT checks in both CI workflows.
set -euo pipefail

archive="$RUNNER_TEMP/mold.tar.gz"
curl -fsSL --retry 3 -o "$archive" \
    https://github.com/rui314/mold/releases/download/v3.2.0/mold-3.2.0-x86_64-linux.tar.gz
echo "3174680d11e98014a3e40f4c9e7746bdb895154762d711d017cf55fd2e5ca02d  $archive" | sha256sum -c
tar -xzf "$archive" -C "$RUNNER_TEMP" mold-3.2.0-x86_64-linux/bin
echo "REUNWIND_MOLD=$RUNNER_TEMP/mold-3.2.0-x86_64-linux/bin/mold" >>"$GITHUB_ENV"
