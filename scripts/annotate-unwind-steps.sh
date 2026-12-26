#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Appends to each callchain line of a perf script output, or of a diff of two, the methods by
# which reunwind recovered that frame. TRACE holds the standard error of a perf that ran with
# libraries built with RUSTFLAGS="--cfg unwind_step_trace". A frame that several samples reached
# in different ways gets all of them. Lines with "+" or ">" come from reunwind when it is
# the second input of the diff, and those of the first input show how reunwind reached the same address elsewhere.
#
# Usage: scripts/annotate-unwind-steps.sh TRACE < perf-script-output

set -euo pipefail

[[ $# == 1 ]] || {
    echo "Usage: $0 TRACE < perf-script-output" >&2
    exit 2
}

# perf reports the call site, one byte before the return address, except after a signal frame.
python3 -I -c '
import re
import sys

sources = {}
for line in open(sys.argv[1], errors="replace"):
    step = re.search(r"unwind-step: \S+ 0x\w+ 0x(\w+) 1 (\w+)$", line)
    if step:
        address, source = int(step[1], 16), step[2]
        sources.setdefault(address if source == "signal" else address - 1, set()).add(source)
for line in sys.stdin:
    line = line.rstrip("\n")
    frame = re.match(r"[-+<> ]*\t *([0-9a-f]+) ", line)
    found = sources.get(int(frame[1], 16)) if frame else None
    print(line + ("  <" + "|".join(sorted(found)) + ">" if found else ""))
' "$1"
