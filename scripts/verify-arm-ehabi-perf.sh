#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>
set -euo pipefail

if (( $# < 5 )) || { [[ $3 == --reference-perf ]] && (( $# < 6 )); }; then
    echo "Usage: $0 <host-perf> <rust-lib-dir> {<pinned-lib-dir>|--reference-perf <runner>} <symfs> <fixture-perf.data>..." >&2
    exit 2
fi
"$(dirname "$0")/diff-remote-perf.sh" arm "$@"

perf=$1
export LD_LIBRARY_PATH="$2${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
shift 2
if [[ $1 == --reference-perf ]]; then shift 2; else shift; fi
symfs=$1
shift
export LC_ALL=C PERF_CONFIG=/dev/null
for data; do
    "$perf" script --unwind-style=libunwind --symfs "$symfs" --ns -i "$data" \
        -F tid,time,ip,sym,symoff,dso | awk '
        function check() {
            if (leaf == "interrupted" || leaf == "handler_leaf") {
                expected = "interrupted+0x0 thumb_caller+0x6 _start+0x47"
                if (leaf == "handler_leaf")
                    expected = first " handler+0x1b restorer+0x0 " expected
                if (chain != expected) {
                    print "Unexpected callchain: " chain > "/dev/stderr"
                    failed = 1
                }
                samples[leaf]++
            } else if (sample) {
                print "Unexpected sample: " header " " chain > "/dev/stderr"
                failed = 1
            }
            sample = 0
            chain = leaf = ""
        }
        /^[[:blank:]]*[0-9]+[[:blank:]]+[0-9]+\.[0-9]+:/ { check(); sample = 1; header = $0; next }
        /^\t[[:blank:]]*[[:xdigit:]]+[[:blank:]]/ && sample {
            split($2, fields, /\+/)
            name = fields[1]
            if (!leaf) {
                leaf = name
                first = $2
                # handler_leaf is sampled asynchronously at one of its four A32 instructions.
                if (leaf == "handler_leaf" && first !~ /^handler_leaf\+0x(0|4|8|c)$/) failed = 1
            }
            chain = chain (chain ? " " : "") $2
            next
        }
        !NF { check(); next }
        { print "Unexpected perf script line: " $0 > "/dev/stderr"; failed = 1 }
        END {
            check()
            printf "%d interrupted samples, %d handler samples\n", samples["interrupted"], samples["handler_leaf"]
            exit (failed || !samples["interrupted"] || !samples["handler_leaf"])
        }'
done
