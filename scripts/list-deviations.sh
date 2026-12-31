#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

# Collects the DEVIATION markers from the Rust sources into docs/deviations.md. See AGENTS.md for the policy.
#
# Marker format, a plain // comment on its own line, optionally continued on the following // lines:
#   // DEVIATION(<id>, DWARF<n> §<section>): libunwind <does X>; reunwind <does Y>. Interop impact: <...>
#   // Why: <why libunwind does X, from its history and issue tracker> (issue #<n>, PR #<n>, commit <hash>).
# Separate debuginfo lookup cites the GDB Manual, which defines it, e.g. "GDB Manual §18.3". Where no standard
# applies, the reference may name the libunwind man page whose contract libunwind breaks instead, e.g.
# "_U_dyn_cancel man page".
# <id> is a short kebab-case name that tests use to refer to the deviation. One deviation may be marked at
# several code sites; every site repeats the same id and standard reference, and the first site in file order
# carries the description. The "Why:" line is required there; issue, PR and commit references in it become
# links to libunwind's GitHub repository.
#
# C fixture comments can reference a Rust marker with /* DEVIATION(id) */
# or /* DEVIATION: id. Also check backticked kebab-case names in C fixtures,
# prose references in C and Rust comments and the fixture guide links.
#
# Usage: scripts/list-deviations.sh          regenerate docs/deviations.md
#        scripts/list-deviations.sh --check  fail if docs/deviations.md is out of date or a marker is malformed

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
doc="$root/docs/deviations.md"
cd "$root"

mkdir -p "$root/docs"

generate() {
    local files
    files=$(grep -rilI --include='*.rs' --exclude-dir=target 'DEVIATION' crates tools 2>/dev/null | LC_ALL=C sort || true)
    # shellcheck disable=SC2086
    awk -v repo=https://github.com/libunwind/libunwind '
        function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
        function flush() {
            if (id == "") return
            if (!(id in ref)) {
                if (why == "") { printf "%s: DEVIATION(%s) has no \"Why:\" line\n", site, id > "/dev/stderr"; bad = 1 }
                order[n++] = id; ref[id] = stdref; text[id] = desc; reason[id] = why; locs[id] = site
            }
            else {
                if (ref[id] != stdref) { printf "%s: DEVIATION(%s): standard reference \"%s\" differs from \"%s\"\n", site, id, stdref, ref[id] > "/dev/stderr"; bad = 1 }
                if (index(" " locs[id] " ", " " site " ") == 0) locs[id] = locs[id] " " site
            }
            id = ""; why = ""; inwhy = 0
        }
        function links(s,    out, m, t) {
            out = ""
            while (match(s, /([Ii]ssue #|PR #)[0-9]+|[Cc]ommit [0-9a-f]+/)) {
                m = substr(s, RSTART, RLENGTH)
                if (m ~ /^[Ii]ssue/) t = "[" m "](" repo "/issues/" substr(m, 8) ")"
                else if (m ~ /^PR/) t = "[" m "](" repo "/pull/" substr(m, 5) ")"
                else t = "[" m "](" repo "/commit/" substr(m, 8) ")"
                out = out substr(s, 1, RSTART - 1) t
                s = substr(s, RSTART + RLENGTH)
            }
            return out s
        }
        function err(msg) { printf "%s:%d: %s\n", FILENAME, FNR, msg > "/dev/stderr"; bad = 1 }
        function references(line,    name) {
            while (match(line, /[Dd]eviation:?[ \t]+`?[a-z0-9]+(-[a-z0-9]+)+/)) {
                name = substr(line, RSTART, RLENGTH)
                line = substr(line, RSTART + RLENGTH)
                sub(/^[Dd]eviation:?[ \t]+`?/, "", name)
                uses[name] = FILENAME ":" FNR
            }
        }
        function anchor(key,    suffix) {
            suffix = tolower(ref[key])
            gsub(/[^a-z0-9_ -]/, "", suffix)
            gsub(/ /, "-", suffix)
            return key "-" suffix
        }
        FNR == 1 { flush(); comment = 0 }
        FILENAME == "docs/test-fixtures.md" {
            line = $0
            while (match(line, /\[`[^`]+`\]\(deviations\.md#[^)]*\)/)) {
                link = substr(line, RSTART, RLENGTH)
                split(link, parts, "`")
                key = parts[2]
                if (!(key in ref) || link != "[`" key "`](deviations.md#" anchor(key) ")")
                    err("invalid deviation link: " link)
                line = substr(line, RSTART + RLENGTH)
            }
            next
        }
        FILENAME ~ /\.rs$/ && /^[ \t]*\/\// { references($0) }
        FILENAME ~ /\.[ch]$/ {
            if ($0 ~ /^[ \t]*\/\*/) comment = 1
            if (comment || $0 ~ /^[ \t]*\/\//) {
                references($0)
                line = $0
                while (match(line, /`[a-z0-9]+(-[a-z0-9]+)+`/)) {
                    uses[substr(line, RSTART + 1, RLENGTH - 2)] = FILENAME ":" FNR
                    line = substr(line, RSTART + RLENGTH)
                }
            }
            if ($0 ~ /\*\//) comment = 0
            if ($0 ~ /^[ \t]*\/\*[ \t]*DEVIATION([^A-Za-z0-9_]|$)/) {
                fixture = $0
                sub(/^[ \t]*\/\*[ \t]*DEVIATION/, "", fixture)
                sub(/[ \t]*(\*\/)?[ \t]*$/, "", fixture)
                if (fixture ~ /^\([a-z0-9-]+\)$/) fixture = substr(fixture, 2, length(fixture)-2)
                else if (fixture ~ /^:[ \t]*[a-z0-9-]+$/) sub(/^:[ \t]*/, "", fixture)
                else { err("malformed C fixture DEVIATION reference"); next }
                if (!(fixture in ref)) err("unknown DEVIATION reference: " fixture)
            }
            next
        }
        # A marker is a plain // comment on its own line whose text starts with the word DEVIATION. Comment lines
        # are recognized first and their syntax validated after, so string literals never count as markers and a
        # misspelt marker is an error rather than silently skipped.
        /^[ \t]*\/\/([^\/!]|$)/ {
            body = $0
            sub(/^[ \t]*\/\/[ \t]*/, "", body)
            body = trim(body)
            if (body ~ /^DEVIATION([^A-Za-z0-9_]|$)/) {
                flush()
                if (!match(body, /^DEVIATION\([^)]*\):/)) { err("malformed marker, expected: // DEVIATION(<id>, DWARF<n>/RFC<n> §<section>): <description>"); next }
                head = substr(body, 11, RLENGTH - 12); desc = trim(substr(body, RLENGTH + 1))
                c = index(head, ",")
                if (c == 0) { err("DEVIATION needs (<id>, <standard reference>)"); next }
                id = trim(substr(head, 1, c - 1)); stdref = trim(substr(head, c + 1))
                if (id !~ /^[a-z0-9]+(-[a-z0-9]+)*$/) err("DEVIATION id \"" id "\" is not kebab-case")
                if (stdref !~ /^(DWARF ?[0-9]+|RFC ?[0-9]+|LSB ?[0-9]+(\.[0-9]+)?|EHABI|AAPCS(32|64)|AAELF(32|64)|AADWARF(32|64)|Itanium|AMD64|SysV|RISC-V|LoongArch|GDB Manual)/ && stdref !~ /^[A-Za-z_][A-Za-z0-9_-]* man page/) err("DEVIATION reference \"" stdref "\" does not start with a recognized standard (DWARF<n>, RFC<n>, LSB, GDB Manual, ...) or name a libunwind man page (<page> man page)")
                if (desc == "") err("DEVIATION has no description")
                site = FILENAME
                next
            }
            if (id != "") {
                if (body == "") flush()
                else if (body ~ /^Why:/) { inwhy = 1; why = trim(substr(body, 5)) }
                else if (inwhy) why = why " " body
                else desc = desc " " body
            }
            next
        }
        /^[ \t]*\/\/[\/!][ \t]*DEVIATION/ { flush(); err("DEVIATION markers go in plain // comments, not doc comments"); next }
        /\/\/[ \t]*DEVIATION/ {
            # A marker after code on the same line. Skipped when a quote precedes it (a string literal).
            code = substr($0, 1, index($0, "//") - 1)
            if (code !~ /"/) err("a DEVIATION marker must be on its own comment line")
        }
        { flush() }
        END {
            flush()
            for (key in uses) if (!(key in ref)) {
                printf "%s: unknown DEVIATION reference: %s\n", uses[key], key > "/dev/stderr"
                bad = 1
            }
            print "<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->"
            print "<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->"
            print ""
            print "# Deviations from libunwind"
            print ""
            print "Generated by `scripts/list-deviations.sh` from the `DEVIATION` markers in the code. Do not edit."
            print ""
            print "Where libunwind deviates from a DWARF or RFC standard, or from the contract its own man pages document, reunwind follows the standard or the man page. See the [contributor guide](../AGENTS.md#standards-precedence-and-deviation-tracking)."
            print "Differential and behavioural-diff tests may differ from libunwind only by the IDs listed here."
            if (n == 0) { print ""; print "_None yet._"; exit bad }
            for (i = 0; i < n; i++) {
                k = order[i]; l = locs[k]; gsub(/ /, "`, `", l)
                print ""
                printf "## `%s` (%s)\n\n%s\n\n**Why:** %s\n\nCode: `%s`\n", k, ref[k], text[k], links(reason[k]), l
            }
            exit bad
        }
    ' $files tests/c-abi/*.[ch] docs/test-fixtures.md /dev/null
}

case "${1:-}" in
    --check)
        tmp=$(mktemp)
        trap 'rm -f "$tmp"' EXIT
        generate >"$tmp"
        if ! diff -u "$doc" "$tmp"; then
            echo "docs/deviations.md is out of date: run scripts/list-deviations.sh" >&2
            exit 1
        fi
        ;;
    "")
        tmp=$(mktemp)
        trap 'rm -f "$tmp"' EXIT
        generate >"$tmp"
        mv "$tmp" "$doc"
        trap - EXIT
        ;;
    *)
        echo "usage: $0 [--check]" >&2
        exit 2
        ;;
esac
