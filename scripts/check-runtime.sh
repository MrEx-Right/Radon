#!/usr/bin/env bash
# Radon 2 — guard rails for the target-side runtime.
#
#   rt <obj>          source-mode runtime may only import libc's fork (weak)
#   preload <so>      preload library must not need any library at all
#   blob-objs <o...>  injection blob objects must be strictly PC-relative
set -euo pipefail
mode=$1
shift
fail() { echo "check-runtime: $*" >&2; exit 1; }

case "$mode" in
rt)
    undef=$(nm -u "$1" | awk '{print $2}' | grep -v -x -e fork -e _GLOBAL_OFFSET_TABLE_ || true)
    [ -z "$undef" ] || fail "$1 imports unexpected symbols: $undef"
    ;;
preload)
    readelf -d "$1" | grep -q NEEDED && fail "$1 must not depend on shared libraries"
    undef=$(nm -D --undefined-only "$1" | awk '{print $2}' | grep -v -x -e fork || true)
    [ -z "$undef" ] || fail "$1 imports unexpected symbols: $undef"
    ;;
blob-objs)
    for o in "$@"; do
        bad=$(readelf -rW "$o" | awk -v obj="$o" '
            /^Relocation section/ { sec=$3 }
            /R_X86_64_/ {
                t=$3
                if (sec ~ /blobhdr/) next
                if (t=="R_X86_64_PC32" || t=="R_X86_64_PLT32") next
                print sec": "t" "$5
            }')
        [ -z "$bad" ] || fail "$o is not position independent:\n$bad"
    done
    ;;
*)
    fail "unknown mode $mode"
    ;;
esac
