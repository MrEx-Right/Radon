#!/usr/bin/env bash
# Radon 2 hybrid benchmark: rn2 and AFL++ run AT THE SAME TIME, each lane
# pinned to its own physical core (taskset, fuzzer + target on one CPU), on
# the same targets and seeds. A sampler on a separate core snapshots every
# lane every few seconds and replays new queue entries through per-lane gcov
# builds, so neutral line/branch coverage is tracked live.
#
#   bench/hybrid.sh [seconds] [json-out]
#
# Layout (CPU = logical id, SMT siblings 2k+1 are left idle):
#   cpu0  sampler     cpu2  rn2  cjson   cpu4  afl  cjson
#   cpu10 gcov replay cpu6  rn2  png     cpu8  afl  png
# Override with LANES="rn2:cjson:2 afl:cjson:4 ..." SAMPLER_CPU=0 GCOV_CPU=10.
set -euo pipefail

DUR=${1:-1800}
B=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$B/.." && pwd)
RN2=$ROOT/build/bin
SRC=$B/src
WORK=${WORK:-$B/hybrid-work}
JSON=${2:-$WORK/live.json}
LANES=${LANES:-"rn2:cjson:2 afl:cjson:4 rn2:png:6 afl:png:8"}
SAMPLER_CPU=${SAMPLER_CPU:-0}
GCOV_CPU=${GCOV_CPU:-10}
INTERVAL=${INTERVAL:-10}
AFL_CC=${AFL_CC:-afl-clang-fast}

die() { echo "[-] $*" >&2; exit 1; }
[ -x "$RN2/rn2" ] || die "build rn2 first (make)"
command -v afl-fuzz >/dev/null || die "afl-fuzz not found"
command -v "$AFL_CC" >/dev/null || die "$AFL_CC not found"
[ -f "$SRC/cjson/cJSON.c" ] && [ -f "$SRC/libpng/png.c" ] || die "run bench/fetch.sh first"
pgrep -x afl-fuzz >/dev/null && die "afl-fuzz already running"
pgrep -f "$RN2/rn2 " >/dev/null && die "rn2 already running"

rm -rf "$WORK" && mkdir -p "$WORK"
export RN2_PATH=$ROOT/build

png_srcs() {
    local p=$SRC/libpng f
    for f in png pngerror pngget pngmem pngpread pngread pngrio pngrtran pngrutil pngset \
        pngtrans pngwio pngwrite pngwtran pngwutil; do
        echo "$p/$f.c"
    done
}
cc_run() { env -u AFL_CC -u AFL_CXX "$@"; }
build() { # build <target> <compiler> <out> [flags...]
    local t=$1 cc=$2 out=$3
    shift 3
    case $t in
    cjson) cc_run $cc -O2 -g "$@" -I"$SRC/cjson" "$SRC/cjson/cJSON.c" "$B/harness/cjson.c" -o "$out" -lm ;;
    png)
        mkdir -p "$WORK/pnginc"
        cp "$SRC/libpng/scripts/pnglibconf.h.prebuilt" "$WORK/pnginc/pnglibconf.h"
        cc_run $cc -O2 -g "$@" -I"$SRC/libpng" -I"$WORK/pnginc" $(png_srcs) "$B/harness/png.c" \
            -o "$out" -lz -lm ;;
    esac
}
seeds() {
    local d=$WORK/seeds-$1
    mkdir -p "$d"
    case $1 in
    cjson)
        printf '{"a":1}' >"$d/obj"
        printf '[1,2.5e3,"x",true,null]' >"$d/arr"
        printf '{"k":{"n":[{"s":"\\u00e9"}]}}' >"$d/nest" ;;
    png)
        find "$SRC/libpng/contrib/pngsuite" -name '*.png' -size -2k | sort | head -12 |
            while read -r f; do cp "$f" "$d/"; done ;;
    esac
}

echo "[*] building targets"
targets=$(for l in $LANES; do echo "${l#*:}" | cut -d: -f1; done | sort -u)
for t in $targets; do
    build "$t" "$RN2/rn2-cc" "$WORK/$t-rn2" >"$WORK/build-$t-rn2.log" 2>&1 || die "rn2-cc $t"
    AFL_QUIET=1 build "$t" "$AFL_CC" "$WORK/$t-afl" >"$WORK/build-$t-afl.log" 2>&1 || die "$AFL_CC $t"
    seeds "$t"
done
lanes_json=""
for l in $LANES; do
    IFS=: read -r fz t cpu <<<"$l"
    g=$WORK/gcov-$fz-$t
    mkdir -p "$g"
    (cd "$g" && build "$t" gcc "$g/bin" --coverage -O0 >"$g/build.log" 2>&1) || die "gcov build $t"
    lanes_json+="${lanes_json:+,}{\"id\":\"$fz-$t\",\"fuzzer\":\"$fz\",\"target\":\"$t\",\"cpu\":$cpu}"
done

AFL_VER=$(afl-fuzz -h 2>&1 | grep -oE '\+\+[0-9.a-z]+' | head -1 | tr -d '+' || true)
CLANG_VER=$(clang --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9.]+' | head -1 || true)
cat >"$WORK/meta.json" <<EOF
{"dur":$DUR,"interval":$INTERVAL,"sampler_cpu":$SAMPLER_CPU,"gcov_cpu":$GCOV_CPU,
 "rn2":"$($RN2/rn2 --version)","afl":"AFL++ ${AFL_VER:-?}","afl_cc":"$AFL_CC (clang ${CLANG_VER:-?})",
 "rn2_cc":"rn2-cc (gcc $(gcc -dumpfullversion))",
 "cpu":"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')",
 "kernel":"$(uname -r)","nproc":$(nproc),"lanes":[$lanes_json]}
EOF

echo "[*] launching $(wc -w <<<"$LANES") lanes for ${DUR}s"
START=$(date +%s)
echo "$START" >"$WORK/start"
pids=()
for l in $LANES; do
    IFS=: read -r fz t cpu <<<"$l"
    o=$WORK/out-$fz-$t
    if [ "$fz" = rn2 ]; then
        RN2_NO_AFFINITY=1 taskset -c "$cpu" "$RN2/rn2" -q -V "$DUR" -i "$WORK/seeds-$t" -o "$o" \
            -- "$WORK/$t-rn2" >"$WORK/$fz-$t.log" 2>&1 &
    else
        AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
            taskset -c "$cpu" timeout $((DUR + 120)) afl-fuzz -V "$DUR" -i "$WORK/seeds-$t" -o "$o" \
            -- "$WORK/$t-afl" >"$WORK/$fz-$t.log" 2>&1 &
    fi
    pids+=($!)
done
echo "${pids[*]}" >"$WORK/pids"

taskset -c "$SAMPLER_CPU" python3 -I "$B/hybrid_sampler.py" "$WORK" "$JSON" &
SPID=$!
for p in "${pids[@]}"; do wait "$p" || true; done
touch "$WORK/fuzzers-done"
wait "$SPID" || true
echo "[+] done: $JSON"
