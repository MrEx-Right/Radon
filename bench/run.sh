#!/usr/bin/env bash
# Radon 2 benchmark: rn2 (source mode) vs AFL++ on the same targets, seeds
# and time budget. Coverage is measured neutrally by replaying each final
# queue through a gcov build, so neither fuzzer's own edge count is trusted.
#
#   bench/fetch.sh                      # once: pinned cJSON + libpng sources
#   bench/run.sh [seconds] [targets]    # default: 600 s, "cjson png magic"
#
# Needs: make (rn2 built in ./build), gcc, gcov, afl-fuzz + afl-gcc-fast or
# afl-clang-fast (override with AFL_CC=...). Writes bench/results/<date>.md.
set -euo pipefail

DUR=${1:-600}
TARGETS=${2:-"cjson png magic"}
B=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$B/.." && pwd)
RN2=$ROOT/build/bin
WORK=$B/work
SRC=$B/src
MAGIC_RUNS=${MAGIC_RUNS:-5}
mkdir -p "$WORK" "$B/results"

die() { echo "[-] $*" >&2; exit 1; }
[ -x "$RN2/rn2" ] || die "build rn2 first (make)"
command -v afl-fuzz >/dev/null || die "afl-fuzz not found (apt install afl++)"
if [ -z "${AFL_CC:-}" ]; then
    for c in afl-gcc-fast afl-clang-fast afl-cc; do
        command -v $c >/dev/null && { AFL_CC=$c; break; }
    done
fi
[ -n "${AFL_CC:-}" ] || die "no AFL++ compiler found"
command -v gcov >/dev/null || die "gcov not found"

# ---------------------------------------------------------------- builds --
png_srcs() {
    local p=$SRC/libpng
    for f in png pngerror pngget pngmem pngpread pngread pngrio pngrtran pngrutil pngset \
        pngtrans pngwio pngwrite pngwtran pngwutil; do
        echo "$p/$f.c"
    done
}

# AFL++ reads AFL_CC as "the real compiler to call", so an exported AFL_CC=afl-*
# would make the wrapper invoke itself. Keep it out of the compiler's environment.
cc_run() { env -u AFL_CC -u AFL_CXX "$@"; }

# build <target> <compiler> <out> [extra flags...]
build() {
    local t=$1 cc=$2 out=$3
    shift 3
    case $t in
    cjson)
        [ -f "$SRC/cjson/cJSON.c" ] || die "run bench/fetch.sh first"
        cc_run $cc -O2 -g "$@" -I"$SRC/cjson" "$SRC/cjson/cJSON.c" "$B/harness/cjson.c" -o "$out" -lm ;;
    png)
        [ -f "$SRC/libpng/png.c" ] || die "run bench/fetch.sh first"
        mkdir -p "$WORK/pnginc"
        cp "$SRC/libpng/scripts/pnglibconf.h.prebuilt" "$WORK/pnginc/pnglibconf.h"
        cc_run $cc -O2 -g "$@" -I"$SRC/libpng" -I"$WORK/pnginc" $(png_srcs) "$B/harness/png.c" \
            -o "$out" -lz -lm ;;
    magic)
        cc_run $cc -O2 -g "$@" "$ROOT/tests/targets/magic.c" -o "$out" ;;
    esac
}

seeds() {
    local t=$1 d=$WORK/seeds-$1
    rm -rf "$d" && mkdir -p "$d"
    case $t in
    cjson)
        printf '{"a":1}' >"$d/obj"
        printf '[1,2.5e3,"x",true,null]' >"$d/arr"
        printf '{"k":{"n":[{"s":"\\u00e9"}]}}' >"$d/nest" ;;
    png)
        find "$SRC/libpng/contrib/pngsuite" -name '*.png' -size -2k | sort | head -12 |
            while read -r f; do cp "$f" "$d/"; done ;;
    magic)
        printf 'AAAA' >"$d/a" ;;
    esac
    echo "$d"
}

# coverage <target> <queue dir> -> "lines_hit lines_total branches_hit branches_total"
coverage() {
    local t=$1 q=$2 g=$WORK/gcov-$1
    if [ ! -x "$g/bin" ]; then
        rm -rf "$g" && mkdir -p "$g"
        (cd "$g" && build "$t" gcc "$g/bin" --coverage -O0 >/dev/null 2>&1) ||
            die "gcov build of $t failed"
    fi
    find "$g" -name '*.gcda' -delete
    for f in "$q"/*; do
        [ -f "$f" ] && timeout 5 "$g/bin" <"$f" >/dev/null 2>&1 || true
    done
    (cd "$g" && gcov -n -b ./*.gcda 2>/dev/null) | awk '
        /^File / { keep = ($2 !~ /harness/) }
        /^Lines executed:/ && keep { split($0, c, ":"); split(c[2], a, "%"); split($0, b, " of "); lt += b[2]; lh += a[1] / 100 * b[2] }
        /^Taken at least once:/ && keep { split($0, c, ":"); split(c[2], a, "%"); split($0, b, " of "); bt += b[2]; bh += a[1] / 100 * b[2] }
        END { printf "%d %d %d %d\n", lh + 0.5, lt, bh + 0.5, bt }'
}

stat_of() { grep -E "^$2 " "$1" | head -1 | awk -F: '{gsub(/ /, "", $2); print $2}'; }

ENV_CPU=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')
AFL_VER=$(afl-fuzz -h 2>&1 | grep -oE '\+\+[0-9.a-z]+' | head -1 || true)
REPORT=$B/results/$(date +%Y-%m-%d)-${DUR}s.md
{
    echo "# Radon 2 vs AFL++ — $(date +%Y-%m-%d)"
    echo
    echo "- rn2: \`$($RN2/rn2 --version)\`, compiler: rn2-cc (${RN2_CC:-gcc})"
    echo "- AFL++: \`${AFL_VER:-?}\`, compiler: $AFL_CC"
    echo "- CPU: $ENV_CPU, kernel $(uname -r)"
    echo "- Budget: ${DUR}s per fuzzer and target, one instance each, same seeds"
    echo "- Coverage: final queue replayed through a \`gcc --coverage -O0\` build (library code only)"
    echo
    echo "| target | fuzzer | exec/s | queue | lines | branches | crashes |"
    echo "|---|---|---:|---:|---:|---:|---:|"
} >"$REPORT"

for t in $TARGETS; do
    [ "$t" = magic ] && continue
    echo "[*] $t: building"
    build "$t" "$RN2/rn2-cc" "$WORK/$t-rn2" >/dev/null 2>&1 || die "rn2-cc build of $t failed"
    AFL_QUIET=1 build "$t" "$AFL_CC" "$WORK/$t-afl" >/dev/null 2>&1 || die "$AFL_CC build of $t failed"
    s=$(seeds "$t")

    echo "[*] $t: rn2 for ${DUR}s"
    rm -rf "$WORK/out-rn2-$t"
    "$RN2/rn2" -q -V "$DUR" -i "$s" -o "$WORK/out-rn2-$t" -- "$WORK/$t-rn2" >"$WORK/rn2-$t.log" 2>&1
    echo "[*] $t: afl-fuzz for ${DUR}s"
    rm -rf "$WORK/out-afl-$t"
    AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
        timeout $((DUR + 120)) afl-fuzz -V "$DUR" -i "$s" -o "$WORK/out-afl-$t" -- "$WORK/$t-afl" \
        >"$WORK/afl-$t.log" 2>&1 || true

    for fz in rn2 afl; do
        if [ $fz = rn2 ]; then
            d=$WORK/out-rn2-$t/main; st=$d/fuzzer_stats
            eps=$(stat_of "$st" execs_per_sec); cr=$(stat_of "$st" saved_crashes)
        else
            d=$WORK/out-afl-$t/default; st=$d/fuzzer_stats
            eps=$(stat_of "$st" execs_per_sec); cr=$(stat_of "$st" saved_crashes)
        fi
        q=$(find "$d/queue" -maxdepth 1 -type f | wc -l)
        read -r lh lt bh bt < <(coverage "$t" "$d/queue")
        printf '| %s | %s | %.0f | %s | %s / %s | %s / %s | %s |\n' "$t" "$fz" "${eps:-0}" "$q" \
            "$lh" "$lt" "$bh" "$bt" "${cr:-0}" >>"$REPORT"
        echo "    $fz: ${eps:-?} exec/s, queue $q, lines $lh/$lt, branches $bh/$bt"
    done
done

if [[ " $TARGETS " == *" magic "* ]]; then
    echo "[*] magic: time to first crash, $MAGIC_RUNS runs each"
    build magic "$RN2/rn2-cc" "$WORK/magic-rn2" >/dev/null 2>&1
    AFL_QUIET=1 build magic "$AFL_CC" "$WORK/magic-afl" >/dev/null 2>&1
    s=$(seeds magic)
    {
        echo
        echo "## Time to first crash (\`tests/targets/magic.c\`, seconds, $MAGIC_RUNS runs)"
        echo
        echo "| fuzzer | runs (s) | median |"
        echo "|---|---|---:|"
    } >>"$REPORT"
    for fz in rn2 afl; do
        times=()
        for i in $(seq "$MAGIC_RUNS"); do
            rm -rf "$WORK/out-magic"
            t0=$(date +%s.%N)
            if [ $fz = rn2 ]; then
                "$RN2/rn2" -q -X -V 300 -i "$s" -o "$WORK/out-magic" -- "$WORK/magic-rn2" >/dev/null 2>&1
            else
                AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_BENCH_UNTIL_CRASH=1 \
                    AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
                    timeout 400 afl-fuzz -V 300 -i "$s" -o "$WORK/out-magic" -- "$WORK/magic-afl" \
                    >/dev/null 2>&1 || true
            fi
            times+=("$(echo "$(date +%s.%N) - $t0" | bc | xargs printf '%.1f')")
        done
        med=$(printf '%s\n' "${times[@]}" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')
        echo "| $fz | ${times[*]} | $med |" >>"$REPORT"
        echo "    $fz: ${times[*]} (median $med)"
    done
fi

echo "[+] report: $REPORT"
