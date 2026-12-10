#!/usr/bin/env bash
# Bug-finding shoot-out: rn2 vs AFL++ on bugfarm (15 ASan bugs + 5 loops).
# Two repetitions per fuzzer run at the same time, each pinned to its own
# physical core; a sampler triages every saved crash/hang to the planted bug.
#
#   bench/bugfarm/run.sh verify            build + check every PoC on every build
#   bench/bugfarm/run.sh [seconds] [json]  verify, then run the campaign
#
# Layout: cpu2 rn2#1, cpu4 afl#1, cpu6 rn2#2, cpu8 afl#2, cpu0 sampler,
# cpu10 triage; odd SMT siblings stay idle.
set -euo pipefail

F=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$F/../.." && pwd)
RN2=$ROOT/build/bin
WORK=${WORK:-$F/work}
LANES=${LANES:-"rn2:1:2 afl:1:4 rn2:2:6 afl:2:8"}
SAMPLER_CPU=${SAMPLER_CPU:-0}
TRIAGE_CPU=${TRIAGE_CPU:-10}
INTERVAL=${INTERVAL:-10}
CFLAGS="-O1 -g -fno-omit-frame-pointer"
export RN2_PATH=$ROOT/build

die() { echo "[-] $*" >&2; exit 1; }
[ -x "$RN2/rn2" ] || die "build rn2 first (make)"
command -v afl-clang-fast >/dev/null || die "afl-clang-fast not found"

build() {
    rm -rf "$WORK" && mkdir -p "$WORK"
    python3 -I "$F/inputs.py" "$WORK"
    "$RN2/rn2-cc" $CFLAGS -fsanitize=address "$F/bugfarm.c" -o "$WORK/bf-rn2" >"$WORK/build-rn2.log" 2>&1 ||
        die "rn2-cc build failed (see $WORK/build-rn2.log)"
    env -u AFL_CC AFL_USE_ASAN=1 AFL_QUIET=1 afl-clang-fast $CFLAGS "$F/bugfarm.c" -o "$WORK/bf-afl" \
        >"$WORK/build-afl.log" 2>&1 || die "afl-clang-fast build failed (see $WORK/build-afl.log)"
    gcc $CFLAGS -fsanitize=address -DTRIAGE "$F/bugfarm.c" -o "$WORK/bf-triage" >"$WORK/build-triage.log" 2>&1 ||
        die "triage build failed"
}

# outcome <bin> <file> -> crash | hang | ok   (and the marker for triage)
outcome() {
    local rc=0
    ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:symbolize=0 timeout 2 "$1" <"$2" >/dev/null 2>"$WORK/err" || rc=$?
    if [ $rc -eq 124 ]; then echo hang; elif [ $rc -ne 0 ]; then echo crash; else echo ok; fi
}

verify() {
    local bad=0 f id want got m b
    for f in "$WORK"/seeds/*; do
        for b in rn2 afl triage; do
            got=$(outcome "$WORK/bf-$b" "$f")
            [ "$got" = ok ] || { echo "  seed $(basename "$f") on $b: $got"; bad=1; }
        done
    done
    printf '  %-4s %-6s %-6s %-6s %-6s %s\n' bug want rn2 afl triage marker
    for f in "$WORK"/pocs/B*; do
        id=${f##*/B}
        want=crash; [ "$((10#$id))" -ge 16 ] && want=hang
        line="" m=""
        for b in rn2 afl triage; do
            got=$(outcome "$WORK/bf-$b" "$f")
            [ $b = triage ] && m=$(grep -o '@@BUG [0-9]*' "$WORK/err" | tail -1 | cut -d' ' -f2)
            line+=$(printf ' %-6s' "$got")
            [ "$got" = "$want" ] || bad=1
        done
        [ "${m:-}" = "$id" ] || bad=1
        printf '  B%-3s %-6s%s %s\n' "$id" "$want" "$line" "${m:-none}"
    done
    [ $bad -eq 0 ] && echo "[+] all 20 bugs fire on every build, seeds are clean" || die "verification failed"
}

build
verify
[ "${1:-}" = verify ] && exit 0

DUR=${1:-1800}
JSON=${2:-$WORK/live.json}
pgrep -x afl-fuzz >/dev/null && die "afl-fuzz already running"

lanes_json=""
for l in $LANES; do
    IFS=: read -r fz rep cpu <<<"$l"
    lanes_json+="${lanes_json:+,}{\"id\":\"$fz-$rep\",\"fuzzer\":\"$fz\",\"rep\":$rep,\"cpu\":$cpu}"
done
AFL_VER=$(afl-fuzz -h 2>&1 | grep -oE '\+\+[0-9.a-z]+' | head -1 | tr -d '+' || true)
CLANG_VER=$(clang --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9.]+' | head -1 || true)
cat >"$WORK/meta.json" <<EOF
{"dur":$DUR,"interval":$INTERVAL,"sampler_cpu":$SAMPLER_CPU,"triage_cpu":$TRIAGE_CPU,
 "rn2":"$($RN2/rn2 --version)","afl":"AFL++ ${AFL_VER:-?}","afl_cc":"afl-clang-fast (clang ${CLANG_VER:-?}) + ASan",
 "rn2_cc":"rn2-cc (gcc $(gcc -dumpfullversion)) + ASan","cflags":"$CFLAGS",
 "cpu":"$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')",
 "kernel":"$(uname -r)","nproc":$(nproc),"lanes":[$lanes_json]}
EOF

echo "[*] launching $(wc -w <<<"$LANES") lanes for ${DUR}s"
date +%s >"$WORK/start"
pids=()
for l in $LANES; do
    IFS=: read -r fz rep cpu <<<"$l"
    o=$WORK/out-$fz-$rep
    if [ "$fz" = rn2 ]; then
        RN2_NO_AFFINITY=1 taskset -c "$cpu" "$RN2/rn2" -q -V "$DUR" -i "$WORK/seeds" -o "$o" \
            -- "$WORK/bf-rn2" >"$WORK/$fz-$rep.log" 2>&1 &
    else
        AFL_NO_UI=1 AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
            taskset -c "$cpu" timeout $((DUR + 120)) afl-fuzz -V "$DUR" -i "$WORK/seeds" -o "$o" \
            -- "$WORK/bf-afl" >"$WORK/$fz-$rep.log" 2>&1 &
    fi
    pids+=($!)
done
taskset -c "$SAMPLER_CPU" python3 -I "$F/sampler.py" "$WORK" "$JSON" "$F/bugs.json" &
SPID=$!
for p in "${pids[@]}"; do wait "$p" || true; done
touch "$WORK/fuzzers-done"
wait "$SPID" || true
echo "[+] done: $JSON"
