"""Sampler for bench/hybrid.sh: snapshots every lane into one JSON file.

usage: hybrid_sampler.py <workdir> <json-out>

Every `interval` seconds it reads each lane's fuzzer_stats, counts its queue
and measures per-CPU load from /proc/stat. Every COV_EVERY seconds it replays
the queue entries it has not seen yet through that lane's gcov build (pinned
to gcov_cpu) and re-reads line/branch coverage. Stops after the final
coverage pass once <workdir>/fuzzers-done appears.
"""
import json
import os
import re
import subprocess
import sys
import time

COV_EVERY = 60
COLS = ["t", "execs", "eps", "eps_now", "queue", "crashes", "hangs", "edges",
        "lines", "branches", "cycles"]

work, out = sys.argv[1], sys.argv[2]
meta = json.load(open(os.path.join(work, "meta.json")))
start = int(open(os.path.join(work, "start")).read())
interval, gcpu = meta["interval"], meta["gcov_cpu"]


def read_stats(path):
    d = {}
    try:
        for ln in open(path):
            k, _, v = ln.partition(":")
            d[k.strip()] = v.strip()
    except OSError:
        pass
    return d


def num(d, k):
    try:
        return float(d.get(k, "0").rstrip("%"))
    except ValueError:
        return 0.0


def cpu_times():
    r = {}
    for ln in open("/proc/stat"):
        m = re.match(r"cpu(\d+) (.*)", ln)
        if m:
            v = list(map(int, m.group(2).split()[:8]))
            r[int(m.group(1))] = (sum(v), v[3] + v[4])
    return r


def pin(cpu):
    return lambda: os.sched_setaffinity(0, {cpu})


def gcov_summary(gdir):
    gcda = [f for f in os.listdir(gdir) if f.endswith(".gcda")]
    if not gcda:
        return 0, 0, 0, 0
    p = subprocess.run(["gcov", "-n", "-b"] + gcda, cwd=gdir, capture_output=True, text=True,
                       preexec_fn=pin(gcpu))
    lh = lt = bh = bt = 0.0
    keep = False
    for ln in p.stdout.splitlines():
        if ln.startswith("File "):
            keep = "harness" not in ln
        m = re.match(r"(Lines executed|Taken at least once):([\d.]+)% of (\d+)", ln)
        if m and keep:
            hit = float(m.group(2)) / 100 * int(m.group(3))
            if m.group(1) == "Lines executed":
                lh, lt = lh + hit, lt + int(m.group(3))
            else:
                bh, bt = bh + hit, bt + int(m.group(3))
    return round(lh), int(lt), round(bh), int(bt)


lanes = []
for L in meta["lanes"]:
    sub = "main" if L["fuzzer"] == "rn2" else "default"
    lanes.append(dict(L, dir=os.path.join(work, "out-%s" % L["id"], sub),
                      gdir=os.path.join(work, "gcov-%s" % L["id"]), seen=set(),
                      series=[], prev=None, eps_now=0.0, lines=0, branches=0,
                      lines_total=0, branches_total=0, first_crash=None, replayed=0,
                      replay_s=0.0, stats={}))


def replay(L):
    qd = os.path.join(L["dir"], "queue")
    try:
        names = sorted(f for f in os.listdir(qd) if not f.startswith("."))
    except OSError:
        return
    t0 = time.time()
    binp = os.path.join(L["gdir"], "bin")
    for f in names:
        p = os.path.join(qd, f)
        if f in L["seen"] or not os.path.isfile(p):
            continue
        L["seen"].add(f)
        try:
            with open(p, "rb") as fh:
                subprocess.run([binp], stdin=fh, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=5, preexec_fn=pin(gcpu))
        except (subprocess.TimeoutExpired, OSError):
            pass
    L["lines"], L["lines_total"], L["branches"], L["branches_total"] = gcov_summary(L["gdir"])
    L["replayed"] = len(L["seen"])
    L["replay_s"] = round(L["replay_s"] + time.time() - t0, 1)


prev_cpu = cpu_times()
util_sum = {c: 0.0 for c in prev_cpu}
util_n = 0
util_now = {c: 0.0 for c in prev_cpu}
last_cov = -COV_EVERY
status = "running"

while True:
    done = os.path.exists(os.path.join(work, "fuzzers-done"))
    now = time.time()
    t = int(now - start)
    cur = cpu_times()
    for c, (tot, idle) in cur.items():
        dt, di = tot - prev_cpu[c][0], idle - prev_cpu[c][1]
        util_now[c] = round(100.0 * (dt - di) / dt, 1) if dt > 0 else 0.0
        util_sum[c] += util_now[c]
    util_n += 1
    prev_cpu = cur

    if done or t - last_cov >= COV_EVERY:
        last_cov = t
        for L in lanes:
            replay(L)

    for L in lanes:
        s = read_stats(os.path.join(L["dir"], "fuzzer_stats"))
        L["stats"] = {k: s.get(k, "") for k in ("execs_done", "execs_per_sec", "corpus_count",
                                                "edges_found", "stability", "cycles_done",
                                                "saved_crashes", "saved_hangs", "run_time",
                                                "last_update", "bitmap_cvg", "exec_timeout")}
        execs, lu = num(s, "execs_done"), num(s, "last_update")
        if L["prev"] and lu > L["prev"][0]:
            L["eps_now"] = round((execs - L["prev"][1]) / (lu - L["prev"][0]), 1)
        if not L["prev"] or lu > L["prev"][0]:
            L["prev"] = (lu, execs)
        rt = max(num(s, "run_time"), 1.0)
        try:
            q = sum(1 for f in os.listdir(os.path.join(L["dir"], "queue")) if not f.startswith("."))
        except OSError:
            q = 0
        cr = int(num(s, "saved_crashes"))
        if cr and L["first_crash"] is None:
            L["first_crash"] = t
        L["series"].append([t, int(execs), round(execs / rt, 1), L["eps_now"], q, cr,
                            int(num(s, "saved_hangs")), int(num(s, "edges_found")),
                            L["lines"], L["branches"], int(num(s, "cycles_done"))])

    if done:
        status = "done"
    doc = {
        "meta": {k: v for k, v in meta.items() if k != "lanes"},
        "status": status, "start": start, "now": int(now), "elapsed": t, "cov_every": COV_EVERY,
        "cols": COLS,
        "util_now": [util_now[c] for c in sorted(util_now)],
        "util_avg": [round(util_sum[c] / util_n, 1) for c in sorted(util_sum)],
        "lanes": [{k: L[k] for k in ("id", "fuzzer", "target", "cpu", "lines", "lines_total",
                                     "branches", "branches_total", "first_crash", "replayed",
                                     "replay_s", "stats", "series")} for L in lanes],
    }
    for path in {out, os.path.join(work, "live.json")}:
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        os.replace(tmp, path)
    if done:
        break
    time.sleep(max(1.0, interval - (time.time() - now)))
