"""Sampler for bench/bugfarm/run.sh: stats + crash/hang triage into one JSON.

usage: sampler.py <workdir> <json-out> <bugs.json>

Every `interval` seconds: read each lane's fuzzer_stats, then replay every new
file in its crashes/ and hangs/ through the TRIAGE build (pinned to
triage_cpu). The last "@@BUG nn" marker names the planted bug; the time found
is the file's mtime relative to the campaign start.
"""
import json
import os
import re
import subprocess
import sys
import time

work, out, bugs_path = sys.argv[1:4]
meta = json.load(open(os.path.join(work, "meta.json")))
bugs = json.load(open(bugs_path))
start = int(open(os.path.join(work, "start")).read())
interval, tcpu = meta["interval"], meta["triage_cpu"]
TRIAGE = os.path.join(work, "bf-triage")
ENV = dict(os.environ, ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:symbolize=0")
HANG_S = 1.0   # a planted loop never ends; anything still running after 1 s is a hang
BUDGET_S = 7.0  # triage time per tick, so snapshots keep flowing while a backlog drains
COLS = ["t", "execs", "eps", "saved_crashes", "saved_hangs", "bugs", "crash_bugs", "hang_bugs"]


def stats(path):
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


def triage(path):
    try:
        with open(path, "rb") as fh:
            p = subprocess.run([TRIAGE], stdin=fh, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               timeout=HANG_S, env=ENV, preexec_fn=lambda: os.sched_setaffinity(0, {tcpu}))
        err, kind = p.stderr.decode("latin-1"), ("crash" if p.returncode else "none")
    except subprocess.TimeoutExpired as e:
        err, kind = (e.stderr or b"").decode("latin-1"), "hang"
    marks = re.findall(r"@@BUG (\d+)", err)
    m = re.search(r"ERROR: AddressSanitizer: (?:attempting )?([\w-]+)", err)
    return (int(marks[-1]) if marks else None), kind, (m.group(1) if m else "")


lanes = []
for L in meta["lanes"]:
    sub = "main" if L["fuzzer"] == "rn2" else "default"
    lanes.append(dict(L, dir=os.path.join(work, "out-" + L["id"], sub), seen=set(), found={},
                      hits={}, unrepro=0, triaged=0, series=[], stats={}))

kinds = {b["id"]: b["kind"] for b in bugs}
while True:
    done = os.path.exists(os.path.join(work, "fuzzers-done"))
    now = time.time()
    t = int(now - start)
    pending = []
    for L in lanes:
        for sub in ("crashes", "hangs"):
            d = os.path.join(L["dir"], sub)
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for f in names:
                p = os.path.join(d, f)
                if (sub, f) in L["seen"] or f.startswith("README") or not os.path.isfile(p):
                    continue
                pending.append((os.path.getmtime(p), L, sub, f, p))
    pending.sort(key=lambda x: x[0])  # oldest first, fair across lanes
    t0 = time.time()
    for _, L, sub, f, p in pending:
        if not done and time.time() - t0 > BUDGET_S:
            break
        L["seen"].add((sub, f))
        bug, kind, asan = triage(p)
        L["triaged"] += 1
        if bug is None:
            L["unrepro"] += 1
            continue
        L["hits"][bug] = L["hits"].get(bug, 0) + 1
        tf = max(0, int(os.path.getmtime(p) - start))
        cur = L["found"].get(bug)
        if cur is None or tf < cur["t"]:
            L["found"][bug] = {"t": tf, "dir": sub, "kind": kind, "asan": asan, "file": f[:60]}
    backlog = len(pending) - sum(1 for x in pending if (x[2], x[3]) in x[1]["seen"])
    for L in lanes:
        s = stats(os.path.join(L["dir"], "fuzzer_stats"))
        L["stats"] = {k: s.get(k, "") for k in ("execs_done", "execs_per_sec", "corpus_count",
                                                "edges_found", "cycles_done", "saved_crashes",
                                                "saved_hangs", "total_tmouts", "stability",
                                                "exec_timeout", "run_time")}
        execs, rt = num(s, "execs_done"), max(num(s, "run_time"), 1.0)
        fb = L["found"]
        L["series"].append([t, int(execs), round(execs / rt, 1), int(num(s, "saved_crashes")),
                            int(num(s, "saved_hangs")), len(fb),
                            sum(1 for b in fb if kinds.get(b) == "crash"),
                            sum(1 for b in fb if kinds.get(b) == "hang")])
    doc = {
        "meta": {k: v for k, v in meta.items() if k != "lanes"},
        "bugs": bugs, "status": "done" if done and not backlog else "running", "start": start, "now": int(now),
        "elapsed": t, "cols": COLS, "backlog": backlog,
        "lanes": [{k: L[k] for k in ("id", "fuzzer", "rep", "cpu", "found", "hits", "unrepro",
                                     "triaged", "stats", "series")} for L in lanes],
    }
    for path in {out, os.path.join(work, "live.json")}:
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        os.replace(tmp, path)
    if done and not backlog:
        break
    time.sleep(max(1.0, interval - (time.time() - now)))
