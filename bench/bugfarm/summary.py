"""Print a short per-run and per-fuzzer summary of a bugfarm data.json."""
import json
import sys

d = json.load(open(sys.argv[1]))
print("status", d["status"], "elapsed", d["elapsed"], "backlog", d.get("backlog"))
u = {}
for L in d["lanes"]:
    s = L["stats"]
    print(L["id"], sorted(map(int, L["found"])), "eps", s.get("execs_per_sec"),
          "crashes", s.get("saved_crashes"), "hangs", s.get("saved_hangs"), "unrepro", L["unrepro"])
    u.setdefault(L["fuzzer"], set()).update(map(int, L["found"]))
for f, s in u.items():
    print(f, len(s), sorted(s))
ls = sorted(d["lanes"], key=lambda L: (L["fuzzer"] != "rn2", L["rep"]))
print("bug  " + " ".join(f"{L['id']:>8}" for L in ls) + "  files(rn2/afl)")
for b in d["bugs"]:
    k = str(b["id"])
    row = [L["found"].get(k, {}).get("t") for L in ls]
    hits = [sum(L["hits"].get(k, 0) for L in ls if L["fuzzer"] == f) for f in ("rn2", "afl")]
    print(f"B{b['id']:02d} " + " ".join(f"{'-' if t is None else f'{t // 60}:{t % 60:02d}':>8}" for t in row),
          f" {hits[0]}/{hits[1]}", b["tier"])
