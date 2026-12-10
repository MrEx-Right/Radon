"""Render the README benchmark charts from the raw campaign data.

usage: python3 bench/plot.py   (from the repo root)

Reads  bench/results/hybrid/data.json   (coverage run, bench/hybrid.sh)
       bench/results/bugfarm/data.json  (bug hunt,     bench/bugfarm/run.sh)
Writes assets/bench/{coverage,bugs-over-time,bug-matrix}{,-dark}.svg

Palette: rn2 green, AFL++ blue, checked with the dataviz validator (CVD and
normal-vision separation, contrast) against white and against #0d1117.
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "bench")
FONT = "Inter, Segoe UI, Helvetica Neue, Arial, sans-serif"
THEMES = {
    "": dict(bg="#ffffff", ink="#1f2328", mut="#59636e", rule="#d1d9e0", rn2="#16a34a", afl="#257de0"),
    "-dark": dict(bg="#0d1117", ink="#e6edf3", mut="#9198a1", rule="#30363d", rn2="#1fb35a", afl="#338ced"),
}
NAME = {"rn2": "rn2", "afl": "AFL++"}


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg(w, h, th, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'font-family="{FONT}" font-size="13">'
            f'<rect width="{w}" height="{h}" rx="8" fill="{th["bg"]}"/>{body}</svg>\n')


def text(x, y, s, th, anchor="start", size=13, weight=400, fill=None):
    return (f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" font-size="{size}" '
            f'font-weight="{weight}" fill="{fill or th["mut"]}">{esc(s)}</text>')


def legend(x, y, th, items):
    out, cx = "", x
    for label, color, dash in items:
        d = ' stroke-dasharray="6 4"' if dash else ""
        out += f'<line x1="{cx}" y1="{y - 4}" x2="{cx + 22}" y2="{y - 4}" stroke="{color}" stroke-width="2.5"{d}/>'
        out += text(cx + 28, y, label, th, fill=th["ink"])
        cx += 28 + 8 * len(label) + 26
    return out


def path(pts, X, Y):
    return "".join(("L" if i else "M") + f"{X(t):.1f},{Y(v):.1f}" for i, (t, v) in enumerate(pts))


def steps(pts):
    out, prev = [], None
    for t, v in pts:
        if prev is not None and v != prev:
            out.append((t, prev))
        out.append((t, v))
        prev = v
    return out


def place_labels(ends, gap=16):
    ends.sort(key=lambda e: e["y"])
    for i in range(1, len(ends)):
        ends[i]["ly"] = max(ends[i]["y"], ends[i - 1].get("ly", ends[i - 1]["y"]) + gap)
    return ends


def nice_step(raw):
    p = 10 ** len(str(int(max(raw, 1)))) / 10
    for m in (1, 2, 2.5, 5, 10):
        if m * p >= raw:
            return m * p
    return 10 * p


# ------------------------------------------------------------- coverage --
def coverage(d, th):
    W, H = 900, 380
    cols = d["cols"]
    li = cols.index("lines")
    dur = d["meta"]["dur"]
    panels = [("cjson", "cJSON 1.7.18"), ("png", "libpng 1.6.44")]
    body = text(24, 34, "Library lines covered over a 30-minute run (gcov replay of each queue)", th,
                size=15, weight=600, fill=th["ink"])
    body += legend(24, 60, th, [("rn2", th["rn2"], False), ("AFL++", th["afl"], False)])
    pw, top, bot = (W - 48 - 40) / 2, 96, H - 40
    for k, (tg, title) in enumerate(panels):
        x0 = 24 + k * (pw + 40)
        lanes = [L for L in d["lanes"] if L["target"] == tg]
        series = {L["fuzzer"]: [(r[0], r[li]) for r in L["series"] if r[li] > 0] for L in lanes}
        tot = lanes[0]["lines_total"]
        vals = [v for s in series.values() for _, v in s]
        step = nice_step((max(vals) - min(vals)) / 4)
        lo = (min(vals) // step) * step
        hi = -(-max(vals) // step) * step
        ml, mr = 46, 92
        X = lambda t, x0=x0: x0 + ml + (pw - ml - mr) * t / dur
        Y = lambda v: bot - (bot - top) * (v - lo) / (hi - lo)
        body += text(x0, top - 12, f"{title}  ·  {tot:,} lines", th, weight=600, fill=th["ink"])
        v = lo
        while v <= hi:
            body += f'<line x1="{x0 + ml}" x2="{x0 + pw - mr}" y1="{Y(v):.1f}" y2="{Y(v):.1f}" stroke="{th["rule"]}" stroke-width="1"/>'
            body += text(x0 + ml - 8, Y(v) + 4, f"{v:,.0f}", th, anchor="end", size=12)
            v += step
        for m in range(0, dur // 60 + 1, 10):
            body += text(X(m * 60), bot + 20, f"{m} min" if m else "0", th, anchor="middle", size=12)
        ends = []
        for fz in ("afl", "rn2"):
            pts = steps(series[fz])
            c = th[fz]
            body += f'<path d="{path(pts, X, Y)}" fill="none" stroke="{c}" stroke-width="2" stroke-linejoin="round"/>'
            t, v = pts[-1]
            ends.append(dict(x=X(t), y=Y(v), v=v, c=c, n=NAME[fz], pct=100 * v / tot))
        for e in place_labels(ends):
            body += f'<circle cx="{e["x"]:.1f}" cy="{e["y"]:.1f}" r="4" fill="{e["c"]}" stroke="{th["bg"]}" stroke-width="2"/>'
            body += text(e["x"] + 9, e.get("ly", e["y"]) + 4, f'{e["n"]} {e["v"]:,}', th, weight=600, fill=th["ink"])
        body += f'<line x1="{x0 + ml}" x2="{x0 + pw - mr}" y1="{bot}" y2="{bot}" stroke="{th["mut"]}" stroke-width="1"/>'
    return svg(W, H, th, body)


# --------------------------------------------------------- bugs over time --
def lanes_sorted(d):
    return sorted(d["lanes"], key=lambda L: (L["fuzzer"] != "rn2", L["rep"]))


def bugs_over_time(d, th):
    W, H = 900, 360
    dur = d["meta"]["dur"]
    body = text(24, 34, "Planted bugs found (of 20) — two independent runs per fuzzer, 30 minutes", th,
                size=15, weight=600, fill=th["ink"])
    items = [(f"{NAME[L['fuzzer']]} run {L['rep']}", th[L["fuzzer"]], L["rep"] == 2) for L in lanes_sorted(d)]
    body += legend(24, 60, th, items)
    ml, mr, top, bot = 70, 150, 90, H - 40
    X = lambda t: ml + (W - ml - mr) * t / dur
    Y = lambda v: bot - (bot - top) * v / 20
    for v in (0, 5, 10, 15, 20):
        body += f'<line x1="{ml}" x2="{W - mr}" y1="{Y(v):.1f}" y2="{Y(v):.1f}" stroke="{th["rule"]}" stroke-width="1"/>'
        body += text(ml - 10, Y(v) + 4, v, th, anchor="end", size=12)
    for m in range(0, dur // 60 + 1, 5):
        body += text(X(m * 60), bot + 20, f"{m} min" if m else "0", th, anchor="middle", size=12)
    ends = []
    for L in lanes_sorted(d):
        # from each bug's first-find time (file mtime), not the sampler rows,
        # which start late when triage lags
        ts = sorted(f["t"] for f in L["found"].values())
        pts = [(0, 0)] + [(t, i + 1) for i, t in enumerate(ts)] + [(L["series"][-1][0], len(ts))]
        pts = steps(pts)
        c = th[L["fuzzer"]]
        dash = ' stroke-dasharray="6 4"' if L["rep"] == 2 else ""
        body += f'<path d="{path(pts, X, Y)}" fill="none" stroke="{c}" stroke-width="2"{dash} stroke-linejoin="round"/>'
        t, v = pts[-1]
        ends.append(dict(x=X(t), y=Y(v), v=v, c=c, n=f"{NAME[L['fuzzer']]} run {L['rep']}"))
    for e in place_labels(ends):
        body += f'<circle cx="{e["x"]:.1f}" cy="{e["y"]:.1f}" r="4" fill="{e["c"]}" stroke="{th["bg"]}" stroke-width="2"/>'
        body += text(e["x"] + 9, e.get("ly", e["y"]) + 4, f'{e["n"]}: {e["v"]}', th, weight=600, fill=th["ink"])
    body += f'<line x1="{ml}" x2="{W - mr}" y1="{bot}" y2="{bot}" stroke="{th["mut"]}" stroke-width="1"/>'
    return svg(W, H, th, body)


# -------------------------------------------------------------- matrix --
TIER = {"kolay": "easy", "orta": "medium", "zor": "hard"}
CLS = {1: "stack-buffer-overflow", 2: "heap-buffer-overflow (off by one)", 3: "heap-buffer-overflow (read)",
       4: "heap-use-after-free (read)", 5: "double free", 6: "NULL dereference",
       7: "integer overflow → heap overflow", 8: "global-buffer-overflow", 9: "stack-buffer-underflow",
       10: "free() of a stack address", 11: "heap overflow via strcpy", 12: "negative-size memcpy",
       13: "heap-use-after-free (write)", 14: "stack overflow (16 MB VLA)", 15: "stack overflow (recursion)",
       16: "infinite loop: zero stride", 17: "infinite loop: list cycle", 18: "infinite loop: uint8 stride",
       19: "infinite loop: escape parser", 20: "infinite loop: checksum retry"}


def matrix(d, th):
    Ls = lanes_sorted(d)
    rows = []
    for tier in ("kolay", "orta", "zor"):
        rows.append(("tier", TIER[tier]))
        rows += [("bug", b) for b in d["bugs"] if b["tier"] == tier]
    rh, top, lw, cw = 24, 92, 330, 130
    W = lw + cw * len(Ls) + 40
    H = top + rh * len(rows) + 52
    body = text(24, 34, "Who found which bug, and when (minutes:seconds to first crash or hang)", th,
                size=15, weight=600, fill=th["ink"])
    for j, L in enumerate(Ls):
        cx = lw + cw * j + cw / 2
        body += text(cx, top - 14, f"{NAME[L['fuzzer']]} run {L['rep']}", th, anchor="middle", weight=600, fill=th["ink"])
    y = top
    for kind, v in rows:
        if kind == "tier":
            body += f'<line x1="24" x2="{W - 24}" y1="{y + 3}" y2="{y + 3}" stroke="{th["rule"]}"/>'
            body += text(24, y + 18, f"{v} bugs", th, size=12, weight=600)
            y += rh
            continue
        b = v
        loop = "  (hang)" if b["kind"] == "hang" else ""
        body += text(24, y + 16, f"B{b['id']:02d}", th, weight=600, fill=th["ink"])
        body += text(62, y + 16, CLS[b["id"]] + loop, th, fill=th["ink"])
        for j, L in enumerate(Ls):
            cx = lw + cw * j + cw / 2
            f = L["found"].get(str(b["id"]))
            if f:
                t = f["t"]
                body += f'<circle cx="{cx - 30:.1f}" cy="{y + 11.5:.1f}" r="5" fill="{th[L["fuzzer"]]}"/>'
                body += text(cx - 18, y + 16, f"{t // 60}:{t % 60:02d}", th, fill=th["ink"])
            else:
                body += text(cx - 18, y + 16, "—", th)
        y += rh
    tot = []
    for L in Ls:
        tot.append(len(L["found"]))
    body += f'<line x1="24" x2="{W - 24}" y1="{y + 4}" y2="{y + 4}" stroke="{th["mut"]}"/>'
    body += text(24, y + 26, "found", th, weight=600, fill=th["ink"])
    for j, n in enumerate(tot):
        body += text(lw + cw * j + cw / 2, y + 26, f"{n} / 20", th, anchor="middle", weight=700, fill=th["ink"])
    return svg(W, H, th, body)


def main():
    os.makedirs(OUT, exist_ok=True)
    hy = json.load(open(os.path.join(ROOT, "bench", "results", "hybrid", "data.json")))
    bf = json.load(open(os.path.join(ROOT, "bench", "results", "bugfarm", "data.json")))
    for suf, th in THEMES.items():
        for name, fn, d in (("coverage", coverage, hy), ("bugs-over-time", bugs_over_time, bf),
                            ("bug-matrix", matrix, bf)):
            with open(os.path.join(OUT, f"{name}{suf}.svg"), "w", encoding="utf-8") as fh:
                fh.write(fn(d, th))
    print("wrote", sorted(os.listdir(OUT)))


main()
