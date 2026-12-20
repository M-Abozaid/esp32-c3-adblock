#!/usr/bin/env python3
"""Report figures (static SVG, no dependencies) from results/analysis/*.csv and results/bench.csv.

Usage: bench_figures.py [--analysis results/analysis] [--bench results/bench.csv] [--out results/figures]

  fp_vs_k.svg          FP vs k: theory line, sim on real (Tranco) domains, device with 95% CI
  throughput_vs_k.svg  synthetic lookups/s vs k: cost model line, device points, no-Bloom baseline
  ab_lookup.svg        per-name lookup time, no Bloom vs Bloom, clean and blocked names
  fp_vs_m.svg          FP vs Bloom size (auto k), with the RAM ceiling measured on the device

Every mark carries a <title> (hover tooltip in a browser); the numbers behind each
figure are the CSV tables next to it. Palette: the dataviz reference categorical
slots 1-3, validated all-pairs (CVD dE >= 12.6); the low-contrast slots are always
direct-labelled.
"""
import argparse, csv, os, statistics
from collections import defaultdict

S1, S2, S3 = "#257de0", "#f47230", "#00b894"         # categorical slots 1..3
TXT, TXT2, GRID, AXIS, SURF = "#191919", "#666666", "#e6e6e6", "#bdbdbd", "#ffffff"
FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
W, H = 720, 420
ML, MR, MT, MB = 64, 150, 84, 56                        # right margin holds direct labels


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Fig:
    def __init__(self, title, subtitle, xlab, ylab, xr, yr, yticks, xticks, yfmt=str):
        self.el = []
        self.xr, self.yr = xr, yr
        self.pw, self.ph = W - ML - MR, H - MT - MB
        self.el.append(f'<rect width="{W}" height="{H}" fill="{SURF}"/>')
        self.el.append(f'<text x="{ML}" y="26" font-size="16" font-weight="600" fill="{TXT}">{esc(title)}</text>')
        self.el.append(f'<text x="{ML}" y="45" font-size="12" fill="{TXT2}">{esc(subtitle)}</text>')
        for v in yticks:
            y = self.y(v)
            self.el.append(f'<line x1="{ML}" x2="{ML + self.pw}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
            self.el.append(f'<text x="{ML - 8}" y="{y + 4:.1f}" font-size="11" fill="{TXT2}" text-anchor="end">{esc(yfmt(v))}</text>')
        for v, lab in xticks:
            x = self.x(v)
            self.el.append(f'<text x="{x:.1f}" y="{MT + self.ph + 18}" font-size="11" fill="{TXT2}" text-anchor="middle">{esc(lab)}</text>')
        self.el.append(f'<line x1="{ML}" x2="{ML + self.pw}" y1="{MT + self.ph}" y2="{MT + self.ph}" stroke="{AXIS}" stroke-width="1"/>')
        self.el.append(f'<text x="{ML + self.pw / 2}" y="{H - 14}" font-size="12" fill="{TXT2}" text-anchor="middle">{esc(xlab)}</text>')
        self.el.append(f'<text transform="translate(16,{MT + self.ph / 2}) rotate(-90)" font-size="12" fill="{TXT2}" text-anchor="middle">{esc(ylab)}</text>')

    def x(self, v):
        return ML + (v - self.xr[0]) / (self.xr[1] - self.xr[0]) * self.pw

    def y(self, v):
        return MT + self.ph - (v - self.yr[0]) / (self.yr[1] - self.yr[0]) * self.ph

    def line(self, pts, color, tip=None, dash=False):
        d = " ".join(f"{'M' if i == 0 else 'L'}{self.x(a):.1f},{self.y(b):.1f}" for i, (a, b) in enumerate(pts))
        da = ' stroke-dasharray="6 4"' if dash else ""
        t = f"<title>{esc(tip)}</title>" if tip else ""
        self.el.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"{da}>{t}</path>')

    def dot(self, a, b, color, tip, r=4.5, shape="circle"):
        cx, cy = self.x(a), self.y(b)
        if shape == "square":
            mark = f'<rect x="{cx - r:.1f}" y="{cy - r:.1f}" width="{2 * r}" height="{2 * r}" rx="1.5" fill="{color}" stroke="{SURF}" stroke-width="2"/>'
        elif shape == "diamond":
            mark = (f'<path d="M{cx:.1f},{cy - r - 1:.1f} L{cx + r + 1:.1f},{cy:.1f} L{cx:.1f},{cy + r + 1:.1f} L{cx - r - 1:.1f},{cy:.1f} Z" '
                    f'fill="{color}" stroke="{SURF}" stroke-width="2"/>')
        else:
            mark = f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r}" fill="{color}" stroke="{SURF}" stroke-width="2"/>'
        # invisible larger hit target carries the tooltip
        self.el.append(f'<g>{mark}<circle cx="{cx:.1f}" cy="{cy:.1f}" r="10" fill="transparent"><title>{esc(tip)}</title></circle></g>')

    def errbar(self, a, lo, hi, color):
        x = self.x(a)
        self.el.append(f'<path d="M{x - 4:.1f},{self.y(lo):.1f} H{x + 4:.1f} M{x:.1f},{self.y(lo):.1f} V{self.y(hi):.1f} M{x - 4:.1f},{self.y(hi):.1f} H{x + 4:.1f}" '
                       f'stroke="{color}" stroke-width="1.5" fill="none"/>')

    def hline(self, v, label, color=TXT2):
        y = self.y(v)
        self.el.append(f'<line x1="{ML}" x2="{ML + self.pw}" y1="{y:.1f}" y2="{y:.1f}" stroke="{color}" stroke-width="1.5" stroke-dasharray="4 3"/>')
        self.el.append(f'<text x="{ML + self.pw + 8}" y="{y + 4:.1f}" font-size="11" fill="{TXT2}">{esc(label)}</text>')

    def vline(self, v, label, ly=12):
        x = self.x(v)
        self.el.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{MT}" y2="{MT + self.ph}" stroke="{AXIS}" stroke-width="1" stroke-dasharray="4 3"/>')
        self.el.append(f'<text x="{x + 4:.1f}" y="{MT + ly}" font-size="11" fill="{TXT2}">{esc(label)}</text>')

    def label(self, a, b, text, dy=0, color=TXT, weight="500"):
        self.el.append(f'<text x="{self.x(a) + 8:.1f}" y="{self.y(b) + 4 + dy:.1f}" font-size="12" font-weight="{weight}" fill="{color}">{esc(text)}</text>')

    def legend(self, items):          # (color, text, kind) kind: line|dot|square|diamond
        x = ML
        for color, text, kind in items:
            y = MT - 20
            if kind == "line":
                self.el.append(f'<line x1="{x}" x2="{x + 18}" y1="{y}" y2="{y}" stroke="{color}" stroke-width="2"/>'); off = 24
            elif kind == "dash":
                self.el.append(f'<line x1="{x}" x2="{x + 18}" y1="{y}" y2="{y}" stroke="{color}" stroke-width="1.5" stroke-dasharray="4 3"/>'); off = 24
            elif kind == "square":
                self.el.append(f'<rect x="{x}" y="{y - 5}" width="10" height="10" rx="1.5" fill="{color}"/>'); off = 16
            elif kind == "diamond":
                self.el.append(f'<path d="M{x + 5},{y - 6} L{x + 11},{y} L{x + 5},{y + 6} L{x - 1},{y} Z" fill="{color}"/>'); off = 16
            else:
                self.el.append(f'<circle cx="{x + 5}" cy="{y}" r="5" fill="{color}"/>'); off = 16
            self.el.append(f'<text x="{x + off}" y="{y + 4}" font-size="12" fill="{TXT}">{esc(text)}</text>')
            x += off + 7.2 * len(text) + 18

    def save(self, path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
                    f'font-family="{FONT}" role="img">\n' + "\n".join(self.el) + "\n</svg>\n")
        print("  ->", path)


def rd(path):
    return list(csv.DictReader(open(path, encoding="utf-8"))) if os.path.exists(path) else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--analysis", default="results/analysis")
    ap.add_argument("--bench", default="results/bench.csv")
    ap.add_argument("--out", default="results/figures")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    ks = rd(os.path.join(a.analysis, "k_sweep.csv"))
    dfp = [r for r in rd(os.path.join(a.analysis, "device_fp.csv")) if not r["label"].endswith("_ctrl")]
    dmod = rd(os.path.join(a.analysis, "device_model.csv"))
    ms = rd(os.path.join(a.analysis, "m_sweep.csv"))
    bench = rd(a.bench)
    auto = next(int(r["k"]) for r in ks if r["auto"] == "1")

    # ---- 1. FP vs k ----
    f = Fig("False-positive rate vs number of hash functions k",
            "m = 64 KiB, n = 148,351 domains (3.53 bits/domain). Lower is better: a false positive costs one flash read.",
            "hash functions k", "false-positive rate", (0.5, 12.5), (0, 0.7),
            [0, .1, .2, .3, .4, .5, .6, .7], [(k, str(k)) for k in range(1, 13)], lambda v: f"{v * 100:.0f}%")
    f.vline(auto, f"auto k = {auto}")
    th = [(int(r["k"]), float(r["fp_theory"])) for r in ks]
    f.line(th, S1, "theory (1 - e^(-kn/m))^k")
    for r in ks:
        v = float(r["fp_tranco_unique"])
        f.dot(int(r["k"]), v, S2, f"k={r['k']}: sim on {''}Tranco domains {v * 100:.2f}% (theory {float(r['fp_theory']) * 100:.2f}%)", r=4, shape="square")
    for r in dfp:
        k, v, lo, hi = int(r["k"]), float(r["fp_device"]), float(r["ci95_lo"]), float(r["ci95_hi"])
        f.errbar(k + 0.18, lo, hi, S3)
        f.dot(k + 0.18, v, S3, f"k={k}: device {v * 100:.2f}% (95% CI {lo * 100:.2f}-{hi * 100:.2f}%, {r['probes']} probes)", shape="diamond")
    last = th[-1]
    f.label(last[0], last[1], "theory", color=TXT)
    kmin = min(ks, key=lambda r: float(r["fp_theory"]))
    f.label(2, float(kmin["fp_theory"]), f"min {float(kmin['fp_theory']) * 100:.1f}%", dy=16, color=TXT2, weight="400")
    f.legend([(S1, "theory", "line"), (S2, "sim, ~1M real domains", "square"), (S3, "ESP32-C3 (95% CI)", "diamond")])
    f.save(os.path.join(a.out, "fp_vs_k.svg"))

    # ---- 2. throughput vs k ----
    base = next((float(r["measured_lookups_s"]) for r in dmod if r["label"] == "A_nobloom"), None)
    pts = [(int(r["k"]), float(r["pred_lookups_s"])) for r in ks]
    ymax = 6000
    f = Fig("Clean-domain lookups per second vs k (on-chip, no network)",
            "Model: T(k) = t_bloom(k) + FP(k) * t_flash, t_flash ~ 0.98 ms. Device: 5 x 20,000 random clean hashes per k.",
            "hash functions k", "lookups / second", (0.5, 12.5), (0, ymax),
            [0, 1000, 2000, 3000, 4000, 5000, 6000], [(k, str(k)) for k in range(1, 13)], lambda v: f"{v:,.0f}")
    f.vline(auto, f"auto k = {auto}")
    f.line(pts, S1, "cost model")
    for r in dmod:
        k = int(r["k"])
        if not k or r["label"].endswith("_ctrl"):
            continue
        v = float(r["measured_lookups_s"])
        f.dot(k, v, S2, f"k={k}: device {v:,.0f}/s (sd {r['sd']}), model {float(r['model_lookups_s']):,.0f}/s ({r['model_err_pct']}%)", shape="square")
    if base:
        f.hline(base, f"no Bloom: {base:,.0f}/s")
    f.label(pts[-1][0], pts[-1][1], "model")
    f.legend([(S1, "cost model", "line"), (S2, "ESP32-C3, mean of 5 runs", "square"), (TXT2, "no Bloom filter", "dash")])
    f.save(os.path.join(a.out, "throughput_vs_k.svg"))

    # ---- 3. A vs B lookup time per name ----
    g = defaultdict(list)
    for r in bench:
        if r["test"] == "dns" and r["series"] == "query" and r["label"] in ("A_nobloom", "B_bloom"):
            g[(r["dataset"], r["label"])].append(float(r["mean_ns"]) / 1000)
    if g:
        f = Fig("Lookup time per DNS name: no Bloom vs Bloom (k = 2)",
                "Mean on-chip isBlocked() time, 2,000 names x 5 runs each. Bloom answers most clean names from RAM.",
                "", "mean lookup time (us)", (0, 2), (0, 1400),
                [0, 200, 400, 600, 800, 1000, 1200, 1400], [(0.5, "clean names (Tranco top)"), (1.5, "blocked names")], lambda v: f"{v:,.0f}")
        bw = 0.28
        for i, ds in enumerate(("clean", "blocked")):
            for j, (lab, col, nm) in enumerate((("A_nobloom", S1, "no Bloom"), ("B_bloom", S2, "Bloom k=2"))):
                vals = g.get((ds, lab))
                if not vals:
                    continue
                v = statistics.median(vals)
                x0 = f.x(i + 0.5) + (-bw * f.pw / 2 - 1 if j == 0 else 1)
                wpx = bw * f.pw / 2 - 1
                y = f.y(v); y0 = f.y(0); h = y0 - y
                rr = min(4, h / 2)
                d = (f"M{x0:.1f},{y0:.1f} V{y + rr:.1f} Q{x0:.1f},{y:.1f} {x0 + rr:.1f},{y:.1f} H{x0 + wpx - rr:.1f} "
                     f"Q{x0 + wpx:.1f},{y:.1f} {x0 + wpx:.1f},{y + rr:.1f} V{y0:.1f} Z")
                f.el.append(f'<path d="{d}" fill="{col}"><title>{esc(f"{nm}, {ds} names: {v:,.0f} us mean (median of 5 runs)")}</title></path>')
                f.el.append(f'<text x="{x0 + wpx / 2:.1f}" y="{y - 6:.1f}" font-size="12" font-weight="500" fill="{TXT}" text-anchor="middle">{v:,.0f} us</text>')
        f.legend([(S1, "no Bloom", "square"), (S2, "Bloom, k = 2", "square")])
        f.save(os.path.join(a.out, "ab_lookup.svg"))

    # ---- 4. FP vs m ----
    if ms:
        f = Fig("False-positive rate vs Bloom filter size (auto k)",
                "n = 148,351. 128 KiB does not fit: the largest free heap block without the filter is ~112 KiB.",
                "Bloom filter size (KiB of RAM)", "false-positive rate", (-0.5, len(ms) - 0.5), (0, 1.1),
                [0, .2, .4, .6, .8, 1.0], [(i, r["kib"]) for i, r in enumerate(ms)], lambda v: f"{v * 100:.0f}%")
        pts = [(i, float(r["fp_random"])) for i, r in enumerate(ms)]
        f.line(pts, S1)
        for i, r in enumerate(ms):
            v = float(r["fp_random"])
            f.dot(i, v, S1, f"{r['kib']} KiB, k={r['k']}: FP {v * 100:.1f}%, {float(r['flash_avoided']) * 100:.0f}% flash reads avoided")
            f.label(i, v, f"k={r['k']}  {v * 100:.1f}%", dy=-12 if i else 22, color=TXT2, weight="400")
        cur = next(i for i, r in enumerate(ms) if r["kib"] == "64")
        f.vline(cur, "firmware: 64 KiB")
        if any(r["kib"] == "128" for r in ms):
            f.vline(next(i for i, r in enumerate(ms) if r["kib"] == "128") - 0.5, "RAM ceiling", ly=30)
        f.legend([(S1, "sim, random clean hashes", "line")])
        f.save(os.path.join(a.out, "fp_vs_m.svg"))


if __name__ == "__main__":
    main()
