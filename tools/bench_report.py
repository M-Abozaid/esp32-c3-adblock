#!/usr/bin/env python3
"""Summarise results/bench.csv (from bench_device.py): median over runs per
(label, test, dataset, series), times in microseconds, plus the config of each label.

Usage: bench_report.py [results/bench.csv] [--md]
"""
import csv, statistics, sys
from collections import defaultdict

path = next((a for a in sys.argv[1:] if not a.startswith("--")), "results/bench.csv")
md = "--md" in sys.argv
rows = list(csv.DictReader(open(path, encoding="utf-8")))

def med(rs, k):
    v = [float(r[k]) for r in rs if r[k] not in ("", None)]
    return statistics.median(v) if v else None

def us(x):
    return "" if x is None else (f"{x/1000:.2f}" if x < 1e7 else f"{x/1e6:.1f} ms")

cfg = {}
for r in rows:
    cfg.setdefault(r["label"], r)
print("config:")
for lab, r in cfg.items():
    print(f"  {lab}: bloom_bits={r['bloom_bits']} k={r['bloom_k']} n_domains={r['n_domains']} "
          f"free_heap={r['free_heap']} max_block={r['max_block']} bloom_build_ms={r['bloom_build_ms']} commit={r['commit']}")

groups = defaultdict(list)
for r in rows:
    groups[(r["test"], r["dataset"], r["series"], r["label"])].append(r)

cols = ["test", "dataset", "series", "label", "runs", "n", "mean_us", "p50_us", "p90_us", "p99_us", "max_us",
        "lookups/s", "flash", "bloom_neg", "fp_rate", "lost"]
out = []
for (t, d, s, lab), rs in sorted(groups.items()):
    lps = med(rs, "lookups_per_s"); fl = med(rs, "flash"); bn = med(rs, "bloom_neg")
    fpr = med(rs, "fp_rate"); lost = med(rs, "lost"); n = med(rs, "n")
    out.append([t, d, s, lab, str(len(rs)), "" if n is None else f"{n:.0f}",
                us(med(rs, "mean_ns")), us(med(rs, "p50_ns")), us(med(rs, "p90_ns")), us(med(rs, "p99_ns")), us(med(rs, "max_ns")),
                "" if lps is None else f"{lps:.0f}", "" if fl is None else f"{fl:.0f}", "" if bn is None else f"{bn:.0f}",
                "" if fpr is None else f"{fpr:.4f}", "" if lost is None else f"{lost:.0f}"])

if md:
    print("| " + " | ".join(cols) + " |\n|" + "---|" * len(cols))
    for o in out:
        print("| " + " | ".join(o) + " |")
else:
    w = [max(len(c), *(len(o[i]) for o in out)) for i, c in enumerate(cols)]
    print("  ".join(c.ljust(w[i]) for i, c in enumerate(cols)))
    for o in out:
        print("  ".join(v.ljust(w[i]) for i, v in enumerate(o)))
