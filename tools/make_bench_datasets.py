#!/usr/bin/env python3
"""Build blocked.txt / clean.txt for tools/bench_device.py (seeded, reproducible).

Inputs, in DIR (default results/datasets):
  sb_hosts.txt  StevenBlack hosts file (the base list the default blocklist uses)
  hz_light.txt  Hagezi Light domains list
  tranco.zip    Tranco top-sites list (rank,domain CSV inside the zip)

Outputs, in DIR:
  blocked.txt   2000 domains sampled from the two blocklists (seed 42)
  clean.txt     the 2000 highest-ranked Tranco domains not blocked by any suffix

Usage: make_bench_datasets.py [DIR]
"""
import csv, io, os, random, sys, zipfile

d = sys.argv[1] if len(sys.argv) > 1 else "results/datasets"
p = lambda name: os.path.join(d, name)

blocked = set()
for l in open(p("sb_hosts.txt"), encoding="utf-8", errors="ignore"):
    f = l.split()
    if len(f) >= 2 and f[0] in ("0.0.0.0", "127.0.0.1") and "." in f[1] and f[1] not in ("0.0.0.0", "localhost", "local", "broadcasthost"):
        blocked.add(f[1].lower())
for l in open(p("hz_light.txt"), encoding="utf-8", errors="ignore"):
    l = l.strip().lower()
    if l and not l.startswith("#"):
        blocked.add(l)


def is_blocked(dom):
    parts = dom.split(".")
    return any(".".join(parts[i:]) in blocked for i in range(len(parts) - 1))


rnd = random.Random(42)
with open(p("blocked.txt"), "w") as out:
    out.write("\n".join(rnd.sample(sorted(blocked), 2000)) + "\n")

clean, rank = [], 0
with zipfile.ZipFile(p("tranco.zip")) as z:
    rows = csv.reader(io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8"))
    for rank, dom in rows:
        if not is_blocked(dom.lower()):
            clean.append(dom.lower())
        if len(clean) >= 2000:
            break
with open(p("clean.txt"), "w") as out:
    out.write("\n".join(clean) + "\n")
print(len(blocked), "blocked domains in sources; wrote 2000 blocked, 2000 clean (Tranco rank <=", rank, ")")
