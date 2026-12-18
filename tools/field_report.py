#!/usr/bin/env python3
"""Turn the daily field-study pulls (tools/field_pull.py) into tables for the report.

    python tools/field_report.py                  # reads results/field/raw/*.json
    python tools/field_report.py --tz-offset 7    # hour-of-day in UTC+7 instead of local time

Writes to results/field/:
  hourly.csv       one row per device hour (merged across pulls, reboots detected)
  daily.csv        per calendar day
  hour_of_day.csv  mean traffic per hour of the day
  latency.csv      percentiles per lookup path, live traffic, all boots merged
  summary.md       the numbers for the report

Counterfactual for the no-Bloom firmware: the device keeps a shadow copy of the decision
cache as the no-Bloom build would fill it, so shadow_flash is the exact number of flash
reads that build would have made on the same traffic. Its lookup time is estimated as the
measured lookup time + (shadow_flash - actual flash reads) x mean flash-read time.
Standard library only.
"""
import argparse, csv, glob, json, os
from collections import defaultdict
from datetime import datetime, timedelta, timezone

COLS = ["start_s", "n_domains", "k", "q_blocked", "q_allowed", "up_fail",
        "custom", "cache_block", "cache_pass", "bloom_neg", "flash_hit", "flash_miss",
        "shadow_flash", "lookup_cyc", "blocked_cyc", "allowed_cyc", "min_heap", "peak_qpm"]
T_FLASH_DEFAULT_US = 981.7   # mean flash_miss time measured in the lab (chapter 5)


def load(raw_dir):
    pulls = []
    for p in sorted(glob.glob(os.path.join(raw_dir, "*.json"))):
        with open(p, encoding="utf-8") as f:
            s = json.load(f)
        s["boot_unix"] = s["pulled_unix"] - s["field"]["now_s"]
        pulls.append(s)
    if not pulls:
        raise SystemExit(f"no pulls in {raw_dir}: run tools/field_pull.py first")
    # same boot <=> same boot time (+-2 min of clock jitter between pulls)
    boots = []
    for s in pulls:
        if not boots or abs(s["boot_unix"] - boots[-1][0]["boot_unix"]) > 120:
            boots.append([])
        boots[-1].append(s)
    return pulls, boots


def pct(buckets, q):
    total = sum(c for _, c in buckets)
    if not total:
        return None
    acc = 0
    for low, c in buckets:
        acc += c
        if acc >= q * total:
            return low * (1 + 1 / 16)      # bucket midpoint (8 sub-buckets per octave)
    return buckets[-1][0]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw", default="results/field/raw")
    ap.add_argument("--out", default="results/field")
    ap.add_argument("--tz-offset", type=float, default=None, help="hours from UTC (default: this machine's)")
    a = ap.parse_args()
    tz = timezone(timedelta(hours=a.tz_offset)) if a.tz_offset is not None else datetime.now().astimezone().tzinfo

    pulls, boots = load(a.raw)
    mhz = pulls[-1]["field"]["cfg"]["cpu_mhz"] or 160

    # mean flash-read time on live traffic, else the lab value
    fm = [s["bench"]["series"].get("flash_miss", {}) for s in (b[-1] for b in boots)]
    n_fm = sum(x.get("n", 0) for x in fm)
    t_flash = (sum(x.get("n", 0) * x.get("mean_ns", 0) for x in fm) / n_fm / 1000) if n_fm > 1000 else T_FLASH_DEFAULT_US

    # ---- hourly rows: the latest pull of a boot has the fullest copy of each hour ----
    hours = {}
    for bi, b in enumerate(boots):
        for s in b:
            for r in s["field"]["hours"]:
                row = dict(zip(COLS, r))
                start = s["boot_unix"] + row["start_s"]
                row.update(boot=bi, start_unix=start,
                           complete=int(s["pulled_unix"] >= start + 3600))
                hours[(bi, row["start_s"])] = row
    rows = sorted(hours.values(), key=lambda r: r["start_unix"])
    for r in rows:
        q = r["q_blocked"] + r["q_allowed"]
        flash = r["flash_hit"] + r["flash_miss"]
        lookup_us = r["lookup_cyc"] / mhz
        r.update(
            time=datetime.fromtimestamp(r["start_unix"], tz).strftime("%Y-%m-%d %H:%M"),
            queries=q, flash=flash,
            lookup_us_b=round(lookup_us, 1),
            lookup_us_a=round(lookup_us + (r["shadow_flash"] - flash) * t_flash, 1),
            mean_blocked_ms=round(r["blocked_cyc"] / mhz / 1000 / r["q_blocked"], 3) if r["q_blocked"] else "",
            mean_allowed_ms=round(r["allowed_cyc"] / mhz / 1000 / r["q_allowed"], 3) if r["q_allowed"] else "")
    os.makedirs(a.out, exist_ok=True)
    hcols = ["time", "boot", "complete", "queries"] + COLS[1:13] + \
            ["flash", "lookup_us_b", "lookup_us_a", "mean_blocked_ms", "mean_allowed_ms", "min_heap", "peak_qpm"]
    with open(os.path.join(a.out, "hourly.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=hcols, extrasaction="ignore"); w.writeheader(); w.writerows(rows)

    # ---- coverage: hours between first and last row that have no data ----
    first, last = rows[0]["start_unix"], rows[-1]["start_unix"]
    span_h = round((last - first) / 3600) + 1
    covered = len(rows)

    def tot(key, rs=rows):
        return sum(r[key] for r in rs)

    # ---- daily ----
    days = defaultdict(list)
    for r in rows:
        days[r["time"][:10]].append(r)
    drows = []
    for d, rs in sorted(days.items()):
        q = tot("queries", rs)
        drows.append({"date": d, "hours": len(rs), "queries": q,
                      "blocked_pct": round(100 * tot("q_blocked", rs) / q, 2) if q else "",
                      "flash_b": tot("flash", rs), "flash_a": tot("shadow_flash", rs),
                      "lookup_s_b": round(tot("lookup_us_b", rs) / 1e6, 2),
                      "lookup_s_a": round(tot("lookup_us_a", rs) / 1e6, 2),
                      "peak_qpm": max(r["peak_qpm"] for r in rs),
                      "up_fail": tot("up_fail", rs), "min_heap": min(r["min_heap"] for r in rs)})
    with open(os.path.join(a.out, "daily.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(drows[0])); w.writeheader(); w.writerows(drows)
    full_days = [d for d in drows if d["hours"] == 24]

    # ---- hour of day ----
    hod = defaultdict(list)
    for r in rows:
        if r["complete"]:
            hod[int(r["time"][11:13])].append(r)
    hrows = [{"hour": h, "n_hours": len(rs), "mean_queries": round(tot("queries", rs) / len(rs), 1),
              "mean_blocked_pct": round(100 * tot("q_blocked", rs) / max(1, tot("queries", rs)), 2),
              "max_peak_qpm": max(r["peak_qpm"] for r in rs)} for h, rs in sorted(hod.items())]
    with open(os.path.join(a.out, "hour_of_day.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["hour", "n_hours", "mean_queries", "mean_blocked_pct", "max_peak_qpm"])
        w.writeheader(); w.writerows(hrows)

    # ---- latency percentiles: last pull of every boot holds that boot's histograms ----
    lat = []
    for name in ("query", "bloom_neg", "cache_pass", "cache_block", "flash_hit", "flash_miss", "dns_blocked", "dns_allowed"):
        merged = defaultdict(int)
        for b in boots:
            for low, c in b[-1]["bench"]["series"].get(name, {}).get("buckets", []):
                merged[low] += c
        bk = sorted(merged.items())
        n = sum(c for _, c in bk)
        if n:
            lat.append({"series": name, "n": n,
                        **{f"p{int(q * 1000) / 10:g}_us": round(pct(bk, q) / 1000, 2) for q in (0.5, 0.9, 0.99, 0.999)}})
    with open(os.path.join(a.out, "latency.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["series", "n", "p50_us", "p90_us", "p99_us", "p99.9_us"])
        w.writeheader(); w.writerows(lat)

    # ---- summary ----
    Q, B = tot("queries"), tot("q_blocked")
    lk = {k: tot(k) for k in ("custom", "cache_block", "cache_pass", "bloom_neg", "flash_hit", "flash_miss")}
    LK = sum(lk.values())
    fb, fa = tot("flash"), tot("shadow_flash")
    lb, la = tot("lookup_us_b"), tot("lookup_us_a")
    allowed_cyc = tot("allowed_cyc"); qa = tot("q_allowed")
    per_day = [d["queries"] for d in full_days] or [d["queries"] * 24 / d["hours"] for d in drows]
    per_day.sort()
    reasons = sorted({b[0]["field"]["reset_reason"] for b in boots})

    def pc(x, y):
        return f"{100 * x / y:.1f}%" if y else "n/a"

    md = [
        "# Field study summary", "",
        f"- Period: {rows[0]['time']} to {rows[-1]['time']} ({span_h} h, {span_h / 24:.1f} days)",
        f"- Hours with data: {covered}/{span_h} ({pc(covered, span_h)}); full days: {len(full_days)}",
        f"- Boots seen: {len(boots)} (reboots during the study: {len(boots) - 1}; reset reasons {reasons})",
        f"- Blocklist: {rows[-1]['n_domains']} domains, k = {rows[-1]['k']}"
        + (" (changed during the study)" if len({r['n_domains'] for r in rows}) > 1 else ""),
        "",
        "## Traffic",
        f"- Queries: {Q} total, {Q / covered:.0f}/hour on average, "
        f"per full day median {per_day[len(per_day) // 2]:.0f} (min {per_day[0]:.0f}, max {per_day[-1]:.0f})",
        f"- Blocked: {B} ({pc(B, Q)})",
        f"- Busiest minute: {max(r['peak_qpm'] for r in rows)} queries "
        f"({max(r['peak_qpm'] for r in rows) / 60:.1f}/s); mean rate {Q / (covered * 3600):.3f}/s",
        f"- Upstream failures (no answer within 1 s): {tot('up_fail')} ({pc(tot('up_fail'), qa)} of allowed queries)",
        "",
        "## Lookup paths (per name/suffix checked)",
        *[f"- {k}: {v} ({pc(v, LK)})" for k, v in lk.items()],
        f"- Bloom false-positive rate on live traffic: flash_miss / (bloom_neg + flash_miss) = "
        f"{pc(lk['flash_miss'], lk['bloom_neg'] + lk['flash_miss'])}",
        "",
        "## Bloom vs no-Bloom on the same traffic",
        f"- Flash reads: with Bloom {fb}, without Bloom (shadow cache) {fa}: {pc(fa - fb, fa)} fewer",
        f"- Lookup time: with Bloom {lb / 1e6:.1f} s, without Bloom ~{la / 1e6:.1f} s "
        f"(t_flash = {t_flash:.1f} us): {pc(la - lb, la)} less",
        f"- Mean lookup per query: with Bloom {lb / Q:.1f} us, without Bloom ~{la / Q:.1f} us" if Q else "",
        f"- Mean handling of an allowed query (incl. upstream wait): {allowed_cyc / mhz / 1000 / qa:.2f} ms; "
        f"lookup share with Bloom {pc(lb, allowed_cyc / mhz)}" if qa else "",
        "",
        "## Resources",
        f"- Lowest free heap seen: {min(r['min_heap'] for r in rows)} B",
        "",
        "## Latency on live traffic (all boots merged)",
        "| series | n | p50 us | p90 us | p99 us | p99.9 us |", "|---|---|---|---|---|---|",
        *[f"| {l['series']} | {l['n']} | {l['p50_us']} | {l['p90_us']} | {l['p99_us']} | {l['p99.9_us']} |" for l in lat],
    ]
    with open(os.path.join(a.out, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
