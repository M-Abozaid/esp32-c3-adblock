#!/usr/bin/env python3
"""Pull one field-study snapshot from a -DBENCH firmware (env c3_bench) and save it.

Run it about once a day during the 1-2 week field study:

    python tools/field_pull.py --host 192.168.0.191

The device keeps the last 72 hourly rollups in RAM (GET /field.json), so a missed day or
two loses nothing. A reboot does clear them: the hours since the previous pull are lost,
and the reboot itself is recorded (tools/field_report.py counts reboots).

Saved to results/field/raw/<timestamp>.json:
  field  - /field.json: hourly rows (counts and cycle sums only, no names/IPs/MACs)
  bench  - /bench.json?raw=1: cumulative latency histograms since boot
  stats  - /stats.json reduced to aggregate numbers (client IPs/MACs and custom domains
           are dropped before anything is written)

Only read-only endpoints are used: no credentials needed. Standard library only.
"""
import argparse, json, os, sys, time, urllib.request, urllib.error
from datetime import datetime

STATS_KEEP = ("blocked", "allowed", "domains", "rssi", "temp", "heap", "uptime", "bloom", "blocking")


def get_json(host, path, timeout):
    with urllib.request.urlopen(f"http://{host}{path}", timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def last_pull(out):
    files = sorted(f for f in os.listdir(out) if f.endswith(".json")) if os.path.isdir(out) else []
    if not files:
        return None
    with open(os.path.join(out, files[-1]), encoding="utf-8") as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True, help="device IP or c3adblock.local")
    ap.add_argument("--out", default="results/field/raw")
    ap.add_argument("--timeout", type=float, default=15)
    a = ap.parse_args()

    try:
        field = get_json(a.host, "/field.json", a.timeout)
        bench = get_json(a.host, "/bench.json?raw=1", a.timeout)
        stats = get_json(a.host, "/stats.json", a.timeout)
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"cannot reach {a.host}: {e}")
    except json.JSONDecodeError:
        sys.exit("device answered but not with JSON: is it running the c3_bench firmware?")

    now = time.time()
    summary = {k: stats[k] for k in STATS_KEEP if k in stats}
    summary["n_clients"] = len(stats.get("clients", []))
    snap = {"pulled_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "pulled_unix": round(now, 1), "host": a.host,
            "field": field, "bench": bench, "stats": summary}

    prev = last_pull(a.out)
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, datetime.now().strftime("%Y%m%d-%H%M%S") + ".json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(snap, f, separators=(",", ":"))

    # short report
    hours = field["hours"]
    boot_unix = now - field["now_s"]
    q = sum(h[3] + h[4] for h in hours)
    blk = sum(h[3] for h in hours)
    print(f"saved {path}")
    print(f"uptime {field['now_s'] / 3600:.1f} h, {len(hours)} hourly rows on the device "
          f"(rows since boot: {field['rows_total']}), {q} queries in them, "
          f"{100 * blk / q if q else 0:.1f}% blocked, min heap {min((h[16] for h in hours), default=0)} B")
    if prev:
        prev_boot = prev["pulled_unix"] - prev["field"]["now_s"]
        gap_h = (now - prev["pulled_unix"]) / 3600
        if abs(boot_unix - prev_boot) > 120:
            print(f"!! the device rebooted since the last pull (reset reason {field['reset_reason']}); "
                  f"hours between the last pull and the reboot are lost")
        elif gap_h > 70:
            print(f"!! {gap_h:.0f} h since the last pull: the 72 h ring has dropped the oldest hours")
        else:
            print(f"{gap_h:.1f} h since the last pull, no reboot")


if __name__ == "__main__":
    main()
