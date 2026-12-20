#!/usr/bin/env python3
"""Drive the on-device benchmark of a -DBENCH firmware and append results to a CSV.

Flash one build, run this with a --label, flash the other build, run it again:

  pio run -e c3_bench_nobloom -t upload   ->  bench_device.py --host 192.168.1.50 --label A_nobloom all --domains clean.txt
  pio run -e c3_bench         -t upload   ->  bench_device.py --host 192.168.1.50 --label B_bloom   all --domains clean.txt

Subcommands
  synth   GET /bench/run: synthetic lookups through Bloom + flash on the chip, no network
          in the loop (mode neg = random hashes not in the list, pos = hashes in the list).
          Seeds are 1..repeat, so both builds see exactly the same probe hashes.
  dns     /bench/reset, then send real DNS queries (one per line of --domains, sequential),
          measure client round-trip, then read /bench.json (on-chip per-path histograms).
          Repeat for several domain files (clean / blocked / replayed log) via --dataset.
  all     synth, then dns (if --domains is given)
  allpos  GET /bench/run?mode=allpos: every hash in blocklist.bin through the Bloom filter
          and the flash index; bloom_fn / flash_fn must be 0 (false negatives). Appends
          to results/allpos.csv (its own columns).

Output: one CSV row per (run, series), long format, appended to --csv. Times in ns.
Only the standard library is used. Web credentials: --user/--password or the
C3_WEB_USER / C3_WEB_PASS environment variables (same as WEB_USER/WEB_PASS in secrets.h).
"""
import argparse, base64, csv, datetime, json, os, random, socket, struct, subprocess, sys, time
import urllib.request, urllib.error

FIELDS = ["timestamp", "commit", "label", "test", "dataset", "run", "series",
          "n", "mean_ns", "min_ns", "p50_ns", "p90_ns", "p99_ns", "p999_ns", "max_ns", "lost",
          "bloom_bits", "bloom_k", "n_domains", "cache_size", "cpu_mhz", "free_heap", "max_block",
          "bloom_build_ms", "bloom_neg", "flash", "fp", "fp_rate", "wall_ms", "lookups_per_s"]


def git_commit():
    try:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        c = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=root, text=True).strip()
        dirty = subprocess.call(["git", "diff", "--quiet", "HEAD"], cwd=root) != 0
        return c + ("-dirty" if dirty else "")
    except Exception:
        return "unknown"


class Device:
    def __init__(self, host, user, password, timeout):
        self.host, self.timeout = host, timeout
        tok = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"X-Requested-With": "c3-adblock", "Authorization": "Basic " + tok}

    def get(self, path, auth=True, timeout=None):
        req = urllib.request.Request(f"http://{self.host}{path}", headers=self.headers if auth else {})
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                body = r.read().decode()
        except urllib.error.HTTPError as e:
            sys.exit(f"{path}: HTTP {e.code} {e.read().decode(errors='replace')}")
        return json.loads(body) if body.startswith("{") else body


def percentile(sorted_vals, q):
    if not sorted_vals:
        return ""
    i = min(len(sorted_vals) - 1, int(q * (len(sorted_vals) - 1) + 0.5))
    return sorted_vals[i]


def base_row(args, commit, test, dataset, run, cfg):
    r = dict.fromkeys(FIELDS, "")
    r.update(timestamp=datetime.datetime.now().isoformat(timespec="seconds"), commit=commit,
             label=args.label, test=test, dataset=dataset, run=run)
    for k in ("bloom_bits", "bloom_k", "n_domains", "cache_size", "cpu_mhz", "free_heap", "max_block", "bloom_build_ms"):
        r[k] = cfg.get(k, "")
    return r


def counter_cols(r, cfg, c):
    r.update(bloom_neg=c["bloom_neg"], flash=c["flash"], fp=c["fp"])
    if cfg.get("bloom_k") and c["bloom_neg"] + c["fp"]:
        r["fp_rate"] = round(c["fp"] / (c["bloom_neg"] + c["fp"]), 6)


def series_rows(args, commit, test, dataset, run, res):
    rows = []
    for name, h in res["series"].items():
        if not h.get("n"):
            continue
        r = base_row(args, commit, test, dataset, run, res["cfg"])
        r["series"] = name
        for k in ("n", "mean_ns", "min_ns", "p50_ns", "p90_ns", "p99_ns", "p999_ns", "max_ns"):
            r[k] = h.get(k, "")
        counter_cols(r, res["cfg"], res["counters"])
        rows.append(r)
    return rows


def run_synth(dev, args, commit):
    rows = []
    for mode in args.modes.split(","):
        for run in range(1, args.repeat + 1):
            res = dev.get(f"/bench/run?mode={mode}&n={args.n}&seed={run}", timeout=args.run_timeout)
            got = series_rows(args, commit, "synth", mode, run, res)
            # one summary row for the whole run: wall time over every lookup
            s = base_row(args, commit, "synth", mode, run, res["cfg"])
            s.update(series="all", n=res["n"], wall_ms=res["wall_ms"],
                     lookups_per_s=round(res["n"] * 1000 / res["wall_ms"]) if res["wall_ms"] else "")
            counter_cols(s, res["cfg"], res["counters"])
            rows += got + [s]
            c = res["counters"]
            print(f"  synth {mode:3} run {run}: {res['n']} lookups in {res['wall_ms']} ms, "
                  f"bloom_neg={c['bloom_neg']} flash={c['flash']} fp={c['fp']}"
                  + (f" fp_rate={s['fp_rate']}" if s["fp_rate"] != "" else ""))
    return rows


def dns_query(name, qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)          # RD, 1 question
    for label in name.strip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)                 # A, IN


def run_allpos(dev, args, commit):
    res = dev.get("/bench/run?mode=allpos", timeout=args.run_timeout)
    cfg = res["cfg"]
    row = {"timestamp": datetime.datetime.now().isoformat(timespec="seconds"), "commit": commit, "label": args.label,
           "bloom_bits": cfg["bloom_bits"], "bloom_k": cfg["bloom_k"], "n_domains": cfg["n_domains"],
           "checked": res["n"], "expected": res["expected"], "bloom_fn": res["bloom_fn"], "flash_fn": res["flash_fn"],
           "wall_ms": res["wall_ms"]}
    print(f"  allpos: {res['n']}/{res['expected']} hashes checked in {res['wall_ms']} ms, "
          f"bloom_fn={res['bloom_fn']} flash_fn={res['flash_fn']}")
    path = os.path.join(os.path.dirname(os.path.abspath(args.csv)), "allpos.csv")
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)


def run_dns(dev, args, commit, ip):
    with open(args.domains, encoding="utf-8") as f:
        names = [l.split()[0] for l in f if l.strip() and not l.startswith("#")]
    if args.limit:
        names = names[:args.limit]
    dataset = args.dataset or os.path.splitext(os.path.basename(args.domains))[0]
    rows = []
    for run in range(1, args.repeat + 1):
        dev.get("/bench/reset")                                   # cold cache, zeroed histograms
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(args.dns_timeout)
        rtts, lost = [], 0
        for i, name in enumerate(names):
            qid = random.randrange(65536)
            t0 = time.perf_counter_ns()
            sock.sendto(dns_query(name, qid), (ip, 53))
            try:
                while True:
                    data, _ = sock.recvfrom(1536)
                    if len(data) >= 2 and struct.unpack(">H", data[:2])[0] == qid:
                        break
                rtts.append(time.perf_counter_ns() - t0)
            except socket.timeout:
                lost += 1
            if args.gap_ms:
                time.sleep(args.gap_ms / 1000)
        sock.close()
        res = dev.get("/bench.json", auth=False)
        rows += series_rows(args, commit, "dns", dataset, run, res)
        rtts.sort()
        r = base_row(args, commit, "dns", dataset, run, res["cfg"])
        r.update(series="client_rtt", n=len(rtts), lost=lost,
                 mean_ns=round(sum(rtts) / len(rtts)) if rtts else "", min_ns=rtts[0] if rtts else "",
                 p50_ns=percentile(rtts, .5), p90_ns=percentile(rtts, .9), p99_ns=percentile(rtts, .99),
                 p999_ns=percentile(rtts, .999), max_ns=rtts[-1] if rtts else "")
        counter_cols(r, res["cfg"], res["counters"])
        rows.append(r)
        p50 = f"client p50 {r['p50_ns'] / 1e6:.3f} ms" if rtts else "no answers"
        print(f"  dns {dataset} run {run}: {len(rtts)}/{len(names)} answered, {lost} lost, {p50}")
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True, help="device IP or name (c3adblock.local)")
    ap.add_argument("--label", required=True, help="config name written to every row, e.g. A_nobloom / B_bloom")
    ap.add_argument("--user", default=os.environ.get("C3_WEB_USER", "admin"))
    ap.add_argument("--password", default=os.environ.get("C3_WEB_PASS"))
    ap.add_argument("--csv", default="results/bench.csv")
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--http-timeout", type=float, default=10)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("allpos").add_argument("--run-timeout", type=float, default=600)
    for name in ("synth", "dns", "all"):
        p = sub.add_parser(name)
        if name in ("synth", "all"):
            p.add_argument("--modes", default="neg,pos")
            p.add_argument("--n", type=int, default=20000, help="lookups per synthetic run (max 200000)")
            p.add_argument("--run-timeout", type=float, default=300)
        if name in ("dns", "all"):
            p.add_argument("--domains", required=(name == "dns"), help="one domain per line")
            p.add_argument("--dataset", help="dataset name in the CSV (default: file name)")
            p.add_argument("--limit", type=int, default=0)
            p.add_argument("--dns-timeout", type=float, default=2.0)
            p.add_argument("--gap-ms", type=float, default=0, help="pause between queries")
    args = ap.parse_args()
    if args.password is None:
        sys.exit("give --password or set C3_WEB_PASS")

    ip = socket.gethostbyname(args.host)
    dev = Device(ip, args.user, args.password, args.http_timeout)
    cfg = dev.get("/bench.json", auth=False)["cfg"]
    commit = git_commit()
    print(f"{args.label} @ {ip}: bloom_bits={cfg['bloom_bits']} k={cfg['bloom_k']} n={cfg['n_domains']} "
          f"free_heap={cfg['free_heap']} max_block={cfg['max_block']} build={cfg['bloom_build_ms']} ms  [{commit}]")

    if args.cmd == "allpos":
        run_allpos(dev, args, commit)
        return
    rows = []
    if args.cmd in ("synth", "all"):
        rows += run_synth(dev, args, commit)
    if args.cmd == "dns" or (args.cmd == "all" and args.domains):
        rows += run_dns(dev, args, commit, ip)

    os.makedirs(os.path.dirname(os.path.abspath(args.csv)), exist_ok=True)
    new = not os.path.exists(args.csv)
    with open(args.csv, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} rows -> {args.csv}")


if __name__ == "__main__":
    main()
