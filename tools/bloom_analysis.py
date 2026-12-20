#!/usr/bin/env python3
"""Evidence for the Bloom filter parameters (k, m) and a check of the on-device numbers.

Vectorised (numpy) copy of the firmware hashing (src/bloom.cpp + fnv40 in main.cpp),
cross-checked against tools/bloom_sim.py at start-up. Writes CSV tables and a markdown
summary to results/analysis/.

Usage:
  bloom_analysis.py results/datasets/blocklist.bin --tranco results/datasets/tranco.zip \
                    [--bench results/bench.csv] [--out results/analysis]

Tables
  k_sweep.csv      FP vs k at the firmware m: theory, random 40-bit probes, real Tranco
                   lookups (every suffix the firmware would look up, blocked ones removed),
                   and the cost model's predicted lookup time / throughput
  m_sweep.csv      FP vs Bloom size (auto k), RAM
  n_sweep.csv      optimal k vs list size, and what the auto-k formula picks
  device_fp.csv    on-device FP per config with 95% Wilson intervals, vs sim / theory
  device_model.csv measured synthetic throughput vs the cost model
"""
import argparse, csv, io, math, os, statistics, sys, zipfile
from collections import defaultdict
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bloom_sim as B

U = np.uint64
C1, C2, GOLD = U(0xbf58476d1ce4e5b9), U(0x94d049bb133111eb), U(0x9e3779b97f4a7c15)
HASH_MASK = (1 << 40) - 1
FIRMWARE_BITS = 1 << 19
MAX_K = 8


def mix64(x):
    x = x ^ (x >> U(30)); x = x * C1
    x = x ^ (x >> U(27)); x = x * C2
    return x ^ (x >> U(31))


def ab(h):
    g = mix64(h ^ GOLD)
    return (g & U(0xffffffff)).astype(np.uint64), ((g >> U(32)) | U(1)).astype(np.uint64)


def build(keys, k, bits):
    bf = np.zeros(bits, dtype=bool)
    a, b = ab(keys)
    mask = U(bits - 1)
    for i in range(k):
        bf[((a + U(i) * b) & mask).astype(np.int64)] = True
    return bf


def contains(bf, keys, k, bits):
    a, b = ab(keys)
    mask = U(bits - 1)
    ok = np.ones(len(keys), dtype=bool)
    for i in range(k):
        ok &= bf[((a + U(i) * b) & mask).astype(np.int64)]
    return ok


def auto_k(bits, n):
    return max(1, min(MAX_K, int(bits * 0.6931472 / n + 0.5)))


def theory(k, n, bits):
    return (1 - math.exp(-k * n / bits)) ** k


def fnv40(s):
    h = 0xcbf29ce484222325
    for c in s.encode():
        h ^= c; h = (h * 0x100000001b3) & 0xffffffffffffffff
    return h & HASH_MASK


def wilson(x, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 2
    p = x / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def two_prop_z(x1, n1, x2, n2):
    p = (x1 + x2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    z = (x1 / n1 - x2 / n2) / se
    return z, math.erfc(abs(z) / math.sqrt(2))     # two-sided p-value


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)


def tranco_lookups(path, listset):
    """Every hash the firmware's isBlocked() would look up for each Tranco domain whose
    lookups are all unblocked (a blocked suffix would stop the walk; those domains are
    blocked, not FP candidates)."""
    out, ndom, nblocked = [], 0, 0
    with zipfile.ZipFile(path) as z:
        for line in io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8"):
            dom = line.rstrip().split(",", 1)[-1].lower().strip(".")
            if "." not in dom:
                continue
            hs, p = [], dom
            while True:
                hs.append(fnv40(p))
                dot = p.find(".")
                nxt = p[dot + 1:]
                if "." not in nxt:
                    break
                p = nxt
            ndom += 1
            if any(h in listset for h in hs):
                nblocked += 1
                continue
            out.extend(hs)
    return np.array(out, dtype=np.uint64), ndom, nblocked


def load_bench(path):
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    g = defaultdict(list)
    for r in rows:
        g[(r["label"], r["test"], r["dataset"], r["series"])].append(r)
    return g


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("blocklist")
    ap.add_argument("--tranco")
    ap.add_argument("--bench", default="results/bench.csv")
    ap.add_argument("--out", default="results/analysis")
    ap.add_argument("--probes", type=int, default=1_000_000)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    rng = np.random.default_rng(12345)

    keys_list = B.load(args.blocklist)
    keys = np.array(keys_list, dtype=np.uint64)
    n, m = len(keys), FIRMWARE_BITS
    listset = set(keys_list)

    # --- cross-check the numpy port against bloom_sim (pure Python, same as firmware) ---
    sample = keys_list[:2000]
    for k in (1, 2, 5):
        ref = B.build(sample, k, 1 << 16)
        mine = build(np.array(sample, dtype=np.uint64), k, 1 << 16)
        assert bytes(ref) == np.packbits(mine, bitorder="little").tobytes(), f"port mismatch k={k}"
    print(f"numpy port == bloom_sim bit-for-bit; n={n}, m={m} ({m // 8192} KiB), m/n={m / n:.3f}")

    neg = rng.integers(0, 1 << 40, size=args.probes, dtype=np.uint64)
    neg = neg[~np.isin(neg, keys)]

    real = None
    if args.tranco:
        real_all, ndom, nblk = tranco_lookups(args.tranco, listset)
        # Lookups repeat (co.uk, com.br ... are suffixes of thousands of names), so they are
        # not independent trials: FP is estimated on the unique hashes, and the traffic-
        # weighted figure (every lookup counted) is reported next to it.
        real, real_cnt = np.unique(real_all, return_counts=True)
        print(f"Tranco: {ndom} domains, {nblk} blocked (skipped), {len(real_all)} clean lookups, {len(real)} unique")

    # --- device numbers (for the cost model) ---
    bench = load_bench(args.bench) if os.path.exists(args.bench) else {}
    def series(label, ds, s):
        return bench.get((label, "synth", ds, s), [])
    t_flash = statistics.median(float(r["mean_ns"]) for lab in ("A_nobloom", "B_bloom") for r in series(lab, "neg", "flash_miss")) / 1000 \
        if series("A_nobloom", "neg", "flash_miss") else 980.0
    t_bloom = {}
    for (lab, t, ds, s), rs in bench.items():
        if t == "synth" and ds == "neg" and s == "bloom_neg":
            k = int(rs[0]["bloom_k"])
            t_bloom.setdefault(k, []).extend(float(r["mean_ns"]) / 1000 for r in rs)
    t_bloom = {k: statistics.median(v) for k, v in t_bloom.items()}
    if len(t_bloom) >= 2:
        ks = sorted(t_bloom); slope, icpt = np.polyfit(ks, [t_bloom[k] for k in ks], 1)
    else:
        slope, icpt = 0.03, 0.7
    tb = lambda k: t_bloom.get(k, icpt + slope * k)
    print(f"cost model: t_flash={t_flash:.1f} us, t_bloom(k)~{icpt:.3f}+{slope:.3f}k us")

    # --- k sweep ---
    krows = []
    for k in range(1, 13):
        bf = build(keys, k, m)
        fn = int((~contains(bf, keys, k, m)).sum())
        fp_r = float(contains(bf, neg, k, m).mean())
        if real is not None:
            hit = contains(bf, real, k, m)
            fp_t, fp_w = float(hit.mean()), float((hit * real_cnt).sum() / real_cnt.sum())
        else:
            fp_t = fp_w = ""
        t = tb(k) + fp_r * t_flash
        krows.append({"k": k, "auto": int(k == auto_k(m, n)), "fill": round(float(bf.mean()), 4),
                      "fp_theory": round(theory(k, n, m), 5), "fp_random": round(fp_r, 5),
                      "fp_tranco_unique": round(fp_t, 5) if fp_t != "" else "",
                      "fp_tranco_weighted": round(fp_w, 5) if fp_w != "" else "", "false_neg": fn,
                      "t_bloom_us": round(tb(k), 3), "pred_lookup_us": round(t, 1), "pred_lookups_s": round(1e6 / t)})
        print(f"  k={k:2}: fill={bf.mean():.3f} FP theory {theory(k, n, m):.4f} random {fp_r:.4f}"
              + (f" tranco uniq {fp_t:.4f} weighted {fp_w:.4f}" if fp_t != "" else "") + f" FN={fn}  pred {1e6 / t:.0f}/s")
    write_csv(os.path.join(args.out, "k_sweep.csv"), krows)

    # --- m sweep (auto k) ---
    mrows = []
    for e in range(15, 22):
        mb = 1 << e; k = auto_k(mb, n)
        bf = build(keys, k, mb)
        fp = float(contains(bf, neg, k, mb).mean())
        mrows.append({"bits": mb, "kib": mb // 8192, "bits_per_domain": round(mb / n, 2), "k": k,
                      "fp_theory": round(theory(k, n, mb), 5), "fp_random": round(fp, 5),
                      "flash_avoided": round(1 - fp, 4), "pred_lookups_s": round(1e6 / (tb(k) + fp * t_flash))})
    write_csv(os.path.join(args.out, "m_sweep.csv"), mrows)

    # --- n sweep at the firmware m: optimal k vs list size ---
    nrows = []
    for nn in (25_000, 50_000, 75_000, 112_556, 148_351, 200_000, 250_000, 370_000):
        kk = rng.integers(0, 1 << 40, size=nn, dtype=np.uint64)
        probe = rng.integers(0, 1 << 40, size=300_000, dtype=np.uint64)
        fps = {}
        for k in range(1, 13):
            fps[k] = float(contains(build(kk, k, m), probe, k, m).mean())
        kopt = min(fps, key=fps.get); ka = auto_k(m, nn)
        nrows.append({"n": nn, "bits_per_domain": round(m / nn, 2), "k_opt_theory": round(m / nn * math.log(2), 2),
                      "k_opt_measured": kopt, "fp_at_kopt": round(fps[kopt], 5), "k_auto": ka,
                      "fp_at_kauto": round(fps[ka], 5), "fp_k2": round(fps[2], 5), "fp_k3": round(fps[3], 5),
                      "fp_k5": round(fps[5], 5), "auto_penalty_pts": round((fps[ka] - fps[kopt]) * 100, 3)})
    write_csv(os.path.join(args.out, "n_sweep.csv"), nrows)

    # --- device FP with confidence intervals + cost model check ---
    drows, mod = [], []
    simfp = {r["k"]: r["fp_random"] for r in krows}
    for (lab, t, ds, s), rs in sorted(bench.items()):
        if not (t == "synth" and ds == "neg" and s == "all"):
            continue
        k = int(rs[0]["bloom_k"])
        thr = [float(r["lookups_per_s"]) for r in rs]
        if k:
            x = sum(int(r["fp"]) for r in rs); nn = x + sum(int(r["bloom_neg"]) for r in rs)
            lo, hi = wilson(x, nn)
            drows.append({"label": lab, "k": k, "runs": len(rs), "probes": nn, "fp_device": round(x / nn, 5),
                          "ci95_lo": round(lo, 5), "ci95_hi": round(hi, 5), "fp_sim": simfp.get(k, ""),
                          "fp_theory": round(theory(k, n, m), 5),
                          "sim_inside_ci": int(lo <= simfp.get(k, -1) <= hi)})
            fp = x / nn
        else:
            fp = 1.0
        pred = 1e6 / ((tb(k) if k else 0) + fp * t_flash)
        mod.append({"label": lab, "k": k, "runs": len(rs), "measured_lookups_s": round(statistics.mean(thr)),
                    "sd": round(statistics.stdev(thr)) if len(thr) > 1 else 0, "model_lookups_s": round(pred),
                    "model_err_pct": round((statistics.mean(thr) - pred) / pred * 100, 1)})
    if drows:
        write_csv(os.path.join(args.out, "device_fp.csv"), drows)
    if mod:
        write_csv(os.path.join(args.out, "device_model.csv"), mod)

    # --- significance tests ---
    tests = []
    byk = {d["k"]: d for d in drows if not d["label"].endswith("_ctrl")}
    if 2 in byk and 3 in byk:
        a, b = byk[2], byk[3]
        z, p = two_prop_z(round(a["fp_device"] * a["probes"]), a["probes"], round(b["fp_device"] * b["probes"]), b["probes"])
        tests.append(f"device k=2 vs k=3 FP: {a['fp_device']:.4f} vs {b['fp_device']:.4f}, z={z:.2f}, p={p:.3f}")
    if real is not None:
        # Same domains under both k: paired comparison -> McNemar on the discordant pairs.
        hits = {k: contains(build(keys, k, m), real, k, m) for k in (2, 3, 4, 5)}
        for k1, k2 in ((2, 3), (2, 4), (2, 5)):
            b = int((hits[k1] & ~hits[k2]).sum()); c = int((~hits[k1] & hits[k2]).sum())
            z = (b - c) / math.sqrt(b + c); p = math.erfc(abs(z) / math.sqrt(2))
            tests.append(f"sim Tranco (unique, McNemar) k={k1} vs k={k2}: FP {hits[k1].mean():.4f} vs {hits[k2].mean():.4f} "
                         f"over {len(real)} domains, discordant {b}/{c}, z={z:.2f}, p={p:.2g}")

    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(f"# Bloom parameter analysis\n\nn = {n} domains, m = {m} bits ({m // 8192} KiB), m/n = {m / n:.3f}, "
                f"k_opt = (m/n) ln 2 = {m / n * math.log(2):.2f}, auto k = {auto_k(m, n)}\n\n")
        f.write(f"Cost model: T(k) = t_bloom(k) + FP(k) * t_flash, t_flash = {t_flash:.1f} us, "
                f"t_bloom(k) ~ {icpt:.3f} + {slope:.3f} k us (from the device)\n\n")
        for name, rows in (("k sweep", krows), ("m sweep", mrows), ("n sweep", nrows), ("device FP (95% CI)", drows), ("cost model vs device", mod)):
            if not rows:
                continue
            f.write(f"## {name}\n\n| " + " | ".join(rows[0]) + " |\n|" + "---|" * len(rows[0]) + "\n")
            for r in rows:
                f.write("| " + " | ".join(str(v) for v in r.values()) + " |\n")
            f.write("\n")
        if tests:
            f.write("## significance\n\n" + "\n".join("- " + t for t in tests) + "\n")
    print("\n".join(tests))
    print(f"-> {args.out}/")


if __name__ == "__main__":
    main()
