#!/usr/bin/env python3
"""Statistical tests that the firmware's Bloom bit positions are uniform and independent.

Uses the exact hashing of src/bloom.cpp (via bloom_sim.py) on a real blocklist.bin.

Usage: bloom_uniformity.py data/blocklist.bin [--bits 524288]

Tests
  1. chi-square: positions over 1024 equal regions of the bit array
  2. chi-square: each probe index i separately (p0, p1, p2 must each be uniform)
  3. independence: 2-D chi-square of (p0, p1) region pairs on a 32x32 grid
  4. hits per bit vs Poisson(k*n/m), and fraction of bits set vs 1 - e^(-kn/m)
  5. avalanche of the mixer on real FNV hashes: P(output bit flips | input bit flips) ~ 0.5
  6. baseline without splitmix64 (bit positions taken straight from the FNV hash)
A p-value above ~0.01 means "no evidence of non-uniformity".
"""
import argparse, math, random, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bloom_sim as B


def chi2_p(x, df):
    """Upper-tail p-value of chi-square (Wilson-Hilferty; accurate for df >= ~30)."""
    z = ((x / df) ** (1 / 3) - (1 - 2 / (9 * df))) / math.sqrt(2 / (9 * df))
    return 0.5 * math.erfc(z / math.sqrt(2))


def chi2_uniform(counts):
    exp = sum(counts) / len(counts)
    x = sum((c - exp) ** 2 / exp for c in counts)
    return x, len(counts) - 1, chi2_p(x, len(counts) - 1)


def positions(keys, k, m, mixed=True):
    for h in keys:
        if mixed:
            yield list(B.probes(h, k, m))
        else:                              # baseline: no splitmix64, raw FNV bits
            a, b = h & 0xffffffff, ((h >> 20) & 0xffffffff) | 1
            yield [((a + i * b) & 0xffffffff) & (m - 1) for i in range(k)]


def run(keys, k, m, mixed, label):
    R = 1024
    shift = int(math.log2(m)) - int(math.log2(R))
    allc = [0] * R
    per = [[0] * R for _ in range(k)]
    grid = [0] * (32 * 32)
    hits = bytearray(m) if m <= (1 << 24) else None
    distinct_ok = True
    for ps in positions(keys, k, m, mixed):
        if len(set(ps)) != len(ps):
            distinct_ok = False
        for i, p in enumerate(ps):
            allc[p >> shift] += 1
            per[i][p >> shift] += 1
            hits[p] = min(255, hits[p] + 1)
        grid[(ps[0] >> (shift + 5)) * 32 + (ps[1] >> (shift + 5))] += 1
    n = len(keys)
    print(f'\n### {label}')
    x, df, p = chi2_uniform(allc)
    print(f'1. all positions, {R} regions      : chi2={x:8.1f} df={df} p={p:.3f}')
    for i in range(k):
        x, df, p = chi2_uniform(per[i])
        print(f'2. probe p{i}, {R} regions          : chi2={x:8.1f} df={df} p={p:.3f}')
    x, df, p = chi2_uniform(grid)
    print(f'3. (p0,p1) 32x32 grid             : chi2={x:8.1f} df={df} p={p:.3f}')
    lam = k * n / m
    hist = [0] * 5
    for c in hits:
        hist[min(c, 4)] += 1
    pois = [math.exp(-lam) * lam ** j / math.factorial(j) for j in range(4)]
    pois.append(1 - sum(pois))
    xs = sum((hist[j] - m * pois[j]) ** 2 / (m * pois[j]) for j in range(5))
    print(f'4. hits/bit vs Poisson(lambda={lam:.3f}):')
    print('   hits | measured bits | expected bits')
    for j in range(5):
        print(f'   {j if j < 4 else "4+":>4} | {hist[j]:>13,} | {m * pois[j]:>13,.0f}')
    print(f'   chi2={xs:.1f} df=4 (5%-critical 9.49)')
    print(f'   bits set: {1 - hist[0] / m:.4%}  (theory 1-e^-lambda = {1 - math.exp(-lam):.4%})')
    print(f'   k positions of every key distinct: {distinct_ok}')


def avalanche(keys, samples=20000, seed=3):
    rng = random.Random(seed)
    flips = [[0] * 64 for _ in range(40)]
    for _ in range(samples):
        h = rng.choice(keys)
        g = B.mix64(h ^ 0x9e3779b97f4a7c15)
        for i in range(40):
            d = g ^ B.mix64((h ^ (1 << i)) ^ 0x9e3779b97f4a7c15)
            row = flips[i]
            for j in range(64):
                row[j] += d >> j & 1
    pr = [c / samples for row in flips for c in row]
    worst = max(abs(x - 0.5) for x in pr)
    mean = sum(pr) / len(pr)
    print(f'\n5. avalanche of splitmix64 on {samples:,} real FNV hashes (40 in-bits x 64 out-bits):')
    print(f'   mean flip probability {mean:.4f} (ideal 0.5), worst cell |p-0.5| = {worst:.4f}'
          f' (noise level ~{3 * 0.5 / math.sqrt(samples):.4f})')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('blocklist')
    ap.add_argument('--bits', type=int, default=1 << 19)
    a = ap.parse_args()
    keys = B.load(a.blocklist)
    m = a.bits
    k = B.auto_k(m, len(keys))
    print(f'n={len(keys):,}  m={m:,}  k={k}  -> {k * len(keys):,} bit positions')
    run(keys, k, m, True, 'Firmware scheme: FNV-40 -> splitmix64 -> double hashing')
    avalanche(keys)
    run(keys, k, m, False, 'Baseline: FNV-40 bits used directly (no splitmix64)')


if __name__ == '__main__':
    main()
