#!/usr/bin/env python3
"""Offline model of the firmware's layer-1 Bloom filter (src/bloom.cpp: bloomBegin /
bloomMayContain). Bit-for-bit the same hashing, so the numbers it prints are what the
device does with the same blocklist.bin.

Usage:
  bloom_sim.py data/blocklist.bin            # real list
  bloom_sim.py --random 112556               # n random 40-bit hashes
Options:
  --bits N     Bloom size in bits (default 2^19, the firmware default)
  --trials N   random negative probes for the measured FP rate (default 200000)
  --sweep      also print FP vs k and FP vs m tables
"""
import argparse, math, random, sys, time

U64 = (1 << 64) - 1
HASH_BYTES = 5
MAX_K = 8                      # BLOOM_MAX_K in the firmware


def mix64(x):                  # splitmix64 finalizer, as in bloom.cpp
    x ^= x >> 30; x = (x * 0xbf58476d1ce4e5b9) & U64
    x ^= x >> 27; x = (x * 0x94d049bb133111eb) & U64
    return x ^ (x >> 31)


def probes(h, k, bits):
    g = mix64(h ^ 0x9e3779b97f4a7c15)
    a, b = g & 0xffffffff, (g >> 32) | 1
    for _ in range(k):
        yield a & (bits - 1)
        a = (a + b) & 0xffffffff   # uint32_t wrap-around, like the C code


def auto_k(bits, n):           # k = round((m/n) ln 2), clamped to 1..MAX_K
    return max(1, min(MAX_K, int(bits * 0.6931472 / n + 0.5)))


def build(keys, k, bits):
    bf = bytearray(bits // 8)
    for h in keys:
        for p in probes(h, k, bits):
            bf[p >> 3] |= 1 << (p & 7)
    return bf


def may_contain(bf, h, k, bits):
    return all(bf[p >> 3] >> (p & 7) & 1 for p in probes(h, k, bits))


def theory(k, n, bits):
    return (1 - math.exp(-k * n / bits)) ** k


def measure(keys, keyset, k, bits, trials, rng):
    bf = build(keys, k, bits)
    fn = sum(1 for h in keys if not may_contain(bf, h, k, bits))
    fp = tested = 0
    while tested < trials:
        h = rng.getrandbits(40)
        if h in keyset:
            continue
        tested += 1
        fp += may_contain(bf, h, k, bits)
    return fn, fp / trials, bf


def load(path):
    data = open(path, 'rb').read()
    if len(data) % HASH_BYTES:
        sys.exit(f'{path}: size {len(data)} is not a multiple of {HASH_BYTES}')
    return [int.from_bytes(data[i:i + HASH_BYTES], 'little') for i in range(0, len(data), HASH_BYTES)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('blocklist', nargs='?')
    ap.add_argument('--random', type=int)
    ap.add_argument('--bits', type=int, default=1 << 19)
    ap.add_argument('--trials', type=int, default=200000)
    ap.add_argument('--sweep', action='store_true')
    ap.add_argument('--seed', type=int, default=1)
    a = ap.parse_args()
    if a.bits & (a.bits - 1):
        sys.exit('--bits must be a power of 2')
    rng = random.Random(a.seed)
    if a.blocklist:
        keys = load(a.blocklist)
    elif a.random:
        s = set()
        while len(s) < a.random:
            s.add(rng.getrandbits(40))
        keys = sorted(s)
    else:
        ap.error('give a blocklist.bin or --random N')
    keyset, n, m = set(keys), len(keys), a.bits

    k = auto_k(m, n)
    t0 = time.time()
    fn, fp, bf = measure(keys, keyset, k, m, a.trials, rng)
    fill = sum(bin(x).count('1') for x in bf) / m
    print('## Firmware configuration')
    print(f'n (domains)            : {n:,}')
    print(f'm (bits)               : {m:,}  ({m // 8 // 1024} KiB RAM)')
    print(f'bits per domain (m/n)  : {m / n:.2f}')
    print(f'k (auto)               : {k}')
    print(f'bits set               : {fill:.1%}')
    print(f'false negatives        : {fn}   (must be 0)')
    print(f'FP measured            : {fp:.3%}  over {a.trials:,} clean hashes')
    print(f'FP theory              : {theory(k, n, m):.3%}')
    print(f'flash lookups avoided  : {1 - fp:.1%} of clean-domain lookups (cache misses)')
    print(f'(simulated in {time.time() - t0:.1f} s)')

    if a.sweep:
        print('\n## FP vs k  (m fixed)')
        print('| k | FP measured | FP theory |\n|---|---|---|')
        for kk in range(1, MAX_K + 1):
            _, f, _ = measure(keys, keyset, kk, m, a.trials // 4, rng)
            mark = ' **(auto)**' if kk == k else ''
            print(f'| {kk}{mark} | {f:.2%} | {theory(kk, n, m):.2%} |')
        print('\n## FP vs m  (k = auto)')
        print('| m | RAM | bits/domain | k | FP measured | FP theory |\n|---|---|---|---|---|---|')
        for e in range(16, 22):
            mm = 1 << e
            kk = auto_k(mm, n)
            _, f, _ = measure(keys, keyset, kk, mm, a.trials // 4, rng)
            print(f'| 2^{e} | {mm // 8 // 1024} KiB | {mm / n:.2f} | {kk} | {f:.2%} | {theory(kk, n, mm):.2%} |')


if __name__ == '__main__':
    main()
