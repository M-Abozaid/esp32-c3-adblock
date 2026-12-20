#include "bench.h"

#ifdef BENCH
#include <string.h>

static int bucketOf(uint32_t v) {
  if (v < 2 * BenchHist::SUB) return (int)v;                       // 0..15 exact
  int e = 31 - __builtin_clz(v);                                   // >= 4
  int i = (e - 2) * BenchHist::SUB + (int)((v >> (e - 3)) & (BenchHist::SUB - 1));
  return i < BenchHist::NB ? i : BenchHist::NB - 1;
}
static void bucketRange(int i, uint32_t& low, uint32_t& width) {
  if (i < 2 * BenchHist::SUB) { low = (uint32_t)i; width = 1; return; }
  int e = i / BenchHist::SUB + 2, sub = i % BenchHist::SUB;
  low = (uint32_t)(BenchHist::SUB + sub) << (e - 3);
  width = 1u << (e - 3);
}

void BenchHist::reset() { memset(this, 0, sizeof(*this)); mn = UINT32_MAX; }

void BenchHist::add(uint32_t c) {
  b[bucketOf(c)]++; n++; sum += c;
  if (c < mn) mn = c;
  if (c > mx) mx = c;
}

uint32_t BenchHist::quantile(float q) const {
  if (!n) return 0;
  uint32_t target = (uint32_t)(q * (float)(n - 1)) + 1, acc = 0;
  for (int i = 0; i < NB; i++) {
    acc += b[i];
    if (acc >= target) { uint32_t lo, w; bucketRange(i, lo, w); uint32_t m = lo + w / 2; return m > mx ? mx : (m < mn ? mn : m); }
  }
  return mx;
}

static uint32_t ns(uint64_t cycles) { return (uint32_t)(cycles * 1000ULL / ESP.getCpuFreqMHz()); }

String benchHistJson(const BenchHist& h, bool raw) {
  String s = "{\"n\":" + String(h.n);
  if (h.n) {
    s += ",\"mean_ns\":" + String(ns(h.sum / h.n)) + ",\"min_ns\":" + String(ns(h.mn)) +
         ",\"p50_ns\":" + String(ns(h.quantile(0.50f))) + ",\"p90_ns\":" + String(ns(h.quantile(0.90f))) +
         ",\"p99_ns\":" + String(ns(h.quantile(0.99f))) + ",\"p999_ns\":" + String(ns(h.quantile(0.999f))) +
         ",\"max_ns\":" + String(ns(h.mx));
  }
  if (raw) {
    s += ",\"buckets\":[";
    bool first = true;
    for (int i = 0; i < BenchHist::NB; i++) {
      if (!h.b[i]) continue;
      uint32_t lo, w; bucketRange(i, lo, w);
      if (!first) s += ',';
      s += "[" + String(ns(lo)) + "," + String(h.b[i]) + "]";
      first = false;
    }
    s += "]";
  }
  return s + "}";
}
#endif
