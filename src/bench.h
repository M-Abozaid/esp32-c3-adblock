// On-device benchmark instrumentation, compiled only with -DBENCH (see the *_bench
// envs in platformio.ini and tools/bench_device.py). Times are taken from the CPU
// cycle counter, so the sub-microsecond RAM paths (cache, Bloom) are resolvable too.
#pragma once
#include <Arduino.h>

#ifdef BENCH
// Log-linear histogram of cycle counts: 8 sub-buckets per power of 2 (values < 16
// exact, otherwise <= 12.5% bucket width), covering the whole uint32 range in 1 KiB.
struct BenchHist {
  static const int SUB = 8;
  static const int NB = 30 * SUB;
  uint32_t b[NB];
  uint32_t n, mn, mx;
  uint64_t sum;
  void reset();
  void add(uint32_t cycles);
  uint32_t quantile(float q) const;   // cycles (bucket midpoint)
};
// {"n":..,"mean_ns":..,"min_ns":..,"p50_ns":..,"p90_ns":..,"p99_ns":..,"p999_ns":..,"max_ns":..}
// raw = also the non-empty buckets as [[low_ns, count], ...]
String benchHistJson(const BenchHist& h, bool raw);

#define BENCH_T0(var)        const uint32_t var = ESP.getCycleCount()
#define BENCH_ADD(hist, t0)  (hist).add(ESP.getCycleCount() - (t0))
#else
#define BENCH_T0(var)
#define BENCH_ADD(hist, t0)
#endif
