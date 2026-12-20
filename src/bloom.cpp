#include "bloom.h"
#include <stdlib.h>
#include <string.h>

static uint8_t k_ = 0;   // 0 = not built: never rule anything out

#if BLOOM_BITS
static uint8_t* bits = nullptr;   // heap, allocated once

// splitmix64 re-mixes the 40-bit hash into two independent 32-bit values
// for double hashing: bit_i = (a + i*b) mod BLOOM_BITS.
static inline uint64_t mix64(uint64_t x) {
  x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
  x ^= x >> 27; x *= 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}
static inline void probe(uint64_t h, uint32_t& a, uint32_t& b) {
  uint64_t g = mix64(h ^ 0x9e3779b97f4a7c15ULL);
  a = (uint32_t)g; b = (uint32_t)(g >> 32) | 1;
}

bool bloomBegin(uint32_t n) {
  k_ = 0;
  if (!n) return false;
  if (!bits && !(bits = (uint8_t*)malloc(BLOOM_BITS / 8))) return false;
  memset(bits, 0, BLOOM_BITS / 8);
#ifdef BLOOM_K
  static_assert(BLOOM_K >= 1 && BLOOM_K <= 255, "BLOOM_K must be 1..255");
  uint32_t k = BLOOM_K;
#else
  uint32_t k = (uint32_t)((float)BLOOM_BITS * 0.6931472f / n + 0.5f);   // k = (m/n) ln 2
  if (k < 1) k = 1;
  if (k > BLOOM_MAX_K) k = BLOOM_MAX_K;
#endif
  k_ = (uint8_t)k;
  return true;
}

void bloomAdd(uint64_t h) {
  uint32_t a, b; probe(h, a, b);
  for (uint8_t i = 0; i < k_; i++, a += b) { uint32_t p = a & (BLOOM_BITS - 1); bits[p >> 3] |= (uint8_t)(1u << (p & 7)); }
}

bool bloomMayContain(uint64_t h) {
  if (!k_) return true;
  uint32_t a, b; probe(h, a, b);
  for (uint8_t i = 0; i < k_; i++, a += b) { uint32_t p = a & (BLOOM_BITS - 1); if (!(bits[p >> 3] & (1u << (p & 7)))) return false; }
  return true;
}
#else
bool bloomBegin(uint32_t) { return false; }
void bloomAdd(uint64_t) {}
bool bloomMayContain(uint64_t) { return true; }
#endif

void bloomDisable() { k_ = 0; }
uint8_t bloomK() { return k_; }
