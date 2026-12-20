// Layer-1 Bloom filter in RAM, keyed on the stored 40-bit blocklist hashes.
// A "no" from bloomMayContain() is exact; a "maybe" must be confirmed by the flash
// hash table (layer 2). Build sequence: bloomBegin(n) -> bloomAdd() x n -> done,
// or bloomDisable() if any hash could not be added (a missing hash = an ad let through).
#pragma once
#include <stdint.h>

// Size in bits, must be 0 (disabled) or a power of 2. Overridable from build_flags.
// 2^19 bits = 64 KiB: with the ~132k-domain default list that is ~4 bits/domain,
// k = 3, ~15% false positives, so ~85% of lookups for clean domains skip flash.
#ifndef BLOOM_BITS
#define BLOOM_BITS (1UL << 19)
#endif
#ifndef BLOOM_MAX_K
#define BLOOM_MAX_K 8
#endif
// -DBLOOM_K=<k> forces the number of hash functions (experiments only); by default
// k = round((m/n) ln 2), clamped to 1..BLOOM_MAX_K.
static_assert((BLOOM_BITS & (BLOOM_BITS - 1)) == 0, "BLOOM_BITS must be 0 or a power of 2");

// Allocate (once) and clear the bit array, choose k for n items. Returns false and
// leaves the filter disabled if n == 0, BLOOM_BITS == 0 or the allocation fails.
bool bloomBegin(uint32_t n);
void bloomAdd(uint64_t h);
void bloomDisable();
// true = "maybe in the set" (also when disabled); false = definitely not in it.
bool bloomMayContain(uint64_t h);
// Number of hash functions in use; 0 = filter not built / disabled.
uint8_t bloomK();
