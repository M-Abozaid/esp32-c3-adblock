// C3 AdBlock — DNS sinkhole + web dashboard for the ESP32-C3 (no PSRAM).
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched, behind a RAM
// Bloom filter that answers most "not blocked" lookups without touching flash.
// Dashboard at http://c3adblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include <DNSServer.h>         // captive-portal catch-all DNS
#if defined(ESP8266)
  #include <ESP8266WiFi.h>         // the ESP8266 core has no WiFi.h
  #include <ESP8266WebServer.h>    // the ESP8266 core has no WebServer.h
  #include <ESP8266HTTPClient.h>   // the ESP8266 core has no HTTPClient.h
  #include <ESP8266mDNS.h>
  #include <Updater.h>             // firmware OTA (the ESP8266 core ships Updater.h, not Update.h)
  #include "prefs_shim.h"          // EEPROM-backed stand-in for the NVS "Preferences" API
  typedef ESP8266WebServer WebServer;   // the ESP8266 class carries a different name
  #define UPDATE_SIZE_UNKNOWN ((size_t)0xFFFFFFFF)   // the ESP8266 Updater.h doesn't define it
#else
  #include <WiFi.h>
  #include <WebServer.h>
  #include <HTTPClient.h>        // remote blocklist fetch
  #include <ESPmDNS.h>
  #include <Update.h>           // firmware OTA
  #include <Preferences.h>      // NVS store for provisioned WiFi creds
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
#endif
#include "bloom.h"     // layer-1 Bloom filter in RAM
#include "bench.h"     // -DBENCH timing instrumentation (no-op otherwise)
#include "secrets.h"   // WIFI_SSID / WIFI_PASS — used only as a FALLBACK if no creds
                       // have been provisioned via the captive portal (copy secrets.example.h)

// ---- config ----
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 9, 9, 9, 9                    // Quad9
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif
static const IPAddress UPSTREAM(UPSTREAM_IP);   // compile-time fallback
static IPAddress upstreamDns;          // runtime upstream, see upstreamApply()
static const uint16_t DNS_PORT = 53;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
// Overridable from build_flags (see platformio.ini): the ESP8266 gets a 1 MB app slot
// and ~80 KB of RAM, so it runs with a smaller index, cache and client/custom tables.
#ifndef INDEX_ENTRIES
#define INDEX_ENTRIES 4096   // 20 KB first-level flash index
#endif
#ifndef CACHE_SIZE
#define CACHE_SIZE 256       // must be power of 2
#endif
// MAX_RANGE must stay >= ceil(numHashes / INDEX_ENTRIES): inFlash() clamps the bucket
// it scans to MAX_RANGE hashes, so a smaller MAX_RANGE silently misses hashes that
// land in an overfull bucket. The default 112,556-domain list over INDEX_ENTRIES
// buckets is ~110 hashes/bucket, so MAX_RANGE=256 has headroom.
#ifndef MAX_RANGE
#define MAX_RANGE 256        // max hashes per index bucket (fine up to ~1M hashes; flash holds far fewer)
#endif
// Layer-1 Bloom filter config (BLOOM_BITS, BLOOM_MAX_K) lives in bloom.h.
// A false positive only costs one flash lookup; layer 2 (the hash table) is exact.

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
uint8_t buf[1536];   // fits any non-fragmented UDP reply (EDNS answers can exceed 512)

// first-level flash index (sorted sample hashes) + small direct-mapped cache
static uint8_t blIndex[INDEX_ENTRIES][HASH_BYTES];
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * HASH_BYTES];

// lookup counters for the dashboard / measurements
uint32_t bloomNeg = 0;               // lookups answered "no" by the Bloom filter alone
uint32_t flashLookups = 0;           // lookups that reached the flash hash table
uint32_t bloomFalsePos = 0;          // ...of which the flash table said "not blocked"
uint32_t bloomBuildMs = 0;           // time of the last buildBloom() pass

#ifndef MAX_CLIENTS
#define MAX_CLIENTS 96
#endif
#ifndef MAX_CUSTOM
#define MAX_CUSTOM 200
#endif
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned; String label; };
Dev clients[MAX_CLIENTS]; int numClients = 0;

String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
String updateUrl = "";              // URL of a prebuilt blocklist.bin (e.g. GitHub release asset)
uint32_t updateIntervalH = 24;      // hours between auto-fetches
uint32_t lastCheckMs = 0;
String updateStatus = "never";

// WiFi provisioning (captive portal)
Preferences prefs;
DNSServer   dnsPortal;
String      portalOpts;             // <option> list of scanned networks, built once at portal start

// blocking pause (Pi-hole-style "disable for a while")
bool     blockingOn = true;
uint32_t resumeAt   = 0;            // millis() to auto-resume; 0 = paused indefinitely / not paused

// ---------- platform shims ----------
#if defined(ESP8266)
// The ESP8266EX has no internal temperature sensor. Same name/signature as the ESP32
// core's temperatureRead() so the stats JSON is identical on both boards.
static float temperatureRead() { return 0.0f; }
#endif

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static inline uint64_t unpackHash(const uint8_t* b) {
  uint64_t v = 0;
  for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
  return v;
}
static inline void packHash(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

// ---------- layer 1: Bloom filter (bloom.h / bloom.cpp) ----------
// Keyed on the stored 40-bit hash, so it is built on the device from blocklist.bin
// (no extra file): one sequential pass. Any short read leaves the filter disabled:
// a hash missing from it would be a false negative (an ad let through).
static void buildBloom() {
  bloomDisable(); bloomBuildMs = 0;
  if (!BLOOM_BITS || !numHashes) return;
  if (!bloomBegin(numHashes)) { Serial.println("[bloom] alloc failed, disabled"); return; }
  uint32_t t0 = millis(), added = 0;
  blocklist.seek(0);
  while (added < numHashes) {
    uint32_t want = numHashes - added; if (want > MAX_RANGE) want = MAX_RANGE;
    if ((uint32_t)blocklist.read(rangeBuf, want * HASH_BYTES) != want * HASH_BYTES) break;
    for (uint32_t i = 0; i < want; i++) bloomAdd(unpackHash(rangeBuf + i * HASH_BYTES));
    added += want;
  }
  if (added != numHashes) { bloomDisable(); Serial.printf("[bloom] short read (%u/%u), disabled\n", added, numHashes); return; }
  bloomBuildMs = millis() - t0;
  Serial.printf("[bloom] %u bits, k=%u, %u domains, built in %u ms\n",
                (unsigned)BLOOM_BITS, (unsigned)bloomK(), numHashes, (unsigned)bloomBuildMs);
}

#ifdef BENCH
static void fieldShadowClear();
#endif
static void buildFlashIndex() {
  bloomDisable();
  bloomNeg = flashLookups = bloomFalsePos = 0;
  for (int i = 0; i < CACHE_SIZE; i++) cacheValid[i] = 0;
#ifdef BENCH
  fieldShadowClear();
#endif
  if (!blocklist || numHashes == 0) return;
  for (int i = 0; i < INDEX_ENTRIES; i++) {
    uint32_t pos = (uint32_t)((uint64_t)i * (numHashes - 1) / (INDEX_ENTRIES - 1));
    blocklist.seek((uint32_t)pos * HASH_BYTES);
    blocklist.read(blIndex[i], HASH_BYTES);
  }
  buildBloom();
}

static bool inFlash(uint64_t h) {
  if (numHashes == 0) return false;
  uint64_t first = unpackHash(blIndex[0]);
  uint64_t last  = unpackHash(blIndex[INDEX_ENTRIES - 1]);
  if (h < first || h > last) return false;

  int lo = 0, hi = INDEX_ENTRIES - 2, seg = 0;
  while (lo <= hi) {
    int mid = (lo + hi) >> 1;
    uint64_t midv = unpackHash(blIndex[mid]);
    if (midv < h) {
      seg = mid;
      lo = mid + 1;
    } else if (midv > h) {
      hi = mid - 1;
    } else {
      return true;
    }
  }

  uint32_t startPos = (uint32_t)((uint64_t)seg * (numHashes - 1) / (INDEX_ENTRIES - 1));
  uint32_t endPos   = (uint32_t)((uint64_t)(seg + 1) * (numHashes - 1) / (INDEX_ENTRIES - 1));
  if (endPos >= numHashes) endPos = numHashes - 1;
  uint32_t rangeCount = endPos - startPos + 1;
  if (rangeCount > (uint32_t)MAX_RANGE) rangeCount = MAX_RANGE;

  blocklist.seek((uint32_t)startPos * HASH_BYTES);
  blocklist.read(rangeBuf, (uint32_t)rangeCount * HASH_BYTES);

  for (uint32_t i = 0; i < rangeCount; i++) {
    uint64_t v = unpackHash(rangeBuf + i * HASH_BYTES);
    if (v == h) return true;
    if (v > h) break;
  }
  return false;
}

static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }

// Lookup order: custom list -> cache -> Bloom filter (layer 1, RAM) -> hash table
// (layer 2, flash). Only flash results are cached, so the cache holds just the hashes the
// Bloom filter could not rule out. The flash list only changes via reopenBlocklist(),
// which rebuilds the index + Bloom filter and clears the cache. Custom domains change at
// runtime, so they're checked uncached (a short linear scan) to avoid stale answers.
enum LookupPath : uint8_t { LP_CUSTOM, LP_CACHE_BLOCK, LP_CACHE_PASS, LP_BLOOM_NEG, LP_FLASH_HIT, LP_FLASH_MISS, LP_COUNT };
static inline bool pathBlocks(LookupPath p) { return p == LP_CUSTOM || p == LP_CACHE_BLOCK || p == LP_FLASH_HIT; }

// Layers 1 + 2 only (no custom list, no cache): what the Bloom filter changes.
static LookupPath lookupLayers(uint64_t h) {
  if (!bloomMayContain(h)) return LP_BLOOM_NEG;
  return inFlash(h) ? LP_FLASH_HIT : LP_FLASH_MISS;
}

#ifdef BENCH
static const char* const LP_NAME[LP_COUNT] = { "custom", "cache_block", "cache_pass", "bloom_neg", "flash_hit", "flash_miss" };
static BenchHist benchPath[LP_COUNT];   // per isBlockedHash() call, by the path it took
static BenchHist benchQuery;            // per isBlocked() call (all suffixes of one name)
static BenchHist benchDnsBlocked;       // per DNS query answered locally: read -> reply sent
static BenchHist benchDnsAllowed;       // per DNS query forwarded: includes the upstream wait
static void benchResetAll() {
  for (auto& h : benchPath) h.reset();
  benchQuery.reset(); benchDnsBlocked.reset(); benchDnsAllowed.reset();
}

// ---------- field study: hourly rollups of live traffic (GET /field.json) ----------
// One row per uptime hour, kept in a RAM ring (FIELD_HOURS rows), so the host only has to
// pull once a day. No domain names, client IPs or MACs are stored: counts and times only.
// shadow*: a copy of the decision cache as the no-Bloom build would fill it (that build
// caches every flash result, clean names included). fieldHour.shadowFlash is therefore the
// number of flash reads the no-Bloom firmware would have made on the same live traffic.
struct FieldHour {
  uint32_t startS, nDomains;
  uint32_t qBlocked, qAllowed, upFail;
  uint32_t path[LP_COUNT];
  uint32_t shadowFlash;
  uint64_t lookupCyc, blockedCyc, allowedCyc;
  uint32_t minHeap;
  uint16_t peakQpm;
  uint8_t  k, pad;
};
static const int FIELD_HOURS = 72;
static FieldHour fieldRing[FIELD_HOURS];
static uint32_t fieldRows = 0, fieldHourIdx = 0, fieldMinute = 0, fieldMinuteQ = 0;
static uint8_t  shadowKey[CACHE_SIZE][HASH_BYTES];
static uint8_t  shadowValid[CACHE_SIZE];
static inline FieldHour& fieldCur() { return fieldRing[(fieldRows - 1) % FIELD_HOURS]; }
static void fieldTick() {
  uint32_t s = millis() / 1000, hour = s / 3600;
  if (fieldRows == 0 || hour != fieldHourIdx) {
    fieldHourIdx = hour; fieldRows++;
    FieldHour& f = fieldCur();
    memset(&f, 0, sizeof(f));
    f.startS = hour * 3600; f.nDomains = numHashes; f.k = bloomK(); f.minHeap = ESP.getFreeHeap();
  }
  uint32_t m = s / 60;
  if (m != fieldMinute) { fieldMinute = m; fieldMinuteQ = 0; }
}
static void fieldShadow(uint64_t h) {
  uint32_t slot = h & (CACHE_SIZE - 1);
  uint8_t want[HASH_BYTES]; packHash(h, want);
  if (shadowValid[slot] && memcmp(shadowKey[slot], want, HASH_BYTES) == 0) return;
  shadowValid[slot] = 1; memcpy(shadowKey[slot], want, HASH_BYTES);
  fieldCur().shadowFlash++;
}
static void fieldShadowClear() { for (int i = 0; i < CACHE_SIZE; i++) shadowValid[i] = 0; }
#endif

static LookupPath classifyHash(uint64_t h) {
  if (inCustom(h)) return LP_CUSTOM;
  uint32_t slot = h & (CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES]; packHash(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++) if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] ? LP_CACHE_BLOCK : LP_CACHE_PASS;
  }
  LookupPath p = lookupLayers(h);
  if (p != LP_BLOOM_NEG) {
    cacheValid[slot] = 1;
    cacheRes[slot] = p == LP_FLASH_HIT;
    packHash(h, cacheKey[slot]);
  }
  return p;
}

static bool isBlockedHash(uint64_t h) {
  BENCH_T0(t0);
  LookupPath p = classifyHash(h);
  if (p == LP_BLOOM_NEG) bloomNeg++;
  else if (p == LP_FLASH_HIT || p == LP_FLASH_MISS) {
    flashLookups++;
    if (p == LP_FLASH_MISS && bloomK()) bloomFalsePos++;
  }
  BENCH_ADD(benchPath[p], t0);
#ifdef BENCH
  fieldCur().path[p]++;
  if (p != LP_CUSTOM) fieldShadow(h);
#endif
  return pathBlocks(p);
}

static bool isBlocked(const char* domain) {
  BENCH_T0(t0);
  bool res = false;
  const char* p = domain;
  while (p && *p) {
    uint64_t h = fnv40(p, strlen(p));
    if (isBlockedHash(h)) { res = true; break; }
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  BENCH_ADD(benchQuery, t0);
#ifdef BENCH
  fieldCur().lookupCyc += ESP.getCycleCount() - t0;
#endif
  return res;
}

// ---------- persistence ----------
static void loadCustom() {
  numCustom = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustom; i++) f.println(customDom[i]); f.close(); }
static bool addCustom(String d) {
  d.trim(); d.toLowerCase(); if (d.startsWith("www.")) d = d.substring(4);
  if (!d.length() || d.indexOf('.') < 0 || numCustom >= MAX_CUSTOM) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d; customHash[numCustom] = fnv40(d.c_str(), d.length()); numCustom++; saveCustom(); return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--; saveCustom(); return;
  }
}
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
static void saveBanned() {
  numBanned = 0;
  for (int i = 0; i < numClients && numBanned < MAX_BAN; i++) if (clients[i].banned) bannedIP[numBanned++] = clients[i].ip;
  File f = LittleFS.open("/banned.txt", "w"); if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
#if !defined(ESP8266)
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
#else
  (void)ip;   // the ESP8266 exposes no ARP table; clients are identified by IP
#endif
}
static Dev* getClient(uint32_t ip) {
  for (int i = 0; i < numClients; i++) if (clients[i].ip == ip) { clients[i].lastSeen = millis(); return &clients[i]; }
  if (numClients < MAX_CLIENTS) {
    Dev* c = &clients[numClients++];
    c->ip = ip; c->blocked = c->allowed = 0; c->lastSeen = millis(); c->banned = isBannedIP(ip); c->label = "";
    getMac(ip, c->mac); return c;
  }
  return nullptr;
}

// ---------- upstream resolver ----------
// Allowed lookups are forwarded to one of:
//   built-in (default) - the compile-time UPSTREAM_IP (Quad9). Independent of the LAN, which
//                        matters because this box is often the BACKUP for a Pi-hole/AdGuard
//                        that the router hands out over DHCP; forwarding there would fail
//                        exactly when the backup is needed.
//   router             - the DNS the router hands out over DHCP (else the gateway), opt-in.
//   custom             - an address set on the dashboard.
// Persisted in /upstream.cfg ("router" or an IPv4 address; absent = built-in).
enum UpstreamMode { UP_BUILTIN, UP_ROUTER, UP_CUSTOM };
static UpstreamMode upstreamMode = UP_BUILTIN;
static IPAddress    upstreamSaved;               // the custom address, when UP_CUSTOM
static const char*  upstreamSource = "built-in";
// 0.0.0.0 and 255.255.255.255 parse as valid IPv4 but would silently stop all forwarding.
static bool usableResolver(const IPAddress& ip) { return (uint32_t)ip != 0 && (uint32_t)ip != 0xFFFFFFFF; }
static void upstreamApply() {
  const IPAddress self = WiFi.localIP();
  if (upstreamMode == UP_CUSTOM) { upstreamDns = upstreamSaved; upstreamSource = "custom"; return; }
  if (upstreamMode == UP_ROUTER) {
    const IPAddress dhcp = WiFi.dnsIP(), gw = WiFi.gatewayIP();
    if ((uint32_t)dhcp != 0 && dhcp != self) { upstreamDns = dhcp; upstreamSource = "router (dhcp)"; return; }
    if ((uint32_t)gw != 0 && gw != self)     { upstreamDns = gw;   upstreamSource = "router (gateway)"; return; }
  }
  upstreamDns = UPSTREAM; upstreamSource = "built-in";
}
static void upstreamLoad() {
  upstreamMode = UP_BUILTIN;
  File f = LittleFS.open("/upstream.cfg", "r");
  if (f) {
    String l = f.readStringUntil('\n'); l.trim(); f.close();
    IPAddress ip;
    if (l == "router") upstreamMode = UP_ROUTER;
    else if (l.length() && ip.fromString(l) && usableResolver(ip)) { upstreamSaved = ip; upstreamMode = UP_CUSTOM; }
  }
  upstreamApply();
}
static void upstreamSave() {
  if (upstreamMode == UP_BUILTIN) { LittleFS.remove("/upstream.cfg"); return; }
  File f = LittleFS.open("/upstream.cfg", "w"); if (!f) return;
  f.println(upstreamMode == UP_ROUTER ? String("router") : upstreamSaved.toString()); f.close();
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]); }
  out[o] = 0; if (i + 4 > len) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}
static int buildBlocked(int qend, uint16_t qtype) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
// Forward to upstream and wait for the reply that actually belongs to THIS query.
// Issue #10: after one timeout the late reply used to sit in the socket and get relayed
// to the next client (every answer shifted by one). Now: drain stale datagrams first,
// send with a fresh random txid, and only accept a reply whose txid, question section,
// and source address/port match. The client's own txid is restored on the way back.
static int forwardUpstream(int qlen, int qend) {
  upstreamCli.flush();                                   // release any half-read buffer
  while (upstreamCli.parsePacket() > 0) upstreamCli.flush();   // drop stale late replies
  const uint8_t cid0 = buf[0], cid1 = buf[1];
#if defined(ESP8266)
  const uint16_t wid = (uint16_t)ESP.random();   // the ESP8266 core's EspClass has random()
#else
  const uint16_t wid = (uint16_t)esp_random();    // ESP32's EspClass has no random()
#endif
  uint8_t q[260]; int ql = qend - 12;
  const bool haveQ = ql > 0 && ql <= (int)sizeof(q) && qend <= qlen;
  if (haveQ) memcpy(q, buf + 12, ql);
  buf[0] = wid >> 8; buf[1] = wid & 0xFF;
  upstreamCli.beginPacket(upstreamDns, UPSTREAM_PORT); upstreamCli.write(buf, qlen); upstreamCli.endPacket();
  const uint32_t t0 = millis();
  while (millis() - t0 < 1000) {                         // deadline, not a retry count
    int sz = upstreamCli.parsePacket();
    if (sz <= 0) { delay(1); continue; }
    const bool fromUp = upstreamCli.remoteIP() == upstreamDns && upstreamCli.remotePort() == UPSTREAM_PORT;
    int n = upstreamCli.read(buf, sizeof(buf));
    upstreamCli.flush();                                 // oversized datagram can't strand rx_buffer
    if (!fromUp || n < 12 || sz > (int)sizeof(buf)) continue;
    if (buf[0] != (wid >> 8) || buf[1] != (wid & 0xFF)) continue;
    if (haveQ && (n < 12 + ql || memcmp(buf + 12, q, ql) != 0)) continue;
    buf[0] = cid0; buf[1] = cid1;
    return n;
  }
  return 0;
}
// Drain a whole RX burst per call (capped, so web/OTA still get a turn) instead of
// one packet per loop iteration. Returns true if any query was handled this call.
static bool handleDns() {
  bool did = false;
  for (int budget = 0; budget < 16; budget++) {
    int sz = dnsServer.parsePacket(); if (sz <= 0) break;
    did = true;
    IPAddress cip = dnsServer.remoteIP(); uint16_t cport = dnsServer.remotePort();
    int qlen = dnsServer.read(buf, sizeof(buf)); if (qlen < 13) continue;
    BENCH_T0(tq);
#ifdef BENCH
    fieldTick();
#endif
    char domain[256]; uint16_t qtype = 0; int qend = qlen;
    size_t dl = parseQuery(buf, qlen, domain, &qtype, &qend);
    Dev* c = getClient((uint32_t)cip);
    bool ban = c && c->banned;
    bool blocked = ban || (blockingOn && dl && numHashes && isBlocked(domain));
    int rlen;
    if (blocked) { rlen = buildBlocked(qend, qtype); totalBlocked++; if (c) c->blocked++; }
    else         { rlen = forwardUpstream(qlen, qend);     totalAllowed++; if (c) c->allowed++; }
    if (rlen > 0) { dnsServer.beginPacket(cip, cport); dnsServer.write(buf, rlen); dnsServer.endPacket(); }
#ifdef BENCH
    if (blocked) BENCH_ADD(benchDnsBlocked, tq); else BENCH_ADD(benchDnsAllowed, tq);
    {
      uint32_t cyc = ESP.getCycleCount() - tq;
      FieldHour& f = fieldCur();
      if (blocked) { f.qBlocked++; f.blockedCyc += cyc; }
      else         { f.qAllowed++; f.allowedCyc += cyc; if (rlen <= 0) f.upFail++; }
      if (++fieldMinuteQ > f.peakQpm) f.peakQpm = fieldMinuteQ > 0xFFFF ? 0xFFFF : fieldMinuteQ;
      uint32_t heap = ESP.getFreeHeap(); if (heap < f.minHeap) f.minHeap = heap;
    }
#endif
  }
  return did;
}

// ---------- web ----------
static String macStr(const uint8_t* m) { char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); return String(s); }
static String jesc(const String& s) { String o; for (char ch : s) { if (ch == '"' || ch == '\\') o += '\\'; o += ch; } return o; }
// HTML text/attribute escaping for the setup portal. jesc() covers JSON (stats
// endpoint); the portal builds HTML, and its inputs — a scanned SSID, the
// submitted WiFi name — are attacker-controllable during provisioning (the
// portal AP is open, and a nearby attacker can also broadcast an SSID of their
// choosing). Without escaping both, a crafted SSID/name is reflected script
// into the setup page, the same class as the dashboard XSS fixed earlier.
static String htmlEscape(const String& s) {
  String o; o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&':  o += "&amp;";  break;
      case '<':  o += "&lt;";   break;
      case '>':  o += "&gt;";   break;
      case '"':  o += "&quot;"; break;
      case '\'': o += "&#39;";  break;
      default:   o += ch;
    }
  }
  return o;
}

#include "page.h"   // dashboard HTML (PROGMEM) — see issue #6

static void handleStats() {
  uint32_t up = millis() / 1000;
  char ut[24]; snprintf(ut, sizeof(ut), "%lud %luh %lum", (unsigned long)(up/86400), (unsigned long)((up%86400)/3600), (unsigned long)((up%3600)/60));
  String j = "{\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed +
             ",\"domains\":" + numHashes + ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"uptime\":\"" + ut + "\"" +
             ",\"bloom\":{\"bits\":" + (uint32_t)BLOOM_BITS + ",\"k\":" + (uint32_t)bloomK() + ",\"neg\":" + bloomNeg +
             ",\"flash\":" + flashLookups + ",\"fp\":" + bloomFalsePos + "}" +
             ",\"dns\":\"" + upstreamDns.toString() + "\",\"dnsSource\":\"" + upstreamSource + "\"" +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH + ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"blocking\":" + (blockingOn ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"defcreds\":" + ((strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0) ? "true" : "false") +
             ",\"clients\":[";
  for (int i = 0; i < numClients; i++) { Dev& c = clients[i]; IPAddress ip(c.ip);
    j += (i ? "," : ""); j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) + "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed + ",\"banned\":" + (c.banned?"true":"false") + "}"; }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; }
  j += "]}";
  web.send(200, "application/json", j);
}
// Upstream shipped every state-changing/OTA endpoint with zero authentication —
// anyone on the LAN could reflash firmware or rewrite the blocklist. Gate them.
//
// Basic Auth alone isn't enough here: these are GET endpoints with side effects,
// and browsers auto-attach cached Basic Auth credentials to *any* request to an
// already-authenticated origin — including one triggered by a completely
// unrelated page the victim's browser visits later (e.g. <img src="http://
// c3adblock.local/forgetwifi">). That's CSRF, and it defeats the LAN-attacker
// threat model entirely: the attacker doesn't need network access, just to get
// the victim's browser to fire one request. A custom header can't be attached
// by a plain <img>/<form> CSRF vector (only same-origin fetch() can set it, and
// that's exactly what the dashboard's own JS does), so requiring one blocks the
// drive-by case without needing TLS, cookies, or a token endpoint.
static const char* CSRF_HEADER = "X-Requested-With";
static const char* CSRF_VALUE  = "c3-adblock";
static bool requireAuth() {
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return false; }
  if (web.authenticate(WEB_USER, WEB_PASS)) return true;
  web.requestAuthentication();
  return false;
}
static void handleBan() {
  if (!requireAuth()) return;
  IPAddress ip; if (ip.fromString(web.arg("ip"))) { Dev* c = getClient((uint32_t)ip); if (c) { c->banned = !c->banned; saveBanned(); } }
  web.send(200, "text/plain", "ok");
}

#ifdef BENCH
// ---------- benchmark endpoints (-DBENCH builds only) ----------
static uint32_t maxBlock() {
#if defined(ESP8266)
  return ESP.getMaxFreeBlockSize();
#else
  return ESP.getMaxAllocHeap();
#endif
}
static String benchCfgJson() {
  return String("{\"bloom_bits\":") + (uint32_t)BLOOM_BITS + ",\"bloom_k\":" + (uint32_t)bloomK() +
         ",\"bloom_build_ms\":" + bloomBuildMs + ",\"n_domains\":" + numHashes +
         ",\"cache_size\":" + (uint32_t)CACHE_SIZE + ",\"index_entries\":" + (uint32_t)INDEX_ENTRIES +
         ",\"max_range\":" + (uint32_t)MAX_RANGE + ",\"cpu_mhz\":" + (uint32_t)ESP.getCpuFreqMHz() +
         ",\"free_heap\":" + (uint32_t)ESP.getFreeHeap() + ",\"max_block\":" + maxBlock() +
         ",\"uptime_ms\":" + millis() + "}";
}
// GET /bench.json[?raw=1] : live-traffic histograms since the last /bench/reset
static void handleBenchJson() {
  bool raw = web.hasArg("raw");
  String s = "{\"cfg\":" + benchCfgJson() +
             ",\"counters\":{\"bloom_neg\":" + bloomNeg + ",\"flash\":" + flashLookups + ",\"fp\":" + bloomFalsePos +
             ",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed + "},\"series\":{";
  for (int i = 0; i < LP_COUNT; i++) s += String("\"") + LP_NAME[i] + "\":" + benchHistJson(benchPath[i], raw) + ",";
  s += "\"query\":" + benchHistJson(benchQuery, raw) + ",\"dns_blocked\":" + benchHistJson(benchDnsBlocked, raw) +
       ",\"dns_allowed\":" + benchHistJson(benchDnsAllowed, raw) + "}}";
  web.send(200, "application/json", s);
}
// GET /bench/reset : clear histograms + lookup counters + the cache (cold start)
static void handleBenchReset() {
  if (!requireAuth()) return;
  benchResetAll();
  bloomNeg = flashLookups = bloomFalsePos = 0;
  for (int i = 0; i < CACHE_SIZE; i++) cacheValid[i] = 0;
  fieldShadowClear();
  web.send(200, "text/plain", "ok");
}
// GET /field.json : hourly rollups (oldest first). Read-only, no names/IPs/MACs.
// Each row: [start_s, n_domains, k, q_blocked, q_allowed, up_fail,
//            custom, cache_block, cache_pass, bloom_neg, flash_hit, flash_miss,
//            shadow_flash, lookup_cyc, blocked_cyc, allowed_cyc, min_heap, peak_qpm]
static void handleFieldJson() {
  fieldTick();
  uint32_t have = fieldRows < (uint32_t)FIELD_HOURS ? fieldRows : FIELD_HOURS;
  String s; s.reserve(160 + have * 150);
  s = "{\"cfg\":" + benchCfgJson() +
      ",\"reset_reason\":" + (int)esp_reset_reason() +
      ",\"now_s\":" + (millis() / 1000) + ",\"rows_total\":" + fieldRows + ",\"hours\":[";
  for (uint32_t i = 0; i < have; i++) {
    const FieldHour& f = fieldRing[(fieldRows - have + i) % FIELD_HOURS];
    if (i) s += ",";
    s += "[" + String(f.startS) + "," + f.nDomains + "," + f.k + "," + f.qBlocked + "," + f.qAllowed + "," + f.upFail;
    for (int p = 0; p < LP_COUNT; p++) s += "," + String(f.path[p]);
    s += "," + String(f.shadowFlash) + "," + String((double)f.lookupCyc, 0) + "," + String((double)f.blockedCyc, 0) +
         "," + String((double)f.allowedCyc, 0) + "," + f.minHeap + "," + f.peakQpm + "]";
  }
  s += "]}";
  web.send(200, "application/json", s);
}
// GET /bench/run?mode=neg|pos&n=20000&seed=1[&raw=1]
// Synthetic lookups straight through layers 1+2 (lookupLayers: no custom list, no cache),
// no network in the loop. neg = random 40-bit hashes (in the list with probability
// n_domains/2^40, i.e. never in practice); pos = hashes sampled from blocklist.bin.
// Leaves the live counters, cache and histograms untouched. DNS is not served meanwhile.
static uint64_t xorshift64(uint64_t& s) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }
// mode=allpos: every hash stored in blocklist.bin must pass the Bloom filter (else it is a
// false negative: an ad let through) and must be found by the flash index (inFlash).
// Reads the file sequentially into its own buffer: inFlash() reuses rangeBuf.
static void benchAllPos() {
  static uint8_t chunk[MAX_RANGE * HASH_BYTES];
  uint32_t bloomFn = 0, flashFn = 0, done = 0, t0 = millis(), lastYield = t0, pos = 0;
  while (done < numHashes) {
    uint32_t want = numHashes - done; if (want > MAX_RANGE) want = MAX_RANGE;
    blocklist.seek(pos);
    if ((uint32_t)blocklist.read(chunk, want * HASH_BYTES) != want * HASH_BYTES) break;
    pos += want * HASH_BYTES;
    for (uint32_t i = 0; i < want; i++) {
      uint64_t h = unpackHash(chunk + i * HASH_BYTES);
      if (!bloomMayContain(h)) bloomFn++;
      if (!inFlash(h)) flashFn++;
      if (millis() - lastYield > 20) { delay(1); lastYield = millis(); }
    }
    done += want;
  }
  web.send(200, "application/json", "{\"cfg\":" + benchCfgJson() + ",\"mode\":\"allpos\",\"n\":" + done +
           ",\"expected\":" + numHashes + ",\"bloom_fn\":" + bloomFn + ",\"flash_fn\":" + flashFn +
           ",\"wall_ms\":" + (millis() - t0) + "}");
}
static void handleBenchRun() {
  if (!requireAuth()) return;
  if (!numHashes) { web.send(409, "text/plain", "no blocklist loaded"); return; }
  String mode = web.hasArg("mode") ? web.arg("mode") : "neg";
  if (mode == "allpos") { benchAllPos(); return; }
  bool pos = mode == "pos";
  if (!pos && mode != "neg") { web.send(400, "text/plain", "mode must be neg, pos or allpos"); return; }
  long n = web.hasArg("n") ? web.arg("n").toInt() : 20000;
  if (n < 1) n = 1;
  if (n > 200000) n = 200000;
  uint64_t seed = web.hasArg("seed") ? (uint64_t)web.arg("seed").toInt() : 1;
  uint64_t rng = seed * 0x9e3779b97f4a7c15ULL + 1;

  // Positives are sampled up front, so the file reads that pick them are not timed and
  // consecutive timed lookups land in unrelated parts of the file (no read-cache help).
  static const int NSAMP = 512;
  uint64_t* samp = nullptr;
  BenchHist* hist = (BenchHist*)malloc(sizeof(BenchHist) * LP_COUNT);
  if (pos) samp = (uint64_t*)malloc(sizeof(uint64_t) * NSAMP);
  if (!hist || (pos && !samp)) { free(hist); free(samp); web.send(500, "text/plain", "out of memory"); return; }
  for (int i = 0; i < LP_COUNT; i++) hist[i].reset();
  if (pos) {
    for (int i = 0; i < NSAMP; i++) {
      uint8_t b[HASH_BYTES];
      blocklist.seek((uint32_t)(xorshift64(rng) % numHashes) * HASH_BYTES);
      blocklist.read(b, HASH_BYTES);
      samp[i] = unpackHash(b);
    }
  }
  uint32_t cnt[LP_COUNT] = {0};
  uint32_t t0 = millis(), lastYield = t0;
  for (long i = 0; i < n; i++) {
    uint64_t h = pos ? samp[i % NSAMP] : (xorshift64(rng) & HASH_MASK);
    BENCH_T0(c0);
    LookupPath p = lookupLayers(h);
    BENCH_ADD(hist[p], c0);
    cnt[p]++;
    if (millis() - lastYield > 20) { delay(1); lastYield = millis(); }   // feed the task WDT, untimed
  }
  uint32_t wallMs = millis() - t0;
  bool raw = web.hasArg("raw");
  uint32_t fp = bloomK() ? cnt[LP_FLASH_MISS] : 0;
  String s = "{\"cfg\":" + benchCfgJson() + ",\"mode\":\"" + mode + "\",\"n\":" + n +
             ",\"seed\":" + (uint32_t)seed + ",\"wall_ms\":" + wallMs +
             ",\"counters\":{\"bloom_neg\":" + cnt[LP_BLOOM_NEG] + ",\"flash\":" + (cnt[LP_FLASH_HIT] + cnt[LP_FLASH_MISS]) +
             ",\"fp\":" + fp + ",\"blocked\":" + cnt[LP_FLASH_HIT] + "},\"series\":{";
  bool first = true;
  for (int i = 0; i < LP_COUNT; i++) {
    if (!hist[i].n) continue;
    if (!first) s += ",";
    s += String("\"") + LP_NAME[i] + "\":" + benchHistJson(hist[i], raw);
    first = false;
  }
  s += "}}";
  free(hist); free(samp);
  web.send(200, "application/json", s);
}
#endif

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// A new list is written to /blocklist.new and only replaces the live list after it
// validates. If the filesystem has room for both, the live list stays in use the whole
// time (and survives a bad/truncated download). Only when space is short is the live
// list freed first; then a rejected download leaves the device fail-open (forwarding,
// no blocking) until the next good update.
static void reopenBlocklist() {
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
  buildFlashIndex();
}
static size_t fsFree() {
#if defined(ESP8266)
  FSInfo i; LittleFS.info(i); return i.totalBytes - i.usedBytes;
#else
  return LittleFS.totalBytes() - LittleFS.usedBytes();
#endif
}
static bool swapKeptLive = false;                    // live list still open during this swap?
static void beginBlocklistSwap(size_t expected) {    // expected = incoming size, 0 if unknown
  LittleFS.remove("/blocklist.new");
  if (!expected && blocklist) expected = blocklist.size();   // unknown: assume similar size
  swapKeptLive = expected && fsFree() > expected + 16384;     // 16 KB littlefs slack
  if (!swapKeptLive) {                               // no room for both: free the old list
    if (blocklist) blocklist.close();
    numHashes = 0;
    LittleFS.remove(BLOCKLIST_PATH);
  }
  Serial.printf("[swap] incoming ~%u B, free %u B -> %s\n", (unsigned)expected, (unsigned)fsFree(),
                swapKeptLive ? "keeping live list during update" : "freed live list first");
}
// Valid = non-empty, whole 5-byte entries, complete (if the size was announced), and
// strictly ascending. The ordering check rejects HTML error pages, other forks' formats
// and corrupted files, which the old "size % 5 == 0" test let through.
static bool validBlocklistFile(const char* path, size_t expectSize, String& why) {
  File f = LittleFS.open(path, "r");
  if (!f) { why = "missing"; return false; }
  size_t sz = f.size();
  if (!sz || sz % HASH_BYTES) { f.close(); why = "size " + String((unsigned)sz) + " not a multiple of 5"; return false; }
  if (expectSize && sz != expectSize) { f.close(); why = "truncated (" + String((unsigned)sz) + "/" + String((unsigned)expectSize) + " B)"; return false; }
  uint8_t b[HASH_BYTES * 100]; uint64_t prev = 0; bool first = true; size_t idx = 0;
  while (f.available()) {
    int n = f.read(b, sizeof(b)); if (n <= 0) break;
    for (int k = 0; k + HASH_BYTES <= n; k += HASH_BYTES, idx++) {
      uint64_t v = unpackHash(b + k);
      if (!first && v <= prev) { f.close(); why = "not a sorted blocklist (entry " + String((unsigned)idx) + ")"; return false; }
      prev = v; first = false;
    }
  }
  f.close(); return true;
}
static bool commitNewBlocklist(size_t expectSize, String& why) {   // /blocklist.new -> live
  bool ok = validBlocklistFile("/blocklist.new", expectSize, why);
  if (ok) {
    if (blocklist) blocklist.close();
    LittleFS.remove(BLOCKLIST_PATH);
    LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
  } else {
    LittleFS.remove("/blocklist.new");
    Serial.printf("[swap] rejected: %s%s\n", why.c_str(), swapKeptLive ? " (kept current list)" : "");
    if (swapKeptLive) return false;                  // live list never left; nothing to reopen
  }
  reopenBlocklist();
  return ok;
}

// ---------- OTA blocklist update (browser upload) ----------
static bool upOk = false;
static String upWhy;
static bool upAuthOk = false;
static File upFile;
static void handleUploadDone() {
  if (!upAuthOk) { web.requestAuthentication(); return; }
  web.send(upOk ? 200 : 500, "text/plain", upOk ? String("ok") : "rejected: " + upWhy);
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      upAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
      if (!upAuthOk) { Serial.println("[ota] blocklist upload: auth/CSRF check failed"); break; }
#if defined(ESP8266)
      upOk = false; beginBlocklistSwap(0);            // size unknown here: estimated from the live list
#else
      upOk = false; beginBlocklistSwap(web.clientContentLength());
#endif
      upFile = LittleFS.open("/blocklist.new", "w");
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upAuthOk && upFile) upFile.write(u.buf, u.currentSize);
      break;
    case UPLOAD_FILE_END:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      upOk = commitNewBlocklist(0, upWhy);
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      LittleFS.remove("/blocklist.new"); if (!swapKeptLive) reopenBlocklist();
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  f.close(); if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}
static bool fetchBlocklist(String url) {
  url.trim(); if (!url.length()) { updateStatus = "no url set"; return false; }
  Serial.printf("[remote] GET %s\n", url.c_str());
  WiFiClientSecure cs;
#if defined(ESP8266)
  // ESP8266 BearSSL: allowSelfSignedCerts() accepts ONLY self-signed certs, and
  // GitHub's release CDN serves a CA-signed chain -> that call would fail the
  // handshake. setInsecure() exists in this core and skips verification outright,
  // which is what the ESP32 build does (blocklist isn't secret).
  cs.setInsecure();
  cs.setBufferSizes(8192, 1024);   // trim BearSSL RAM (core default is 16384/512;
                                    // 2048 would overflow on a ~4 KB cert record)
#else
  cs.setInsecure();                // blocklist isn't secret -> skip cert pinning
#endif
  WiFiClient cl;
  HTTPClient http; http.setTimeout(20000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);  // GitHub release -> CDN redirect
  bool https = url.startsWith("https");
  if (!(https ? http.begin(cs, url) : http.begin(cl, url))) { updateStatus = "begin failed"; return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) { http.end(); updateStatus = "HTTP " + String(code); Serial.printf("[remote] %s\n", updateStatus.c_str()); return false; }
  int len = http.getSize();
  beginBlocklistSwap(len > 0 ? (size_t)len : 0);
  File f = LittleFS.open("/blocklist.new", "w");
  if (!f) { http.end(); updateStatus = "fs open failed"; if (!swapKeptLive) reopenBlocklist(); return false; }
  WiFiClient* stream = http.getStreamPtr(); uint8_t b[1024]; size_t total = 0; uint32_t idle = millis();
  while (http.connected() && (len < 0 || (int)total < len)) {
    size_t avail = stream->available();
    if (avail) { int n = stream->readBytes(b, avail > sizeof(b) ? sizeof(b) : avail); if (n > 0) { f.write(b, n); total += n; idle = millis(); } }
    else { if (millis() - idle > 15000) break; delay(2); }
  }
  f.close(); http.end();
  String why;
  bool ok = commitNewBlocklist(len > 0 ? (size_t)len : 0, why);
  updateStatus = ok ? ("ok: " + String(numHashes) + " domains")
                    : ("rejected: " + why + (swapKeptLive ? " (kept current list)" : ""));
  Serial.printf("[remote] %s\n", updateStatus.c_str());
  return ok;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static bool fwAuthOk = false;
static void handleFwUpdateDone() {
  if (!fwAuthOk) { web.requestAuthentication(); return; }
  bool ok = !Update.hasError();
  web.send(ok ? 200 : 500, "text/plain", ok ? "ok, rebooting" : "firmware update failed");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    fwAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
    if (!fwAuthOk) { Serial.println("[fw-ota] auth/CSRF check failed, rejecting flash"); return; }
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
#if defined(ESP8266)
    // The ESP8266 Updater stages the image at (end of sketch space - size) and needs a
    // real size up front: UPDATE_SIZE_UNKNOWN overflows the sector rounding to 0, which
    // would stage the image on top of the LittleFS partition. Use the free sketch
    // space instead, exactly like the core's own WebUpdate example.
    uint32_t sz = (ESP.getFreeSketchSpace() - 0x1000) & 0xFFFFF000;
    if (!Update.begin(sz)) Update.printError(Serial);
#else
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
#endif
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (!fwAuthOk) return;
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (!fwAuthOk) return;
    if (Update.end(true)) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (!fwAuthOk) return;
#if defined(ESP8266)
    Update.end(false);   // the ESP8266 Updater has no abort(): end(false) resets the
                         // updater state without staging the image
#else
    Update.abort();
#endif
    Serial.println("[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning (captive portal) ----------
// Try provisioned NVS creds first, then the compile-time secrets.h creds as a
// fallback (so the maintainer's own device + source builders keep working). If
// neither connects, fall through to the config portal.
static bool hasCreds() {
  prefs.begin("wifi", true); bool nvs = prefs.getString("ssid", "").length() > 0; prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
}
static bool connectWiFi() {
  prefs.begin("wifi", true);
  String ss = prefs.getString("ssid", "");
  String pw = prefs.getString("pass", "");
  prefs.end();
  const char* ssid = ss.length() ? ss.c_str() : WIFI_SSID;
  const char* pass = ss.length() ? pw.c_str() : WIFI_PASS;
  if (!ssid || !*ssid || strcmp(ssid, "YOUR_WIFI_SSID") == 0) return false;  // unconfigured
  Serial.printf("WiFi: connecting to \"%s\"%s\n", ssid, ss.length() ? " (provisioned)" : " (secrets.h)");
  WiFi.mode(WIFI_STA); WiFi.setSleep(false); WiFi.begin(ssid, pass);
#if defined(WIFI_TX_POWER) && !defined(ESP8266)
  WiFi.setTxPower((wifi_power_t)WIFI_TX_POWER);    // e.g. -DWIFI_TX_POWER=WIFI_POWER_8_5dBm
#endif
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 30000) { delay(250); Serial.print("."); }
  Serial.println();
#if CONFIG_IDF_TARGET_ESP32C3 && !defined(WIFI_TX_POWER)
  // Some C3 SuperMini boards have a badly matched antenna and only work at reduced TX
  // power (#50). If full power didn't connect, retry once at 8.5 dBm before giving up.
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("WiFi: retrying at 8.5 dBm (C3 SuperMini antenna quirk)");
    WiFi.disconnect(); delay(200); WiFi.begin(ssid, pass); WiFi.setTxPower(WIFI_POWER_8_5dBm);
    t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { delay(250); Serial.print("."); }
    Serial.println();
  }
#endif
  return WiFi.status() == WL_CONNECTED;
}

static void handlePortalRoot() {
  String html =
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>C3 AdBlock setup</title>"
    "<body style='font:16px system-ui,sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
    "<h2>&#128737; C3 AdBlock &mdash; WiFi setup</h2>"
    "<p style='color:#8b949e'>Pick your network and enter its password. The device restarts and joins it.</p>"
    "<form method=POST action=/wifisave>"
    // A real <select> is usable on every phone; the datalist this used to be
    // renders an affordance in several in-app browsers but no list, so picking
    // a network looked impossible. Typing the name still covers hidden APs.
    "<select name=s style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>" + portalOpts + "</select>"
    "<input name=s2 placeholder='or type the WiFi name' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<input name=p type=password placeholder='Password' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer'>Connect</button>"
    "</form></body>";
  web.send(200, "text/html", html);
}
static void handleWifiSave() {
  String ss = web.arg("s2"); ss.trim();          // typed name wins
  if (!ss.length()) ss = web.arg("s");           // ...otherwise the picked one
  String pw = web.arg("p");
  if (!ss.length()) { web.send(400, "text/plain", "missing WiFi name"); return; }
  prefs.begin("wifi", false); prefs.putString("ssid", ss); prefs.putString("pass", pw); prefs.end();
  web.send(200, "text/html", "<!doctype html><meta charset=utf-8><body style='font:16px system-ui;text-align:center;margin-top:60px'>"
                             "&#9989; Saved. Restarting and joining <b>" + htmlEscape(ss) + "</b>&hellip;<br><br>"
                             "Reconnect your phone to your normal WiFi, then find the box at <b>c3adblock.local</b>.</body>");
  delay(900); ESP.restart();
}
// Never returns — blocks in the portal loop until creds are saved (then reboots).
static void startConfigPortal() {
  // Bring the radio up before the first scan. An unconfigured device gets here
  // straight from connectWiFi() without any WiFi call, and the first scan right
  // after boot can come back empty - which left the network list with no
  // entries at all. Start the station, then retry a few times.
  WiFi.mode(WIFI_STA);
  delay(200);
  int n = 0;
  for (int attempt = 1; attempt <= 3 && n <= 0; attempt++) {
    if (attempt > 1) delay(700);
    n = WiFi.scanNetworks();
    Serial.printf("[setup] scan %d/3: %d networks\n", attempt, n);
  }
  portalOpts = "<option value=''>-- pick your network --</option>";
  for (int i = 0; i < n && i < 15; i++) {
    const String s = WiFi.SSID(i);
    portalOpts += "<option value='" + htmlEscape(s) + "'>" + htmlEscape(s) + "</option>";
  }
  uint8_t mac[6]; WiFi.macAddress(mac);
  char ap[24]; snprintf(ap, sizeof(ap), "C3-AdBlock-%02X%02X", mac[4], mac[5]);
  WiFi.mode(WIFI_AP); WiFi.softAP(ap);
#if !defined(ESP8266)
  WiFi.setTxPower(WIFI_POWER_8_5dBm);          // the phone is right next to it; also avoids the
#endif                                         // C3 SuperMini antenna quirk that hides the AP (#50)
  IPAddress apIP = WiFi.softAPIP();
  dnsPortal.start(53, "*", apIP);              // catch-all -> phones pop the captive portal
  web.on("/", handlePortalRoot);
  web.on("/wifisave", HTTP_POST, handleWifiSave);
  web.onNotFound(handlePortalRoot);            // any captive-portal probe -> the form
  web.begin();
  Serial.printf("\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
                ap, apIP.toString().c_str());
  // A configured device that merely failed to join (router rebooting, weak signal) must not
  // get stuck here: if nobody is using the portal, reboot and retry WiFi every 3 minutes.
  const bool configured = hasCreds();
  uint32_t t0 = millis();
  while (true) {
    dnsPortal.processNextRequest(); web.handleClient(); delay(2);
    if (WiFi.softAPgetStationNum() > 0) t0 = millis();          // someone is setting it up
    if (configured && millis() - t0 > 180000UL) { Serial.println("[setup] retrying WiFi"); ESP.restart(); }
  }
}

void setup() {
  Serial.begin(115200); delay(300);
  Serial.println("\n[c3-adblock] booting");
#if defined(ESP8266)
  if (!LittleFS.begin()) Serial.println("LittleFS FAILED");  // ESP8266's begin() takes no args and auto-formats
#else
  if (!LittleFS.begin(true)) Serial.println("LittleFS FAILED");
#endif
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  if (blocklist) {
    numHashes = blocklist.size() / HASH_BYTES;
    Serial.printf("blocklist: %u domains\n", numHashes);
    buildFlashIndex();
  }
  loadCustom(); loadBanned(); loadUpdateCfg(); upstreamLoad();
  Serial.printf("custom: %d, banned: %d\n", numCustom, numBanned);
  Serial.printf("[mem] free heap %u bytes\n", (unsigned)ESP.getFreeHeap());

  // Hold BOOT at power-on to wipe saved WiFi and force the setup portal.
#if defined(ESP8266)
  const int BOOT_PIN = 0;     // ESP8266 FLASH button (GPIO0)
#elif CONFIG_IDF_TARGET_ESP32C3
  const int BOOT_PIN = 9;     // C3 BOOT button
#else
  const int BOOT_PIN = 0;     // classic ESP32 BOOT button (GPIO9 is a flash pin there)
#endif
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) { delay(60);
    if (digitalRead(BOOT_PIN) == LOW) { prefs.begin("wifi", false); prefs.clear(); prefs.end();
      Serial.println("[setup] BOOT held -> cleared saved WiFi"); } }

  if (!connectWiFi()) startConfigPortal();   // portal blocks + reboots on save; returns only when connected
  Serial.printf("WiFi up: %s\n", WiFi.localIP().toString().c_str());
  upstreamApply();                              // DHCP is up now (matters for "router" mode)
  Serial.printf("upstream DNS: %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
  if (MDNS.begin("c3adblock")) { MDNS.addService("http", "tcp", 80); Serial.println("dashboard: http://c3adblock.local"); }

  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0)
    Serial.println("[WARN] secrets.h still has placeholder WEB_PASS/OTA_PASS — those are public "
                    "(they're in the repo's example file). Set real values before trusting this "
                    "device on a network you don't fully control.");

  dnsServer.begin(DNS_PORT); upstreamCli.begin(0);
#if defined(ESP8266)
  web.collectHeaders(CSRF_HEADER);       // ESP8266's collectHeaders is variadic
#else
  { const char* hdrs[] = { CSRF_HEADER }; web.collectHeaders(hdrs, 1); }
#endif  // needed for requireAuth()'s CSRF check
  web.on("/", []() { web.send_P(200, "text/html", PAGE); });
  web.on("/stats.json", handleStats);
#ifdef BENCH
  web.on("/bench.json", handleBenchJson);
  web.on("/bench/reset", handleBenchReset);
  web.on("/bench/run", handleBenchRun);
  web.on("/field.json", handleFieldJson);
  benchResetAll();
  Serial.println("[bench] BENCH build: /bench.json /bench/reset /bench/run");
#endif
  web.on("/ban", handleBan);
  web.on("/addblock", []() { if (!requireAuth()) return; addCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/unblock", []() { if (!requireAuth()) return; removeCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/pause", []() {                    // /pause?s=300  (0 or absent = indefinite)
    if (!requireAuth()) return;
    long s = web.hasArg("s") ? web.arg("s").toInt() : 0;
    blockingOn = false; resumeAt = (s > 0) ? millis() + (uint32_t)s * 1000UL : 0;
    web.send(200, "text/plain", "paused");
  });
  web.on("/resume", []() { if (!requireAuth()) return; blockingOn = true; resumeAt = 0; web.send(200, "text/plain", "resumed"); });
  web.on("/forgetwifi", []() { if (!requireAuth()) return; web.send(200, "text/plain", "cleared — rebooting into setup portal");
    prefs.begin("wifi", false); prefs.clear(); prefs.end(); delay(500); ESP.restart(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA (auth inside handleUpload)
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA (auth inside handleFwUpload)
  web.on("/fetchnow", []() { if (!requireAuth()) return; fetchBlocklist(updateUrl); web.send(200, "text/plain", updateStatus); });
  web.on("/setupdate", []() {
    if (!requireAuth()) return;
    if (web.hasArg("u")) updateUrl = web.arg("u");
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    saveUpdateCfg(); web.send(200, "text/plain", "ok");
  });
  web.on("/setdns", []() {               // /setdns?ip=x.x.x.x | ?router=1 | ?reset=1 (built-in)
    if (!requireAuth()) return;
    if (web.hasArg("reset")) upstreamMode = UP_BUILTIN;
    else if (web.hasArg("router")) upstreamMode = UP_ROUTER;
    else {
      IPAddress v;
      if (!v.fromString(web.arg("ip"))) { web.send(400, "text/plain", "not an IPv4 address"); return; }
      if (!usableResolver(v)) { web.send(400, "text/plain", "0.0.0.0 / broadcast is not a resolver"); return; }
      if (v == WiFi.localIP()) { web.send(400, "text/plain", "that is this device; pick another resolver"); return; }
      upstreamSaved = v; upstreamMode = UP_CUSTOM;
    }
    upstreamSave(); upstreamApply();
    Serial.printf("[dns] upstream -> %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
    web.send(200, "text/plain", upstreamDns.toString());
  });
  web.begin();
  ArduinoOTA.setHostname("c3adblock");   // pio run -t upload --upload-port c3adblock.local
  ArduinoOTA.setPassword(OTA_PASS);      // network OTA was unauthenticated upstream
  ArduinoOTA.begin();
  Serial.println("DNS :53 + dashboard :80 + OTA up");
}

void loop() {
  ArduinoOTA.handle();
  web.handleClient();
  bool busy = handleDns();
#ifdef BENCH
  fieldTick();   // opens a row for every hour, idle ones included
#endif
  if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) { blockingOn = true; resumeAt = 0; }
  if (updateUrl.length()) {               // periodic remote blocklist auto-update
    uint32_t now = millis();
    if (lastCheckMs == 0) lastCheckMs = now;   // skip an immediate fetch on boot
    else if (now - lastCheckMs >= updateIntervalH * 3600000UL) { lastCheckMs = now; fetchBlocklist(updateUrl); }
  }
  if (!busy) delay(1);   // sleep only when idle: full speed under load, cool when quiet
}
