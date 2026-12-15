// Public address derivation from one secp256k1 private key
#pragma once
#include <Arduino.h>
#include <esp_random.h>
#include <psa/crypto.h>
#include <uECC.h>
#include "ed25519.h"

static void sha256(const uint8_t *in, size_t n, uint8_t out[32]) {
  size_t len;
  if (psa_hash_compute(PSA_ALG_SHA_256, in, n, out, 32, &len) != PSA_SUCCESS) {
    Serial.println("FATAL: sha256 failed");
    abort();
  }
}

static uint32_t rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

// RIPEMD-160 of a 32-byte input (the only size needed here)
static void ripemd160_32(const uint8_t in[32], uint8_t out[20]) {
  static const uint8_t r1[80] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
    3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
  static const uint8_t r2[80] = {5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
    15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
  static const uint8_t s1[80] = {11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
    11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
  static const uint8_t s2[80] = {8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
    9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};
  static const uint32_t k1[5] = {0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e};
  static const uint32_t k2[5] = {0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0};
  auto f = [](int j, uint32_t x, uint32_t y, uint32_t z) -> uint32_t {
    switch (j) {
      case 0: return x ^ y ^ z;
      case 1: return (x & y) | (~x & z);
      case 2: return (x | ~y) ^ z;
      case 3: return (x & z) | (y & ~z);
      default: return x ^ (y | ~z);
    }
  };
  uint8_t block[64] = {0};
  memcpy(block, in, 32);
  block[32] = 0x80;
  block[57] = 1;  // message length: 256 bits
  uint32_t x[16];
  memcpy(x, block, 64);
  uint32_t h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
  uint32_t A = a, B = b, C = c, D = d, E = e;
  for (int i = 0; i < 80; i++) {
    int j = i / 16;
    uint32_t t = rol(a + f(j, b, c, d) + x[r1[i]] + k1[j], s1[i]) + e;
    a = e; e = d; d = rol(c, 10); c = b; b = t;
    t = rol(A + f(4 - j, B, C, D) + x[r2[i]] + k2[j], s2[i]) + E;
    A = E; E = D; D = rol(C, 10); C = B; B = t;
  }
  uint32_t res[5] = {h[1] + c + D, h[2] + d + E, h[3] + e + A, h[4] + a + B, h[0] + b + C};
  memcpy(out, res, 20);
}

static void keccakRounds(uint64_t st[25]) {
  static const int rot[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
  static const int pi[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
  uint8_t lfsr = 1;
  for (int round = 0; round < 24; round++) {
    uint64_t bc[5], t;
    for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (int i = 0; i < 5; i++) {
      t = bc[(i + 4) % 5] ^ ((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> 63));
      for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    t = st[1];
    for (int i = 0; i < 24; i++) {
      uint64_t next = st[pi[i]];
      st[pi[i]] = (t << rot[i]) | (t >> (64 - rot[i]));
      t = next;
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; i++) bc[i] = st[j + i];
      for (int i = 0; i < 5; i++) st[j + i] ^= ~bc[(i + 1) % 5] & bc[(i + 2) % 5];
    }
    for (int j = 0; j < 7; j++) {  // round constant
      if (lfsr & 1) st[0] ^= 1ULL << ((1 << j) - 1);
      lfsr = (lfsr << 1) ^ ((lfsr & 0x80) ? 0x71 : 0);
    }
  }
}

// Keccak-256 with Ethereum padding
static void keccak256(const uint8_t *in, size_t n, uint8_t out[32]) {
  uint64_t st[25] = {0};
  uint8_t *s = (uint8_t *)st;
  for (; n >= 136; n -= 136, in += 136) {
    for (int i = 0; i < 136; i++) s[i] ^= in[i];
    keccakRounds(st);
  }
  for (size_t i = 0; i < n; i++) s[i] ^= in[i];
  s[n] ^= 0x01;
  s[135] ^= 0x80;
  keccakRounds(st);
  memcpy(out, s, 32);
}

static String base58(const uint8_t *d, int n) {
  static const char *abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  uint8_t digits[100] = {0};
  int len = 0, zeros = 0;
  while (zeros < n && d[zeros] == 0) zeros++;
  for (int i = zeros; i < n; i++) {
    int carry = d[i];
    for (int j = 0; j < len || carry; j++) {
      if (j < len) carry += digits[j] * 256;
      digits[j] = carry % 58;
      carry /= 58;
      if (j >= len) len = j + 1;
    }
  }
  String out;
  for (int i = 0; i < zeros; i++) out += '1';
  while (len) out += abc[digits[--len]];
  return out;
}

static String base58check(uint8_t version, const uint8_t h[20]) {
  uint8_t d[25], sum[32];
  d[0] = version;
  memcpy(d + 1, h, 20);
  sha256(d, 21, sum);
  sha256(sum, 32, sum);
  memcpy(d + 21, sum, 4);
  return base58(d, 25);
}

static const char *B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static int to5bit(const uint8_t *in, int n, uint8_t *out) {
  uint32_t acc = 0;
  int bits = 0, len = 0;
  for (int i = 0; i < n; i++) {
    acc = (acc << 8) | in[i];
    bits += 8;
    while (bits >= 5) out[len++] = (acc >> (bits -= 5)) & 31;
  }
  if (bits) out[len++] = (acc << (5 - bits)) & 31;
  return len;
}

// human readable part, as it enters the checksum
static int hrpExpand(const char *hrp, uint8_t *v) {
  int len = strlen(hrp);
  for (int i = 0; i < len; i++) { v[i] = hrp[i] >> 5; v[len + 1 + i] = hrp[i] & 31; }
  v[len] = 0;
  return 2 * len + 1;
}

// native segwit (bc1q..., ltc1q...)
static String bech32(const char *hrp, const uint8_t h[20]) {
  uint8_t v[56];
  int start = hrpExpand(hrp, v);
  v[start] = 0;  // witness version
  int n = start + 1 + to5bit(h, 20, v + start + 1);
  uint32_t c = 1;
  static const uint32_t g[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
  for (int i = 0; i < n + 6; i++) {
    uint8_t top = c >> 25;
    c = ((c & 0x1ffffff) << 5) ^ (i < n ? v[i] : 0);
    for (int j = 0; j < 5; j++)
      if (top >> j & 1) c ^= g[j];
  }
  c ^= 1;
  String out = String(hrp) + "1";
  for (int i = start; i < n; i++) out += B32[v[i]];
  for (int i = 0; i < 6; i++) out += B32[(c >> (5 * (5 - i))) & 31];
  return out;
}

// Bitcoin Cash CashAddr
static String cashaddr(const uint8_t h[20]) {
  const char *prefix = "bitcoincash";
  uint8_t payload[21] = {0};
  memcpy(payload + 1, h, 20);
  uint8_t v[64];
  int n = 0;
  for (const char *p = prefix; *p; p++) v[n++] = *p & 31;
  v[n++] = 0;
  int start = n;
  n += to5bit(payload, 21, v + n);
  uint64_t c = 1;
  static const uint64_t g[5] = {0x98f2bc8e61ULL, 0x79b76d99e2ULL, 0xf33e5fb3c4ULL, 0xae2eabe2a8ULL, 0x1e4f43e470ULL};
  for (int i = 0; i < n + 8; i++) {
    uint8_t top = c >> 35;
    c = ((c & 0x07ffffffffULL) << 5) ^ (i < n ? v[i] : 0);
    for (int j = 0; j < 5; j++)
      if (top >> j & 1) c ^= g[j];
  }
  c ^= 1;
  String out = String(prefix) + ":";
  for (int i = start; i < n; i++) out += B32[v[i]];
  for (int i = 0; i < 8; i++) out += B32[(c >> (5 * (7 - i))) & 31];
  return out;
}

static String ethAddress(const uint8_t a[20]) {  // EIP-55 mixed case
  char hex[41];
  for (int i = 0; i < 20; i++) sprintf(hex + 2 * i, "%02x", a[i]);
  uint8_t h[32];
  keccak256((const uint8_t *)hex, 40, h);
  for (int i = 0; i < 40; i++)
    if (hex[i] >= 'a' && ((h[i / 2] >> (i % 2 ? 0 : 4)) & 0x0f) >= 8) hex[i] -= 32;
  return String("0x") + hex;
}

// Nano address: base32 of the public key plus a 5 byte checksum
static String nanoAddress(const uint8_t pub[32]) {
  static const char *abc = "13456789abcdefghijkmnopqrstuwxyz";
  uint8_t sum[5], full[37];
  blake2b(pub, 32, sum, 5);
  memcpy(full, pub, 32);
  for (int i = 0; i < 5; i++) full[32 + i] = sum[4 - i];
  String out = "nano_";
  // 4 zero bits + 256 key bits + 40 checksum bits = 60 characters
  uint32_t acc = 0;
  int bits = 4;
  for (int i = 0; i < 37; i++) {
    acc = (acc << 8 | full[i]) & 0xffff;
    bits += 8;
    while (bits >= 5) out += abc[(acc >> (bits -= 5)) & 31];
  }
  return out;
}

// SOL, XNO, ADA and TON get their own ed25519 seeds, never the secp256k1 key itself
static void edSeed(const uint8_t priv[32], const char *coin, uint8_t seed[32]) {
  uint8_t in[36];
  memcpy(in, priv, 32);
  memcpy(in + 32, coin, 3);
  in[35] = 0xed;
  WIPE_ON_EXIT(in);
  sha256(in, sizeof in, seed);
}

static int eccRandom(uint8_t *dest, unsigned n) {
  esp_fill_random(dest, n);
  return 1;
}

// bech32 over 5 bit groups, for any payload length
static String bech32Text(const char *hrp, const uint8_t *data, int len) {
  uint8_t v[128];
  int n = hrpExpand(hrp, v);
  memcpy(v + n, data, len);
  n += len;
  uint32_t c = 1;
  static const uint32_t g[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
  for (int i = 0; i < n + 6; i++) {
    uint8_t top = c >> 25;
    c = ((c & 0x1ffffff) << 5) ^ (i < n ? v[i] : 0);
    for (int j = 0; j < 5; j++)
      if (top >> j & 1) c ^= g[j];
  }
  c ^= 1;
  String out = String(hrp) + "1";
  for (int i = 0; i < len; i++) out += B32[data[i]];
  for (int i = 0; i < 6; i++) out += B32[(c >> (5 * (5 - i))) & 31];
  return out;
}

// Zcash transparent address: two version bytes
static String zecAddress(const uint8_t h[20]) {
  uint8_t d[26], sum[32];
  d[0] = 0x1c;
  d[1] = 0xb8;
  memcpy(d + 2, h, 20);
  sha256(d, 22, sum);
  sha256(sum, 32, sum);
  memcpy(d + 22, sum, 4);
  return base58(d, 26);
}

static const char *XRP_ABC = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

static String xrpAddress(const uint8_t h[20]) {
  static const char *abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  String s = base58check(0x00, h);  // same bytes, different alphabet
  for (unsigned i = 0; i < s.length(); i++) s.setCharAt(i, XRP_ABC[strchr(abc, s[i]) - abc]);
  return s;
}

// Cardano enterprise address (payment key only, no staking), mainnet
static String adaAddress(const uint8_t pub[32]) {
  uint8_t d[29] = {0x61}, v[48];
  blake2b(pub, 32, d + 1, 28);
  return bech32Text("addr", v, to5bit(d, 29, v));
}

// ---------- TON / Gram: wallet contract v3r2 ----------
static const uint32_t TON_WALLET_ID = 698983191;
static const char *TON_CODE =
    "ff0020dd2082014c97ba218201339cbab19f71b0ed44d0d31fd31f31d70bffe304e0a4f2608308d71820d31fd31fd31ff82313bbf263ed44d0d3"
    "1fd31fd3ffd15132baf2a15144baf2a204f901541055f910f2a3f8009320d74a96d307d402fb00e8d101a4c8cb1fcb1fcbffc9ed54";
static const char *TON_CODE_HASH = "84dafa449f98a6987789ba232358072bc0f76dc4524002a5d0918b9a75d2d599";

// URL-safe base64 of tag, workchain 0, hash and CRC16
static String tonAddress(const uint8_t hash[32], bool bounce) {
  static const char *abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  uint8_t d[36] = {(uint8_t)(bounce ? 0x11 : 0x51), 0};
  memcpy(d + 2, hash, 32);
  uint16_t crc = 0;
  for (int i = 0; i < 34; i++) {
    crc ^= d[i] << 8;
    for (int j = 0; j < 8; j++) crc = crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1;
  }
  d[34] = crc >> 8;
  d[35] = crc;
  String out;
  for (int i = 0; i < 36; i += 3) {
    uint32_t v = d[i] << 16 | d[i + 1] << 8 | d[i + 2];
    for (int s = 18; s >= 0; s -= 6) out += abc[v >> s & 63];
  }
  return out;
}

static void hexBytes(const char *hex, uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    char b[3] = {hex[2 * i], hex[2 * i + 1], 0};
    out[i] = strtoul(b, nullptr, 16);
  }
}

// Hash of the StateInit cell (code, data), which is the account address
static void tonStateHash(const uint8_t pub[32], uint8_t out[32]) {
  uint8_t data[2 + 40] = {0x00, 80}, dataHash[32];  // d1, d2, seqno 0, wallet id, key
  for (int i = 0; i < 4; i++) data[6 + i] = TON_WALLET_ID >> (24 - 8 * i);
  memcpy(data + 10, pub, 32);
  sha256(data, sizeof data, dataHash);
  // 2 references, 5 bits "00110" plus padding, two depths (0), two hashes
  uint8_t state[2 + 1 + 4 + 64] = {0x02, 0x01, 0x34};
  hexBytes(TON_CODE_HASH, state + 7, 32);
  memcpy(state + 39, dataHash, 32);
  sha256(state, sizeof state, out);
}

static const char *COIN_NAMES[] = {"BTC", "LTC", "ETH", "DOGE", "BCH", "USDT-ERC20", "USDT-TRC20", "TRX",
                                   "BNB", "POL", "USDC", "UNI", "LINK", "DAI", "SHIB", "AVAX",
                                   "ZEC", "XRP", "SOL", "XNO", "ADA", "GRAM"};

// The deposit address of one coin. Empty if the key is invalid or the coin unknown.
static String coinAddress(const uint8_t priv[32], const String &coin) {
  if (coin == "SOL" || coin == "XNO" || coin == "ADA" || coin == "GRAM") {
    uint8_t seed[32], ed[32];
    WIPE_ON_EXIT(seed);
    edSeed(priv, coin == "GRAM" ? "TON" : coin.c_str(), seed);
    edPublic(coin == "XNO", seed, ed);
    if (coin == "SOL") return base58(ed, 32);
    if (coin == "XNO") return nanoAddress(ed);
    if (coin == "ADA") return adaAddress(ed);
    uint8_t hash[32];
    tonStateHash(ed, hash);
    return tonAddress(hash, false);  // non-bounceable, so a first deposit is accepted
  }
  uint8_t pub[64], comp[33], h[32], h160[20], eth[32];
  uECC_set_rng(eccRandom);
  if (!uECC_compute_public_key(priv, pub, uECC_secp256k1())) return "";
  uECC_compress(pub, comp, uECC_secp256k1());
  sha256(comp, 33, h);
  ripemd160_32(h, h160);
  keccak256(pub, 64, eth);
  if (coin == "BTC") return bech32("bc", h160);
  if (coin == "LTC") return bech32("ltc", h160);
  if (coin == "DOGE") return base58check(0x1e, h160);
  if (coin == "BCH") return cashaddr(h160);
  if (coin == "ZEC") return zecAddress(h160);
  if (coin == "XRP") return xrpAddress(h160);
  if (coin == "TRX" || coin == "USDT-TRC20") return base58check(0x41, eth + 12);
  for (const char *name : {"ETH", "USDT-ERC20", "BNB", "POL", "USDC", "UNI", "LINK", "DAI", "SHIB", "AVAX"})
    if (coin == name) return ethAddress(eth + 12);
  return "";
}

// Returns false if priv is not a valid secp256k1 key
static bool printAddresses(const uint8_t priv[32], Print &out = Serial) {
  for (const char *name : COIN_NAMES) {
    String address = coinAddress(priv, name);
    if (!address.length()) return false;
    out.printf("%-12s%s\n", name, address.c_str());
  }
  return true;
}
