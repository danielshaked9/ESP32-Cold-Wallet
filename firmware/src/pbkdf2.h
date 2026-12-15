// PBKDF2-HMAC-SHA256 (one 32 byte block). Same result as the textbook version, but
// the two padded-PIN blocks are hashed once and reused: 2 compressions per iteration.
#pragma once
#include <Arduino.h>
#include "wipe.h"

static inline uint32_t shaRor(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void IRAM_ATTR shaBlock(uint32_t h[8], const uint32_t block[16]) {
  static const uint32_t K[64] = {
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
  uint32_t w[16];
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
  for (int i = 0; i < 64; i++) {
    if (i < 16) w[i] = block[i];
    else {
      uint32_t x = w[(i + 1) & 15], y = w[(i + 14) & 15];
      w[i & 15] += (shaRor(x, 7) ^ shaRor(x, 18) ^ (x >> 3)) + w[(i + 9) & 15] +
                   (shaRor(y, 17) ^ shaRor(y, 19) ^ (y >> 10));
    }
    uint32_t t1 = k + (shaRor(e, 6) ^ shaRor(e, 11) ^ shaRor(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i & 15];
    uint32_t t2 = (shaRor(a, 2) ^ shaRor(a, 13) ^ shaRor(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
  secureWipe(w, sizeof w);
}

static void pbkdf2(const char *pin, const uint8_t salt[16], uint32_t iterations, uint8_t out[32]) {
  static const uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  uint32_t inner[8], outer[8], h[8], u[8], t[8], block[16];
  WIPE_ON_EXIT(inner); WIPE_ON_EXIT(outer); WIPE_ON_EXIT(h); WIPE_ON_EXIT(u); WIPE_ON_EXIT(t); WIPE_ON_EXIT(block);
  uint8_t key[64] = {0};
  WIPE_ON_EXIT(key);
  memcpy(key, pin, strnlen(pin, 64));
  auto pad = [&](uint32_t state[8], uint8_t with) {
    for (int i = 0; i < 16; i++) {
      uint32_t v = 0;
      for (int j = 0; j < 4; j++) v = v << 8 | (uint8_t)(key[4 * i + j] ^ with);
      block[i] = v;
    }
    memcpy(state, IV, sizeof IV);
    shaBlock(state, block);
  };
  pad(inner, 0x36);
  pad(outer, 0x5c);
  // the second block of a hash: message, then the 0x80 marker and the total length in bits
  auto finish = [&](const uint32_t *msg, int words, uint32_t bits) {
    memset(block, 0, sizeof block);
    memcpy(block, msg, 4 * words);
    block[words] = 0x80000000;
    block[15] = bits;
  };
  auto mac = [&](const uint32_t *msg, int words, uint32_t bytes) {
    finish(msg, words, (64 + bytes) * 8);
    memcpy(h, inner, sizeof h);
    shaBlock(h, block);
    finish(h, 8, (64 + 32) * 8);
    memcpy(u, outer, sizeof u);
    shaBlock(u, block);
  };
  uint32_t first[5];
  for (int i = 0; i < 4; i++)
    first[i] = (uint32_t)salt[4 * i] << 24 | (uint32_t)salt[4 * i + 1] << 16 | (uint32_t)salt[4 * i + 2] << 8 | salt[4 * i + 3];
  first[4] = 1;  // block number
  mac(first, 5, 20);
  memcpy(t, u, sizeof t);
  for (uint32_t i = 1; i < iterations; i++) {
    mac(u, 8, 32);
    for (int j = 0; j < 8; j++) t[j] ^= u[j];
    if (i % 2000 == 0) delay(1);
  }
  for (int i = 0; i < 32; i++) out[i] = t[i / 4] >> (24 - 8 * (i % 4));
}
