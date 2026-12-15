// Ed25519 (after TweetNaCl, public domain) with a selectable hash:
// SHA-512 for Solana, BLAKE2b-512 for Nano.
#pragma once
#include <Arduino.h>
#include <psa/crypto.h>
#include "wipe.h"

// ---------- BLAKE2b (unkeyed, optional 16 byte personalisation) ----------
static uint64_t rotr64(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static void blake2b(const uint8_t *in, size_t len, uint8_t *out, size_t outlen, const uint8_t *person = nullptr) {
  static const uint64_t iv[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                                 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
  static const uint8_t sig[10][16] = {
      {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15}, {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
      {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4}, {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
      {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13}, {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
      {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11}, {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
      {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5}, {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}};
  uint64_t h[8];
  WIPE_ON_EXIT(h);
  memcpy(h, iv, sizeof h);
  h[0] ^= 0x01010000 ^ outlen;
  if (person) {
    uint64_t w[2];
    memcpy(w, person, 16);
    h[6] ^= w[0];
    h[7] ^= w[1];
  }
  size_t done = 0;
  bool last = false;
  while (!last) {
    uint8_t block[128] = {0};
    size_t n = len - done > 128 ? 128 : len - done;
    memcpy(block, in + done, n);
    done += n;
    last = done == len;
    uint64_t m[16], v[16];
    WIPE_ON_EXIT(block); WIPE_ON_EXIT(m); WIPE_ON_EXIT(v);
    memcpy(m, block, 128);
    for (int i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = iv[i]; }
    v[12] ^= done;
    if (last) v[14] = ~v[14];
    auto G = [&](int a, int b, int c, int d, uint64_t x, uint64_t y) {
      v[a] += v[b] + x; v[d] = rotr64(v[d] ^ v[a], 32); v[c] += v[d]; v[b] = rotr64(v[b] ^ v[c], 24);
      v[a] += v[b] + y; v[d] = rotr64(v[d] ^ v[a], 16); v[c] += v[d]; v[b] = rotr64(v[b] ^ v[c], 63);
    };
    for (int r = 0; r < 12; r++) {
      const uint8_t *s = sig[r % 10];
      G(0, 4, 8, 12, m[s[0]], m[s[1]]);    G(1, 5, 9, 13, m[s[2]], m[s[3]]);
      G(2, 6, 10, 14, m[s[4]], m[s[5]]);   G(3, 7, 11, 15, m[s[6]], m[s[7]]);
      G(0, 5, 10, 15, m[s[8]], m[s[9]]);   G(1, 6, 11, 12, m[s[10]], m[s[11]]);
      G(2, 7, 8, 13, m[s[12]], m[s[13]]);  G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }
  memcpy(out, h, outlen);
}

// ---------- curve arithmetic ----------
namespace ed {
typedef int64_t gf[16];
static const gf D2 = {0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406};
static const gf BX = {0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169};
static const gf BY = {0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666};

static void set(gf r, const gf a) { for (int i = 0; i < 16; i++) r[i] = a[i]; }
static void car(gf o) {
  for (int i = 0; i < 16; i++) {
    o[i] += (1LL << 16);
    int64_t c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= c << 16;
  }
}
static void sel(gf p, gf q, int b) {
  int64_t c = ~(int64_t)(b - 1);
  for (int i = 0; i < 16; i++) { int64_t t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
static void pack25519(uint8_t *o, const gf n) {
  gf m, t;
  set(t, n);
  car(t); car(t); car(t);
  for (int j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (int i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    int b = (m[15] >> 16) & 1;
    m[14] &= 0xffff;
    sel(t, m, 1 - b);
  }
  for (int i = 0; i < 16; i++) { o[2 * i] = t[i] & 0xff; o[2 * i + 1] = t[i] >> 8; }
}
static void A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }
static void M(gf o, const gf a, const gf b) {
  int64_t t[31] = {0};
  for (int i = 0; i < 16; i++)
    for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
  for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
  for (int i = 0; i < 16; i++) o[i] = t[i];
  car(o); car(o);
}
static void inv(gf o, const gf i) {
  gf c;
  set(c, i);
  for (int a = 253; a >= 0; a--) {
    M(c, c, c);
    if (a != 2 && a != 4) M(c, c, i);
  }
  set(o, c);
}
static void add(gf p[4], gf q[4]) {
  gf a, b, c, d, t, e, f, g, h;
  Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t);
  A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t);
  M(c, p[3], q[3]); M(c, c, D2);
  M(d, p[2], q[2]); A(d, d, d);
  Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a);
  M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h);
}
// r = s * base point, packed
static void scalarBase(uint8_t r[32], const uint8_t s[32]) {
  gf p[4] = {}, q[4] = {};
  WIPE_ON_EXIT(p); WIPE_ON_EXIT(q);
  p[1][0] = p[2][0] = 1;
  set(q[0], BX); set(q[1], BY);
  q[2][0] = 1;
  M(q[3], BX, BY);
  for (int i = 255; i >= 0; i--) {
    int b = (s[i / 8] >> (i & 7)) & 1;
    for (int k = 0; k < 4; k++) sel(p[k], q[k], b);
    add(q, p);
    add(p, p);
    for (int k = 0; k < 4; k++) sel(p[k], q[k], b);
  }
  gf tx, ty, zi;
  uint8_t x[32];
  inv(zi, p[2]);
  M(tx, p[0], zi);
  M(ty, p[1], zi);
  pack25519(r, ty);
  pack25519(x, tx);
  r[31] ^= (x[0] & 1) << 7;
}
// reduce a 512 bit number modulo the group order
static void modL(uint8_t r[32], int64_t x[64]) {
  static const int64_t L[32] = {0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
                                0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10};
  int64_t carry;
  for (int i = 63; i >= 32; i--) {
    carry = 0;
    int j;
    for (j = i - 32; j < i - 12; j++) {
      x[j] += carry - 16 * x[i] * L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry << 8;
    }
    x[j] += carry;
    x[i] = 0;
  }
  carry = 0;
  for (int j = 0; j < 32; j++) {
    x[j] += carry - (x[31] >> 4) * L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (int j = 0; j < 32; j++) x[j] -= carry * L[j];
  for (int i = 0; i < 32; i++) {
    x[i + 1] += x[i] >> 8;
    r[i] = x[i] & 255;
  }
}
}  // namespace ed

static void edHash(bool nano, const uint8_t *in, size_t n, uint8_t out[64]) {
  if (nano) { blake2b(in, n, out, 64); return; }
  size_t len;
  if (psa_hash_compute(PSA_ALG_SHA_512, in, n, out, 64, &len) != PSA_SUCCESS) {
    Serial.println("FATAL: sha512 failed");
    abort();
  }
}

static void edExpand(bool nano, const uint8_t seed[32], uint8_t d[64]) {
  edHash(nano, seed, 32, d);
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;
}

static void edPublic(bool nano, const uint8_t seed[32], uint8_t pub[32]) {
  uint8_t d[64];
  WIPE_ON_EXIT(d);
  edExpand(nano, seed, d);
  ed::scalarBase(pub, d);
}

// message up to 512 bytes
static void edSign(bool nano, const uint8_t seed[32], const uint8_t *msg, size_t n, uint8_t sig[64]) {
  if (n > 512) throw "message too long";
  uint8_t d[64], pub[32], r[64], h[64], buf[64 + 512], rr[32], hr[32];
  WIPE_ON_EXIT(d); WIPE_ON_EXIT(r); WIPE_ON_EXIT(rr); WIPE_ON_EXIT(buf);
  edExpand(nano, seed, d);
  ed::scalarBase(pub, d);
  memcpy(buf, d + 32, 32);
  memcpy(buf + 32, msg, n);
  edHash(nano, buf, 32 + n, r);
  int64_t x[64];
  WIPE_ON_EXIT(x);
  for (int i = 0; i < 64; i++) x[i] = r[i];
  ed::modL(rr, x);
  ed::scalarBase(sig, rr);
  memcpy(buf, sig, 32);
  memcpy(buf + 32, pub, 32);
  memcpy(buf + 64, msg, n);
  edHash(nano, buf, 64 + n, h);
  for (int i = 0; i < 64; i++) x[i] = h[i];
  ed::modL(hr, x);
  memset(x, 0, sizeof x);
  for (int i = 0; i < 32; i++) x[i] = rr[i];
  for (int i = 0; i < 32; i++)
    for (int j = 0; j < 32; j++) x[i + j] += (int64_t)hr[i] * d[j];
  ed::modL(sig + 32, x);
}
