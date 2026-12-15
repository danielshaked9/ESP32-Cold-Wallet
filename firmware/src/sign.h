// Transaction parsing and signing. Every error is thrown as a message and nothing gets signed.
#pragma once
#include <ArduinoJson.h>
#include <uECC_vli.h>
#include <vector>
#include "addresses.h"

typedef std::vector<uint8_t, WipeAlloc<uint8_t>> Bytes;  // wiped when freed
typedef void (*Approve)(const String &summary);  // throws if the user says no

static void need(bool ok, const char *msg) {
  if (!ok) throw msg;
}

// ---------- byte helpers ----------
static void add(Bytes &b, const uint8_t *p, size_t n) { b.insert(b.end(), p, p + n); }
static void add(Bytes &b, const Bytes &x) { b.insert(b.end(), x.begin(), x.end()); }
static void le(Bytes &b, uint64_t v, int n) {
  for (int i = 0; i < n; i++) b.push_back(v >> (8 * i));
}
static void varint(Bytes &b, uint64_t v) {
  if (v < 0xfd) b.push_back(v);
  else if (v <= 0xffff) { b.push_back(0xfd); le(b, v, 2); }
  else { b.push_back(0xfe); le(b, v, 4); }
}
static void addScript(Bytes &b, const Bytes &s) { varint(b, s.size()); add(b, s); }
static Bytes dsha(const Bytes &b) {
  Bytes h(32);
  sha256(b.data(), b.size(), h.data());
  sha256(h.data(), 32, h.data());
  return h;
}
static String toHex(const Bytes &b) {
  String s;
  s.reserve(b.size() * 2);
  for (uint8_t c : b) { char t[3]; sprintf(t, "%02x", c); s += t; }
  return s;
}
static int nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  c |= 32;
  return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}
static Bytes fromHex(const char *s) {
  need(s, "missing hex field");
  if (s[0] == '0' && s[1] == 'x') s += 2;
  size_t n = strlen(s);
  need(n % 2 == 0, "bad hex");
  Bytes b(n / 2);
  for (size_t i = 0; i < n / 2; i++) {
    int h = nibble(s[2 * i]), l = nibble(s[2 * i + 1]);
    need(h >= 0 && l >= 0, "bad hex");
    b[i] = h << 4 | l;
  }
  return b;
}

// ---------- big unsigned numbers (big-endian, no leading zeros) ----------
static void mulAdd(Bytes &n, uint32_t m, uint32_t a) {
  uint64_t carry = a;
  for (int i = n.size() - 1; i >= 0; i--) {
    carry += (uint64_t)n[i] * m;
    n[i] = carry;
    carry >>= 8;
  }
  while (carry) { n.insert(n.begin(), (uint8_t)carry); carry >>= 8; }
}
static Bytes number(JsonVariant v) {
  Bytes n;
  if (v.is<const char *>()) {
    const char *s = v.as<const char *>();
    need(*s && strlen(s) <= 77, "bad number");
    for (; *s; s++) { need(isDigit(*s), "numbers must be decimal integers"); mulAdd(n, 10, *s - '0'); }
  } else {
    need(v.is<uint64_t>(), "missing or bad number");
    uint64_t x = v.as<uint64_t>();
    for (; x; x >>= 8) n.insert(n.begin(), (uint8_t)x);
  }
  need(n.size() <= 32, "number too big");
  return n;
}
static uint64_t u64(JsonVariant v) {
  Bytes n = number(v);
  need(n.size() <= 8, "number too big");
  uint64_t x = 0;
  for (uint8_t c : n) x = x << 8 | c;
  return x;
}
static String decimal(Bytes n, int places) {  // for showing amounts
  String s;
  while (!n.empty()) {
    int r = 0;
    for (auto &c : n) { int cur = r * 256 + c; c = cur / 10; r = cur % 10; }
    s = String(r) + s;
    while (!n.empty() && n[0] == 0) n.erase(n.begin());
  }
  while ((int)s.length() <= places) s = "0" + s;
  String out = s.substring(0, s.length() - places) + "." + s.substring(s.length() - places);
  while (out.endsWith("0")) out.remove(out.length() - 1);
  if (out.endsWith(".")) out.remove(out.length() - 1);
  return out;
}
static String coins(uint64_t v) {
  Bytes n;
  for (; v; v >>= 8) n.insert(n.begin(), (uint8_t)v);
  return decimal(n, 8);
}

// ---------- ECDSA with RFC 6979 nonces and low S ----------
static void hmac(const uint8_t key[32], const Bytes &msg, uint8_t out[32]) {
  Bytes in(64, 0x36), outer(64, 0x5c);
  for (int i = 0; i < 32; i++) { in[i] ^= key[i]; outer[i] ^= key[i]; }
  add(in, msg);
  uint8_t h[32];
  WIPE_ON_EXIT(h);
  sha256(in.data(), in.size(), h);
  add(outer, h, 32);
  sha256(outer.data(), outer.size(), out);
}

struct Sig { uint8_t r[32], s[32], recid; };

static Sig ecSign(const uint8_t priv[32], const uint8_t hash[32]) {
  uECC_Curve curve = uECC_secp256k1();
  const uECC_word_t *n = uECC_curve_n(curve);
  uECC_word_t d[8], z[8], k[8], r[8], s[8], inv[8], t[8];
  uECC_vli_bytesToNative(d, priv, 32);
  uECC_vli_bytesToNative(z, hash, 32);
  if (uECC_vli_cmp(z, n, 8) >= 0) uECC_vli_sub(z, z, n, 8);
  uint8_t zb[32], V[32], K[32] = {0}, R[64], kb[32];
  uECC_vli_nativeToBytes(zb, 32, z);
  memset(V, 1, 32);
  WIPE_ON_EXIT(d); WIPE_ON_EXIT(k); WIPE_ON_EXIT(t); WIPE_ON_EXIT(inv);
  WIPE_ON_EXIT(kb); WIPE_ON_EXIT(V); WIPE_ON_EXIT(K);
  auto update = [&](int sep, bool withKey) {
    Bytes m(V, V + 32);
    m.push_back(sep);
    if (withKey) { add(m, priv, 32); add(m, zb, 32); }
    hmac(K, m, K);
    hmac(K, Bytes(V, V + 32), V);
  };
  update(0, true);
  update(1, true);
  for (;;) {
    hmac(K, Bytes(V, V + 32), V);
    memcpy(kb, V, 32);
    uECC_vli_bytesToNative(k, kb, 32);
    if (!uECC_vli_isZero(k, 8) && uECC_vli_cmp(k, n, 8) < 0 && uECC_compute_public_key(kb, R, curve)) {
      uECC_vli_bytesToNative(r, R, 32);
      bool over = uECC_vli_cmp(r, n, 8) >= 0;
      if (over) uECC_vli_sub(r, r, n, 8);
      uECC_vli_modMult(t, r, d, n, 8);
      uECC_vli_modAdd(t, t, z, n, 8);
      uECC_vli_modInv(inv, k, n, 8);
      uECC_vli_modMult(s, inv, t, n, 8);
      if (!uECC_vli_isZero(r, 8) && !uECC_vli_isZero(s, 8)) {
        Sig sig;
        sig.recid = (R[63] & 1) | (over ? 2 : 0);
        uECC_vli_sub(t, n, s, 8);  // n - s
        if (uECC_vli_cmp(t, s, 8) < 0) { memcpy(s, t, sizeof s); sig.recid ^= 1; }
        uECC_vli_nativeToBytes(sig.r, 32, r);
        uECC_vli_nativeToBytes(sig.s, 32, s);
        return sig;
      }
    }
    update(0, false);
  }
}

static Bytes der(const Sig &sig) {
  Bytes body;
  for (const uint8_t *p : {sig.r, sig.s}) {
    int i = 0;
    while (i < 31 && !p[i]) i++;
    bool pad = p[i] & 0x80;
    body.push_back(2);
    body.push_back(32 - i + pad);
    if (pad) body.push_back(0);
    add(body, p + i, 32 - i);
  }
  Bytes out = {0x30, (uint8_t)body.size()};
  add(out, body);
  return out;
}

// ---------- address decoding (to build output scripts) ----------
static Bytes unbase58(const char *s) {  // returns version byte + 20 bytes
  static const char *abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  need(strlen(s) >= 26 && strlen(s) <= 36, "bad address");
  uint8_t d[25] = {0};
  for (; *s; s++) {
    const char *p = strchr(abc, *s);
    need(p, "bad address character");
    int carry = p - abc;
    for (int i = 24; i >= 0; i--) { carry += d[i] * 58; d[i] = carry; carry >>= 8; }
    need(!carry, "bad address");
  }
  Bytes body(d, d + 21);
  need(!memcmp(dsha(body).data(), d + 21, 4), "address checksum mismatch");
  return body;
}

static Bytes from5bit(const Bytes &in) {
  Bytes out;
  uint32_t acc = 0;
  int bits = 0;
  for (uint8_t v : in) {
    acc = (acc << 5 | v) & 0xfff;
    bits += 5;
    if (bits >= 8) out.push_back(acc >> (bits -= 8));
  }
  need(bits < 5 && !(acc & ((1 << bits) - 1)), "bad address padding");
  return out;
}

static Bytes values32(const char *s) {
  Bytes v;
  for (; *s; s++) {
    const char *p = strchr(B32, tolower(*s));
    need(p, "bad address character");
    v.push_back(p - B32);
  }
  return v;
}

static Bytes script25(const Bytes &h) {  // pay to public key hash
  Bytes s = {0x76, 0xa9, 0x14};
  add(s, h.data() + h.size() - 20, 20);
  s.push_back(0x88);
  s.push_back(0xac);
  return s;
}
static Bytes scriptHash(const Bytes &h) {  // pay to script hash
  Bytes s = {0xa9, 0x14};
  add(s, h.data() + h.size() - 20, 20);
  s.push_back(0x87);
  return s;
}

static Bytes outputScript(const String &coin, const char *addr) {
  need(addr, "output without address");
  String a = addr, low = a;
  low.toLowerCase();
  bool ltc = coin == "LTC";
  if ((coin == "BTC" && low.startsWith("bc1")) || (ltc && low.startsWith("ltc1"))) {
    String up = a;
    up.toUpperCase();
    need(a == low || a == up, "mixed case address");
    Bytes v = values32(low.c_str() + (ltc ? 4 : 3));
    need(v.size() >= 8 && v.size() <= 71, "bad address length");
    static const uint32_t g[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint8_t head[16];
    int headLen = hrpExpand(ltc ? "ltc" : "bc", head);
    Bytes all(head, head + headLen);
    add(all, v);
    uint32_t c = 1;
    for (uint8_t x : all) {
      uint8_t top = c >> 25;
      c = ((c & 0x1ffffff) << 5) ^ x;
      for (int j = 0; j < 5; j++)
        if (top >> j & 1) c ^= g[j];
    }
    int ver = v[0];
    need(ver <= 1 && c == (ver ? 0x2bc830a3 : 1), "address checksum mismatch");
    Bytes prog = from5bit(Bytes(v.begin() + 1, v.end() - 6));
    need(ver ? prog.size() == 32 : prog.size() == 20 || prog.size() == 32, "unsupported address");
    Bytes s = {(uint8_t)(ver ? 0x51 : 0), (uint8_t)prog.size()};
    add(s, prog);
    return s;
  }
  if (coin == "BCH") {
    String up = a;
    up.toUpperCase();
    need(a == low || a == up, "mixed case address");
    if (low.startsWith("bitcoincash:")) low = low.substring(12);
    Bytes v = values32(low.c_str());
    need(v.size() == 42, "BCH needs a CashAddr (q... or p...) address");
    static const uint64_t g[5] = {0x98f2bc8e61ULL, 0x79b76d99e2ULL, 0xf33e5fb3c4ULL, 0xae2eabe2a8ULL, 0x1e4f43e470ULL};
    Bytes all;
    for (const char *p = "bitcoincash"; *p; p++) all.push_back(*p & 31);
    all.push_back(0);
    add(all, v);
    uint64_t c = 1;
    for (uint8_t x : all) {
      uint8_t top = c >> 35;
      c = ((c & 0x07ffffffffULL) << 5) ^ x;
      for (int j = 0; j < 5; j++)
        if (top >> j & 1) c ^= g[j];
    }
    need(c == 1, "address checksum mismatch");
    Bytes p = from5bit(Bytes(v.begin(), v.end() - 8));
    need(p.size() == 21 && (p[0] == 0 || p[0] == 8), "unsupported address");
    return p[0] ? scriptHash(p) : script25(p);
  }
  Bytes p = unbase58(addr);
  uint8_t pkh = coin == "DOGE" ? 0x1e : ltc ? 0x30 : 0x00, sh = coin == "DOGE" ? 0x16 : ltc ? 0x32 : 0x05;
  need(p[0] == pkh || p[0] == sh, "address belongs to another coin");
  return p[0] == pkh ? script25(p) : scriptHash(p);
}

// ---------- BTC, BCH, DOGE ----------
// DOGE signatures do not commit to input amounts, so they are read from the previous transaction
static uint64_t prevAmount(const Bytes &tx, const Bytes &txid, uint32_t vout) {
  need(dsha(tx) == txid, "prev_tx does not match txid");
  size_t p = 4;
  auto take = [&](size_t n) {
    need(n <= tx.size() - p, "bad prev_tx");
    size_t at = p;
    p += n;
    return at;
  };
  auto read = [&](int n) {
    size_t at = take(n);
    uint64_t v = 0;
    for (int i = n - 1; i >= 0; i--) v = v << 8 | tx[at + i];
    return v;
  };
  auto count = [&]() {
    uint64_t v = read(1);
    return v < 0xfd ? v : read(v == 0xfd ? 2 : v == 0xfe ? 4 : 8);
  };
  need(tx.size() > 10, "bad prev_tx");
  for (uint64_t i = count(); i; i--) {
    take(36);
    take(count());
    take(4);
  }
  uint64_t outs = count();
  need(vout < outs, "vout not in prev_tx");
  for (uint64_t i = 0;; i++) {
    uint64_t amount = read(8);
    take(count());
    if (i == vout) return amount;
  }
}

static void signUtxo(JsonDocument &doc, const String &coin, const uint8_t priv[32], const Bytes &pub,
                     const Bytes &h160, Approve approve) {
  struct In { Bytes outpoint; uint64_t amount; };
  JsonArray ins = doc["inputs"], outs = doc["outputs"];
  need(ins.size() >= 1 && ins.size() <= 20, "need 1-20 inputs");
  need(outs.size() >= 1 && outs.size() <= 20, "need 1-20 outputs");
  bool btc = coin == "BTC" || coin == "LTC", bch = coin == "BCH", doge = coin == "DOGE";
  Bytes own = script25(h160), ownOut = own;
  if (btc) { ownOut = {0, 20}; add(ownOut, h160); }

  std::vector<In> inputs;
  uint64_t totalIn = 0, totalOut = 0;
  for (JsonObject i : ins) {
    Bytes id = fromHex(i["txid"]);
    need(id.size() == 32, "bad txid");
    std::reverse(id.begin(), id.end());
    uint32_t vout = u64(i["vout"]);
    uint64_t amount = doge ? prevAmount(fromHex(i["prev_tx"]), id, vout) : u64(i["amount"]);
    need(!__builtin_add_overflow(totalIn, amount, &totalIn), "amount overflow");
    le(id, vout, 4);
    for (auto &other : inputs) need(other.outpoint != id, "duplicate input");
    inputs.push_back({id, amount});
  }
  Bytes outputs;
  String summary = "Send " + coin + ":\n";
  for (JsonObject o : outs) {
    Bytes script = outputScript(coin, o["address"]);
    uint64_t amount = u64(o["amount"]);
    need(amount > 0, "zero amount");
    need(!__builtin_add_overflow(totalOut, amount, &totalOut), "amount overflow");
    le(outputs, amount, 8);
    addScript(outputs, script);
    summary += "  " + coins(amount) + " -> " + o["address"].as<String>() +
               (script == ownOut ? "  (your own address)" : "") + "\n";
  }
  need(totalIn >= totalOut, "outputs exceed inputs");
  summary += "  fee " + coins(totalIn - totalOut);
  approve(summary);

  uint32_t version = doge ? 1 : 2, sequence = 0xfffffffd;
  if (!btc) sequence = 0xffffffff;
  uint8_t hashType = bch ? 0x41 : 0x01;
  Bytes prevouts, sequences;
  for (auto &i : inputs) { add(prevouts, i.outpoint); le(sequences, sequence, 4); }

  std::vector<Bytes> sigs;
  for (size_t n = 0; n < inputs.size(); n++) {
    Bytes pre;
    le(pre, version, 4);
    if (doge) {  // original Bitcoin signature hash
      varint(pre, inputs.size());
      for (size_t m = 0; m < inputs.size(); m++) {
        add(pre, inputs[m].outpoint);
        addScript(pre, m == n ? own : Bytes());
        le(pre, sequence, 4);
      }
      varint(pre, outs.size());
      add(pre, outputs);
    } else {  // BIP-143
      add(pre, dsha(prevouts));
      add(pre, dsha(sequences));
      add(pre, inputs[n].outpoint);
      addScript(pre, own);
      le(pre, inputs[n].amount, 8);
      le(pre, sequence, 4);
      add(pre, dsha(outputs));
    }
    le(pre, 0, 4);  // locktime
    le(pre, hashType, 4);
    Sig sig = ecSign(priv, dsha(pre).data());
    Bytes s = der(sig);
    s.push_back(hashType);
    sigs.push_back(s);
  }

  auto build = [&](bool witness) {
    Bytes tx;
    le(tx, version, 4);
    if (witness) { tx.push_back(0); tx.push_back(1); }
    varint(tx, inputs.size());
    for (size_t n = 0; n < inputs.size(); n++) {
      add(tx, inputs[n].outpoint);
      Bytes script;
      if (!btc) { addScript(script, sigs[n]); addScript(script, pub); }
      addScript(tx, script);
      le(tx, sequence, 4);
    }
    varint(tx, outs.size());
    add(tx, outputs);
    if (witness)
      for (auto &s : sigs) { tx.push_back(2); addScript(tx, s); addScript(tx, pub); }
    le(tx, 0, 4);
    return tx;
  };
  Bytes id = dsha(build(false));
  std::reverse(id.begin(), id.end());
  doc["signed_tx"] = toHex(build(btc));
  doc["txid"] = toHex(id);
}

// ---------- Ethereum ----------
static void rlpLength(Bytes &b, size_t n, uint8_t base) {
  if (n < 56) { b.push_back(base + n); return; }
  Bytes l;
  for (; n; n >>= 8) l.insert(l.begin(), (uint8_t)n);
  b.push_back(base + 55 + l.size());
  add(b, l);
}
static void rlp(Bytes &b, const Bytes &v) {
  if (!(v.size() == 1 && v[0] < 0x80)) rlpLength(b, v.size(), 0x80);
  add(b, v);
}
static Bytes trimmed(const uint8_t *p) {
  int i = 0;
  while (i < 32 && !p[i]) i++;
  return Bytes(p + i, p + 32);
}
static Bytes ethAddr(const char *s) {
  Bytes a = fromHex(s);
  need(a.size() == 20, "bad Ethereum address");
  String given = s;
  if (given.startsWith("0x")) given = given.substring(2);
  String lower = given, upper = given;
  lower.toLowerCase();
  upper.toUpperCase();
  if (given != lower && given != upper) need(ethAddress(a.data()).substring(2) == given, "address checksum mismatch");
  return a;
}

struct Token { const char *coin, *symbol, *contract; int decimals; };
static const Token TOKENS[] = {  // Ethereum mainnet only
    {"USDT-ERC20", "USDT", "dac17f958d2ee523a2206206994597c13d831ec7", 6},
    {"USDC", "USDC", "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6},
    {"UNI", "UNI", "1f9840a85d5af5bf1d1762f925bdaddc4201f984", 18},
    {"LINK", "LINK", "514910771af9ca656af840dff83e8264ecf986ca", 18},
    {"DAI", "DAI", "6b175474e89094c44da98b954eedeac495271d0f", 18},
    {"SHIB", "SHIB", "95ad61b0a150d79219dcf64e1e6cc01f0b64c4ce", 18},
};
static const Token *findToken(const String &coin) {
  for (const Token &t : TOKENS)
    if (coin == t.coin) return &t;
  return nullptr;
}

static void signEth(JsonDocument &doc, const String &coin, const uint8_t priv[32], Approve approve) {
  const Token *token = findToken(coin);
  String native = coin == "BNB" ? "BNB" : coin == "POL" ? "POL" : coin == "AVAX" ? "AVAX" : "ETH";
  bool dynamic = !doc["maxFeePerGas"].isNull();
  uint64_t chain = u64(doc["chainId"]);
  need(chain > 0 && chain < 0x7fffffff, "bad chainId");
  need(coin != "BNB" || chain == 56, "BNB needs chainId 56");
  need(coin != "POL" || chain == 137, "POL needs chainId 137");
  need(coin != "AVAX" || chain == 43114, "AVAX needs chainId 43114");
  need(coin != "ETH" || (chain != 56 && chain != 137 && chain != 43114), "that chainId belongs to another coin");
  need(doc["data"].isNull(), "custom contract data is not supported");
  Bytes nonce = number(doc["nonce"]), gas = number(doc["gas"]);
  Bytes price = number(doc[dynamic ? "maxFeePerGas" : "gasPrice"]), tip;
  if (dynamic) tip = number(doc["maxPriorityFeePerGas"]);
  Bytes to = ethAddr(doc["to"]), value, data;
  String summary;
  if (token) {
    need(chain == 1, "tokens are Ethereum mainnet only (chainId 1)");
    Bytes amount = number(doc["amount"]);
    need(!amount.empty(), "zero amount");
    data = {0xa9, 0x05, 0x9c, 0xbb};  // transfer(address,uint256)
    data.resize(16, 0);
    add(data, to);
    data.resize(68 - amount.size(), 0);
    add(data, amount);
    summary = "Send " + decimal(amount, token->decimals) + " " + token->symbol + " -> " + ethAddress(to.data());
    to = fromHex(token->contract);
  } else {
    need(doc["amount"].isNull(), "use 'value' (in wei)");
    value = number(doc["value"]);
    summary = "Send " + decimal(value, 18) + " " + native + " -> " + ethAddress(to.data());
  }
  Bytes fee = price;
  uint64_t gasLimit = u64(doc["gas"]);
  need(gasLimit >= 21000 && gasLimit <= 10000000, "gas out of range");
  mulAdd(fee, gasLimit, 0);
  summary += "\n  chainId " + String((uint32_t)chain) + ", max fee " + decimal(fee, 18) + " " + native;
  approve(summary);

  Bytes chainB = number(doc["chainId"]), fields;
  if (dynamic) { rlp(fields, chainB); rlp(fields, nonce); rlp(fields, tip); }
  else rlp(fields, nonce);
  rlp(fields, price);
  rlp(fields, gas);
  rlp(fields, to);
  rlp(fields, value);
  rlp(fields, data);
  if (dynamic) fields.push_back(0xc0);  // empty access list

  auto wrap = [&](const Bytes &body) {
    Bytes out;
    if (dynamic) out.push_back(2);
    rlpLength(out, body.size(), 0xc0);
    add(out, body);
    return out;
  };
  Bytes unsignedBody = fields;
  if (!dynamic) { rlp(unsignedBody, chainB); rlp(unsignedBody, Bytes()); rlp(unsignedBody, Bytes()); }
  Bytes message = wrap(unsignedBody);
  uint8_t hash[32];
  keccak256(message.data(), message.size(), hash);
  Sig sig = ecSign(priv, hash);
  uint64_t v = dynamic ? sig.recid : chain * 2 + 35 + sig.recid;
  Bytes vb;
  for (; v; v >>= 8) vb.insert(vb.begin(), (uint8_t)v);
  rlp(fields, vb);
  rlp(fields, trimmed(sig.r));
  rlp(fields, trimmed(sig.s));
  Bytes raw = wrap(fields);
  keccak256(raw.data(), raw.size(), hash);
  doc["signed_tx"] = "0x" + toHex(raw);
  doc["txid"] = "0x" + toHex(Bytes(hash, hash + 32));
}

// ---------- Tron (USDT-TRC20) ----------
// Strict protobuf reader: unknown or repeated fields are rejected, so nothing hidden gets signed
struct Field { bool set = false; uint64_t num = 0; Bytes bytes; };

static std::vector<Field> proto(const Bytes &b, std::initializer_list<int> allowed) {
  std::vector<Field> f(20);
  size_t p = 0;
  auto varintAt = [&]() {
    uint64_t v = 0;
    for (int shift = 0;; shift += 7) {
      need(p < b.size() && shift < 64, "bad raw_data_hex");
      v |= (uint64_t)(b[p] & 0x7f) << shift;
      if (!(b[p++] & 0x80)) return v;
    }
  };
  while (p < b.size()) {
    uint64_t tag = varintAt();
    int id = tag >> 3, type = tag & 7;
    bool ok = false;
    for (int a : allowed) ok |= a == id;
    need(ok && (type == 0 || type == 2) && !f[id].set, "unexpected field in Tron transaction");
    f[id].set = true;
    f[id].num = varintAt();
    if (type == 2) {
      need(f[id].num <= b.size() - p, "bad raw_data_hex");
      f[id].bytes.assign(b.begin() + p, b.begin() + p + f[id].num);
      p += f[id].num;
    }
  }
  return f;
}

static void signTron(JsonDocument &doc, const String &coin, const uint8_t priv[32], const Bytes &ethOwn, Approve approve) {
  Bytes raw = fromHex(doc["raw_data_hex"]);
  auto tx = proto(raw, {1, 4, 8, 11, 14, 18});
  auto contract = proto(tx[11].bytes, {1, 2});
  auto any = proto(contract[2].bytes, {1, 2});
  String type;
  for (uint8_t c : any[1].bytes) type += (char)c;
  Bytes owner = {0x41};
  add(owner, ethOwn);
  need(tx[18].num <= 1000000000ULL, "fee_limit above 1000 TRX");

  if (coin == "TRX") {
    need(contract[1].num == 1 && type == "type.googleapis.com/protocol.TransferContract", "not a TRX transfer");
    auto call = proto(any[2].bytes, {1, 2, 3});
    need(call[1].bytes == owner, "transaction is not from your address");
    need(call[2].bytes.size() == 21 && call[2].bytes[0] == 0x41, "bad recipient");
    need(call[3].num > 0 && call[3].num < (1ULL << 62), "bad amount");
    Bytes amount;
    for (uint64_t v = call[3].num; v; v >>= 8) amount.insert(amount.begin(), (uint8_t)v);
    approve("Send " + decimal(amount, 6) + " TRX -> " + base58check(0x41, call[2].bytes.data() + 1));
  } else {
    need(contract[1].num == 31 && type == "type.googleapis.com/protocol.TriggerSmartContract", "not a smart contract call");
    auto call = proto(any[2].bytes, {1, 2, 3, 4});
    need(call[1].bytes == owner, "transaction is not from your address");
    need(call[2].bytes == fromHex("41a614f803b6fd780986a42c78ec9c7f77e6ded13c"), "contract is not USDT");
    need(call[3].num == 0, "transaction also sends TRX");
    Bytes d = call[4].bytes;
    need(d.size() == 68 && d[0] == 0xa9 && d[1] == 0x05 && d[2] == 0x9c && d[3] == 0xbb, "not a USDT transfer");
    Bytes amount(d.begin() + 36, d.end());
    while (!amount.empty() && !amount[0]) amount.erase(amount.begin());
    need(!amount.empty(), "zero amount");
    approve("Send " + decimal(amount, 6) + " USDT (Tron) -> " + base58check(0x41, d.data() + 16) +
            "\n  fee limit " + String((uint32_t)(tx[18].num / 1000000)) + " TRX");
  }

  uint8_t hash[32];
  sha256(raw.data(), raw.size(), hash);
  Sig sig = ecSign(priv, hash);
  Bytes s(sig.r, sig.r + 32);
  add(s, sig.s, 32);
  s.push_back(sig.recid);
  doc["txID"] = toHex(Bytes(hash, hash + 32));
  doc["signature"].to<JsonArray>().add(toHex(s));
}

// ---------- Solana ----------
static Bytes unbase58_32(const char *s) {
  static const char *abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  need(s && strlen(s) >= 32 && strlen(s) <= 44, "bad SOL address or hash");
  Bytes d(32, 0);
  for (const char *c = s; *c; c++) {
    const char *p = strchr(abc, *c);
    need(p, "bad base58 character");
    int carry = p - abc;
    for (int i = 31; i >= 0; i--) { carry += d[i] * 58; d[i] = carry; carry >>= 8; }
    need(!carry, "bad SOL address or hash");
  }
  need(base58(d.data(), 32) == s, "bad SOL address or hash");
  return d;
}

static String base64(const Bytes &b) {
  static const char *abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String out;
  for (size_t i = 0; i < b.size(); i += 3) {
    uint32_t v = b[i] << 16;
    if (i + 1 < b.size()) v |= b[i + 1] << 8;
    if (i + 2 < b.size()) v |= b[i + 2];
    out += abc[v >> 18 & 63];
    out += abc[v >> 12 & 63];
    out += i + 1 < b.size() ? abc[v >> 6 & 63] : '=';
    out += i + 2 < b.size() ? abc[v & 63] : '=';
  }
  return out;
}

// The board builds the whole message itself, so it can only ever be a plain transfer
static void signSol(JsonDocument &doc, const uint8_t priv[32], Approve approve) {
  uint8_t seed[32], pub[32], sig[64];
  WIPE_ON_EXIT(seed);
  edSeed(priv, "SOL", seed);
  edPublic(false, seed, pub);
  Bytes from(pub, pub + 32), to = unbase58_32(doc["to"]), hash = unbase58_32(doc["recent_blockhash"]);
  Bytes system(32, 0), budget = unbase58_32("ComputeBudget111111111111111111111111111111");
  need(to != from && to != system && to != budget, "bad recipient");
  uint64_t amount = u64(doc["amount"]);
  uint64_t price = doc["priority_fee"].isNull() ? 0 : u64(doc["priority_fee"]);  // micro-lamports per unit
  need(amount > 0, "zero amount");
  need(price <= 100000000ULL, "priority fee too high");
  const uint32_t units = 1000;
  uint64_t fee = 5000 + (price * units + 999999) / 1000000;
  Bytes a, f;
  for (uint64_t v = amount; v; v >>= 8) a.insert(a.begin(), (uint8_t)v);
  for (uint64_t v = fee; v; v >>= 8) f.insert(f.begin(), (uint8_t)v);
  approve("Send " + decimal(a, 9) + " SOL -> " + doc["to"].as<String>() + "\n  fee " + decimal(f, 9) + " SOL");

  Bytes msg = {1, 0, (uint8_t)(price ? 2 : 1), (uint8_t)(price ? 4 : 3)};
  add(msg, from);
  add(msg, to);
  add(msg, system);
  if (price) add(msg, budget);
  add(msg, hash);
  msg.push_back(price ? 3 : 1);  // instruction count
  if (price) {
    msg.push_back(3); msg.push_back(0); msg.push_back(5); msg.push_back(2); le(msg, units, 4);  // unit limit
    msg.push_back(3); msg.push_back(0); msg.push_back(9); msg.push_back(3); le(msg, price, 8);  // unit price
  }
  for (uint8_t v : {2, 2, 0, 1, 12}) msg.push_back(v);  // system program, accounts from/to, 12 data bytes
  le(msg, 2, 4);                                        // Transfer
  le(msg, amount, 8);
  edSign(false, seed, msg.data(), msg.size(), sig);
  Bytes tx = {1};
  add(tx, sig, 64);
  add(tx, msg);
  doc["signed_tx"] = base64(tx);
  doc["txid"] = base58(sig, 64);
}

// ---------- Nano ----------
static Bytes nanoKey(const char *s) {
  need(s, "missing Nano address");
  String a = s;
  if (a.startsWith("xrb_")) a = "nano_" + a.substring(4);
  need(a.length() == 65 && a.startsWith("nano_"), "bad Nano address");
  static const char *abc = "13456789abcdefghijkmnopqrstuwxyz";
  uint32_t acc = 0;
  int bits = -4;
  Bytes out;
  for (int i = 5; i < 57; i++) {
    const char *p = strchr(abc, a[i]);
    need(p, "bad Nano address");
    acc = (acc << 5 | (p - abc)) & 0xffff;
    bits += 5;
    if (bits >= 8) out.push_back(acc >> (bits -= 8));
  }
  need(out.size() == 32 && nanoAddress(out.data()) == a, "address checksum mismatch");
  return out;
}

struct NanoBlock { Bytes previous, representative, balance, link; };

static Bytes wide(JsonVariant v) {  // 128 bit balance, fixed width
  Bytes n = number(v);
  need(n.size() <= 16, "balance too big");
  n.insert(n.begin(), 16 - n.size(), 0);
  return n;
}

static NanoBlock nanoBlock(JsonVariant v) {
  NanoBlock b = {fromHex(v["previous"]), nanoKey(v["representative"]), wide(v["balance"]), fromHex(v["link"])};
  need(b.previous.size() == 32 && b.link.size() == 32, "previous and link must be 32 bytes");
  return b;
}

static Bytes nanoHash(const Bytes &account, const NanoBlock &b) {
  Bytes in(31, 0);
  in.push_back(6);  // state block
  add(in, account);
  add(in, b.previous);
  add(in, b.representative);
  add(in, b.balance);
  add(in, b.link);
  Bytes h(32);
  blake2b(in.data(), in.size(), h.data(), 32);
  return h;
}

static void signNano(JsonDocument &doc, const uint8_t priv[32], Approve approve) {
  uint8_t seed[32], pub[32], sig[64];
  WIPE_ON_EXIT(seed);
  edSeed(priv, "XNO", seed);
  edPublic(true, seed, pub);
  Bytes account(pub, pub + 32);
  NanoBlock block = nanoBlock(doc["block"]);
  Bytes old(16, 0), oldRep = block.representative;
  if (block.previous != Bytes(32, 0)) {
    // the previous block proves the old balance, which fixes the amount being sent
    NanoBlock prev = nanoBlock(doc["previous_block"]);
    need(nanoHash(account, prev) == block.previous, "previous_block does not match previous");
    old = prev.balance;
    oldRep = prev.representative;
  }
  need(old != block.balance, "balance does not change");
  bool receive = block.balance > old;  // equal width big-endian numbers
  const Bytes &hi = receive ? block.balance : old, &lo = receive ? old : block.balance;
  Bytes diff(16);
  int borrow = 0;
  for (int i = 15; i >= 0; i--) {
    int d = hi[i] - lo[i] - borrow;
    borrow = d < 0;
    diff[i] = d;
  }
  while (!diff.empty() && !diff[0]) diff.erase(diff.begin());
  Bytes left = block.balance;
  while (!left.empty() && !left[0]) left.erase(left.begin());
  String summary = String(receive ? "Receive " : "Send ") + decimal(diff, 30) + " XNO";
  if (!receive) summary += " -> " + nanoAddress(block.link.data());
  summary += "\n  balance after " + decimal(left, 30) + " XNO";
  if (block.representative != oldRep || block.previous == Bytes(32, 0))
    summary += "\n  representative " + nanoAddress(block.representative.data());
  approve(summary);

  Bytes hash = nanoHash(account, block);
  edSign(true, seed, hash.data(), 32, sig);
  doc["hash"] = toHex(hash);
  doc["signature"] = toHex(Bytes(sig, sig + 64));
}

#include "coins.h"

static void signRequest(JsonDocument &doc, const uint8_t priv[32], Approve approve) {
  String coin = doc["coin"] | "";
  uint8_t p[64], comp[33], h[32];
  need(uECC_compute_public_key(priv, p, uECC_secp256k1()), "bad key");
  uECC_compress(p, comp, uECC_secp256k1());
  Bytes pub(comp, comp + 33), h160(20);
  sha256(comp, 33, h);
  ripemd160_32(h, h160.data());
  keccak256(p, 64, h);
  Bytes eth(h + 12, h + 32);
  if (coin == "BTC" || coin == "LTC" || coin == "BCH" || coin == "DOGE") signUtxo(doc, coin, priv, pub, h160, approve);
  else if (coin == "ETH" || coin == "BNB" || coin == "POL" || coin == "AVAX" || findToken(coin)) signEth(doc, coin, priv, approve);
  else if (coin == "TRX" || coin == "USDT-TRC20") signTron(doc, coin, priv, eth, approve);
  else if (coin == "SOL") signSol(doc, priv, approve);
  else if (coin == "XNO") signNano(doc, priv, approve);
  else if (coin == "ZEC") signZec(doc, priv, pub, h160, approve);
  else if (coin == "XRP") signXrp(doc, priv, pub, h160, approve);
  else if (coin == "ADA") signAda(doc, priv, approve);
  else if (coin == "GRAM") signTon(doc, priv, approve);
  else throw "unknown coin";
}
