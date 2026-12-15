// Zcash, XRP, Cardano and TON/Gram signing. Included by sign.h.
// In all of these the board builds the whole transaction itself from a few fields.
#pragma once

static void be(Bytes &b, uint64_t v, int n) {
  for (int i = n - 1; i >= 0; i--) b.push_back(v >> (8 * i));
}
static String amountText(uint64_t v, int places) {
  Bytes n;
  be(n, v, 8);
  while (!n.empty() && !n[0]) n.erase(n.begin());
  return decimal(n, places);
}
// base58 with a checksum, decoded to `size` bytes (version + payload)
static Bytes unbase58check(const char *s, size_t size, const char *abc) {
  need(s && strlen(s) >= 25 && strlen(s) <= 40, "bad address");
  Bytes d(size + 4, 0);
  int zeros = 0;
  for (const char *c = s; *c; c++) {
    const char *p = strchr(abc, *c);
    need(p, "bad address character");
    int carry = p - abc;
    for (int i = d.size() - 1; i >= 0; i--) { carry += d[i] * 58; d[i] = carry; carry >>= 8; }
    need(!carry, "bad address");
  }
  while (s[zeros] == abc[0]) zeros++;
  int lead = 0;
  while (lead < (int)d.size() && !d[lead]) lead++;
  need(zeros == lead, "bad address");
  Bytes body(d.begin(), d.begin() + size);
  need(!memcmp(dsha(body).data(), d.data() + size, 4), "address checksum mismatch");
  return body;
}

// ---------- Zcash: version 5 transparent transaction (ZIP-225 / ZIP-244) ----------
static const uint32_t ZEC_BRANCH = 0x77190ad9;  // NU7. A wrong value only makes the network reject it.

static Bytes b2(const char *person, const Bytes &data) {
  Bytes h(32);
  blake2b(data.data(), data.size(), h.data(), 32, (const uint8_t *)person);
  return h;
}

static void signZec(JsonDocument &doc, const uint8_t priv[32], const Bytes &pub, const Bytes &h160, Approve approve) {
  JsonArray ins = doc["inputs"], outs = doc["outputs"];
  need(ins.size() >= 1 && ins.size() <= 20, "need 1-20 inputs");
  need(outs.size() >= 1 && outs.size() <= 20, "need 1-20 outputs");
  uint32_t branch = doc["branch_id"].isNull() ? ZEC_BRANCH : (uint32_t)u64(doc["branch_id"]);
  uint32_t expiry = u64(doc["expiry_height"]);
  need(expiry > 0 && expiry < 500000000, "bad expiry_height");
  Bytes own = script25(h160), prevouts, amounts, scripts, sequences, outputs;
  std::vector<Bytes> points;
  std::vector<uint64_t> values;
  uint64_t totalIn = 0, totalOut = 0;
  for (JsonObject i : ins) {
    Bytes id = fromHex(i["txid"]);
    need(id.size() == 32, "bad txid");
    std::reverse(id.begin(), id.end());
    le(id, u64(i["vout"]), 4);
    for (auto &other : points) need(other != id, "duplicate input");
    uint64_t amount = u64(i["amount"]);
    need(!__builtin_add_overflow(totalIn, amount, &totalIn), "amount overflow");
    points.push_back(id);
    values.push_back(amount);
    add(prevouts, id);
    le(amounts, amount, 8);
    addScript(scripts, own);
    le(sequences, 0xffffffff, 4);
  }
  String summary = "Send ZEC:\n";
  for (JsonObject o : outs) {
    Bytes a = unbase58check(o["address"], 22, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz");
    need(a[0] == 0x1c && (a[1] == 0xb8 || a[1] == 0xbd), "not a transparent Zcash address (t1/t3)");
    Bytes hash(a.begin() + 2, a.end());
    Bytes script = a[1] == 0xb8 ? script25(hash) : scriptHash(hash);
    uint64_t amount = u64(o["amount"]);
    need(amount > 0, "zero amount");
    need(!__builtin_add_overflow(totalOut, amount, &totalOut), "amount overflow");
    le(outputs, amount, 8);
    addScript(outputs, script);
    summary += "  " + coins(amount) + " -> " + o["address"].as<String>() + (script == own ? "  (your own address)" : "") + "\n";
  }
  need(totalIn >= totalOut, "outputs exceed inputs");
  need(totalIn - totalOut <= 10000000, "fee above 0.1 ZEC");
  summary += "  fee " + coins(totalIn - totalOut);
  approve(summary);

  Bytes head;
  le(head, 0x80000005, 4);  // version 5, overwintered
  le(head, 0x26a7270a, 4);  // version group
  le(head, branch, 4);
  le(head, 0, 4);  // lock time
  le(head, expiry, 4);
  uint8_t person[16];
  memcpy(person, "ZcashTxHash_", 12);
  memcpy(person + 12, &branch, 4);
  Bytes headDigest = b2("ZTxIdHeadersHash", head), prevoutsD = b2("ZTxIdPrevoutHash", prevouts),
        sequencesD = b2("ZTxIdSequencHash", sequences), outputsD = b2("ZTxIdOutputsHash", outputs);
  auto total = [&](const Bytes &transparent) {
    Bytes all = headDigest;
    add(all, transparent);
    add(all, b2("ZTxIdSaplingHash", Bytes()));
    add(all, b2("ZTxIdOrchardHash", Bytes()));
    Bytes h(32);
    blake2b(all.data(), all.size(), h.data(), 32, person);
    return h;
  };

  std::vector<Bytes> sigs;
  for (size_t n = 0; n < points.size(); n++) {
    Bytes in = points[n];
    le(in, values[n], 8);
    addScript(in, own);
    le(in, 0xffffffff, 4);
    Bytes t = {0x01};  // SIGHASH_ALL
    add(t, prevoutsD);
    add(t, b2("ZTxTrAmountsHash", amounts));
    add(t, b2("ZTxTrScriptsHash", scripts));
    add(t, sequencesD);
    add(t, outputsD);
    add(t, b2("Zcash___TxInHash", in));
    Bytes s = der(ecSign(priv, total(b2("ZTxIdTranspaHash", t)).data()));
    s.push_back(0x01);
    sigs.push_back(s);
  }

  Bytes tx = head;
  varint(tx, points.size());
  for (size_t n = 0; n < points.size(); n++) {
    add(tx, points[n]);
    Bytes script;
    addScript(script, sigs[n]);
    addScript(script, pub);
    addScript(tx, script);
    le(tx, 0xffffffff, 4);
  }
  varint(tx, outs.size());
  add(tx, outputs);
  for (int i = 0; i < 3; i++) tx.push_back(0);  // no Sapling spends or outputs, no Orchard actions

  Bytes t = prevoutsD;
  add(t, sequencesD);
  add(t, outputsD);
  Bytes id = total(b2("ZTxIdTranspaHash", t));
  std::reverse(id.begin(), id.end());
  doc["signed_tx"] = toHex(tx);
  doc["txid"] = toHex(id);
}

// ---------- XRP Ledger: Payment ----------
static Bytes sha512half(const Bytes &data) {
  uint8_t h[64];
  edHash(false, data.data(), data.size(), h);
  return Bytes(h, h + 32);
}

static void signXrp(JsonDocument &doc, const uint8_t priv[32], const Bytes &pub, const Bytes &h160, Approve approve) {
  Bytes to = unbase58check(doc["to"], 21, XRP_ABC);
  need(to[0] == 0, "not an XRP address (r...)");
  to.erase(to.begin());
  need(to != h160, "recipient is your own address");
  uint64_t amount = u64(doc["amount"]), fee = u64(doc["fee"]);  // drops
  uint64_t sequence = u64(doc["sequence"]), last = u64(doc["last_ledger"]);
  need(amount > 0 && amount < 100000000000000000ULL, "bad amount");
  need(fee >= 10 && fee <= 1000000, "fee must be 10 drops to 1 XRP");
  need(sequence < 0xffffffffULL && last > 0 && last < 0xffffffffULL, "bad sequence or last_ledger");
  bool tagged = !doc["destination_tag"].isNull();
  uint64_t tag = tagged ? u64(doc["destination_tag"]) : 0;
  need(tag <= 0xffffffffULL, "bad destination_tag");
  approve("Send " + amountText(amount, 6) + " XRP -> " + doc["to"].as<String>() +
          (tagged ? "\n  destination tag " + String((uint32_t)tag) : String("\n  no destination tag")) +
          "\n  fee " + amountText(fee, 6) + " XRP");

  auto serialize = [&](const Bytes &signature) {  // fields in canonical order
    Bytes b = {0x12, 0, 0, 0x22};
    be(b, 0x80000000, 4);
    b.push_back(0x24); be(b, sequence, 4);
    if (tagged) { b.push_back(0x2e); be(b, tag, 4); }
    b.push_back(0x20); b.push_back(0x1b); be(b, last, 4);
    b.push_back(0x61); be(b, 0x4000000000000000ULL | amount, 8);
    b.push_back(0x68); be(b, 0x4000000000000000ULL | fee, 8);
    b.push_back(0x73); addScript(b, pub);
    if (!signature.empty()) { b.push_back(0x74); addScript(b, signature); }
    b.push_back(0x81); addScript(b, h160);
    b.push_back(0x83); addScript(b, to);
    return b;
  };
  Bytes message = {'S', 'T', 'X', 0};
  add(message, serialize(Bytes()));
  Bytes signedTx = serialize(der(ecSign(priv, sha512half(message).data()))), id = {'T', 'X', 'N', 0};
  add(id, signedTx);
  doc["signed_tx"] = toHex(signedTx);
  doc["txid"] = toHex(sha512half(id));
}

// ---------- Cardano: ADA only, from an enterprise address ----------
static void cbor(Bytes &b, uint8_t major, uint64_t v) {
  uint8_t m = major << 5;
  if (v < 24) b.push_back(m | v);
  else if (v <= 0xff) { b.push_back(m | 24); be(b, v, 1); }
  else if (v <= 0xffff) { b.push_back(m | 25); be(b, v, 2); }
  else if (v <= 0xffffffffULL) { b.push_back(m | 26); be(b, v, 4); }
  else { b.push_back(m | 27); be(b, v, 8); }
}
static void cborBytes(Bytes &b, const Bytes &v) {
  cbor(b, 2, v.size());
  add(b, v);
}

// Shelley payment address (addr1...) to its raw bytes
static Bytes adaBytes(const char *s) {
  need(s, "output without address");
  String a = s;
  need(a.startsWith("addr1") && a.length() >= 58 && a.length() <= 108, "need a mainnet Cardano address (addr1...)");
  Bytes v = values32(a.c_str() + 5);
  Bytes data(v.begin(), v.end() - 6);
  need(data.size() <= 100 && bech32Text("addr", data.data(), data.size()) == a, "address checksum mismatch");
  Bytes raw = from5bit(data);
  uint8_t type = raw[0] >> 4;
  need((raw[0] & 15) == 1 && type <= 7, "unsupported Cardano address type");
  if (type <= 3) need(raw.size() == 57, "bad address length");
  else if (type >= 6) need(raw.size() == 29, "bad address length");
  return raw;
}

static void signAda(JsonDocument &doc, const uint8_t priv[32], Approve approve) {
  uint8_t seed[32], pub[32], sig[64];
  WIPE_ON_EXIT(seed);
  edSeed(priv, "ADA", seed);
  edPublic(false, seed, pub);
  Bytes own = {0x61};
  own.resize(29);
  blake2b(pub, 32, own.data() + 1, 28);
  JsonArray ins = doc["inputs"], outs = doc["outputs"];
  need(ins.size() >= 1 && ins.size() <= 20, "need 1-20 inputs");
  need(outs.size() >= 1 && outs.size() <= 10, "need 1-10 outputs");
  // the network checks inputs = outputs + fee, so the fee shown here is the fee paid
  uint64_t fee = u64(doc["fee"]), ttl = u64(doc["ttl"]);
  need(fee > 0 && fee <= 5000000, "fee above 5 ADA");
  need(ttl > 0, "bad ttl");
  Bytes body = {0xa4, 0x00};
  cbor(body, 4, ins.size());
  std::vector<Bytes> seen;
  for (JsonObject i : ins) {
    Bytes id = fromHex(i["txid"]);
    need(id.size() == 32, "bad txid");
    Bytes in = {0x82};
    cborBytes(in, id);
    cbor(in, 0, u64(i["index"]));
    for (auto &other : seen) need(other != in, "duplicate input");
    seen.push_back(in);
    add(body, in);
  }
  body.push_back(0x01);
  cbor(body, 4, outs.size());
  String summary = "Send ADA:\n";
  for (JsonObject o : outs) {
    Bytes to = adaBytes(o["address"]);
    uint64_t amount = u64(o["amount"]);
    need(amount > 0, "zero amount");
    body.push_back(0x82);
    cborBytes(body, to);
    cbor(body, 0, amount);
    summary += "  " + amountText(amount, 6) + " -> " + o["address"].as<String>() + (to == own ? "  (your own address)" : "") + "\n";
  }
  body.push_back(0x02); cbor(body, 0, fee);
  body.push_back(0x03); cbor(body, 0, ttl);
  approve(summary + "  fee " + amountText(fee, 6));

  Bytes id(32);
  blake2b(body.data(), body.size(), id.data(), 32);
  edSign(false, seed, id.data(), 32, sig);
  Bytes tx = {0x84};
  add(tx, body);
  for (uint8_t v : {0xa1, 0x00, 0x81, 0x82}) tx.push_back(v);  // witnesses: one [key, signature]
  cborBytes(tx, Bytes(pub, pub + 32));
  cborBytes(tx, Bytes(sig, sig + 64));
  tx.push_back(0xf5);  // valid
  tx.push_back(0xf6);  // no metadata
  doc["signed_tx"] = toHex(tx);
  doc["txid"] = toHex(id);
}

// ---------- TON / Gram: wallet v3r2 ----------
// A cell is up to 1023 bits plus up to 4 references to other cells
struct Cell {
  Bytes data;
  int bits = 0;
  std::vector<const Cell *> refs;
  void put(int v) {
    if (bits % 8 == 0) data.push_back(0);
    if (v) data.back() |= 0x80 >> (bits % 8);
    bits++;
  }
  void num(uint64_t v, int n) {
    for (int i = n - 1; i >= 0; i--) put(i < 64 ? (v >> i) & 1 : 0);
  }
  void bytes(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) num(p[i], 8);
  }
  void coins(uint64_t v) {
    int n = 0;
    while (n < 8 && v >> (8 * n)) n++;
    num(n, 4);
    num(v, 8 * n);
  }
  // d1, d2 and the data with its completion bit
  Bytes head() const {
    Bytes b = {(uint8_t)refs.size(), (uint8_t)(bits / 8 + (bits + 7) / 8)};
    add(b, data);
    if (bits % 8) b.back() |= 0x80 >> (bits % 8);
    return b;
  }
  int depth() const {
    int d = 0;
    for (const Cell *r : refs) d = max(d, r->depth() + 1);
    return d;
  }
  Bytes hash() const {
    Bytes b = head();
    for (const Cell *r : refs) be(b, r->depth(), 2);
    for (const Cell *r : refs) add(b, r->hash());
    Bytes h(32);
    sha256(b.data(), b.size(), h.data());
    return h;
  }
};

// Standard serialisation of a tree of cells, parents before children
static Bytes boc(const Cell &root) {
  std::vector<const Cell *> order = {&root};
  for (size_t i = 0; i < order.size(); i++)
    for (const Cell *r : order[i]->refs) order.push_back(r);
  Bytes cells;
  size_t next = 1;
  for (const Cell *c : order) {
    add(cells, c->head());
    for (size_t i = 0; i < c->refs.size(); i++) cells.push_back(next++);
  }
  Bytes out = {0xb5, 0xee, 0x9c, 0x72, 0x01, 0x02, (uint8_t)order.size(), 1, 0};
  be(out, cells.size(), 2);
  out.push_back(0);  // root index
  add(out, cells);
  return out;
}

// Accepts the user friendly form (EQ.../UQ...)
static Bytes tonParse(const char *s, bool &bounce) {
  need(s && strlen(s) == 48, "bad TON address (48 characters, EQ... or UQ...)");
  Bytes out;
  uint32_t acc = 0;
  int bits = 0;
  for (const char *c = s; *c; c++) {
    int v = isupper(*c) ? *c - 'A' : islower(*c) ? *c - 'a' + 26 : isdigit(*c) ? *c - '0' + 52
            : *c == '-' || *c == '+' ? 62 : *c == '_' || *c == '/' ? 63 : -1;
    need(v >= 0, "bad TON address character");
    acc = (acc << 6 | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) out.push_back(acc >> (bits -= 8));
  }
  need((out[0] == 0x11 || out[0] == 0x51) && out[1] == 0, "only mainnet basechain addresses are supported");
  bounce = out[0] == 0x11;
  Bytes hash(out.begin() + 2, out.begin() + 34);
  String again = tonAddress(hash.data(), bounce), given = s;
  given.replace('+', '-');
  given.replace('/', '_');
  need(again == given, "address checksum mismatch");
  return hash;
}

static void signTon(JsonDocument &doc, const uint8_t priv[32], Approve approve) {
  uint8_t seed[32], pub[32], sig[64], self[32];
  WIPE_ON_EXIT(seed);
  edSeed(priv, "TON", seed);
  edPublic(false, seed, pub);
  tonStateHash(pub, self);
  bool bounce;
  Bytes to = tonParse(doc["to"], bounce);
  bool all = doc["all"] | false;
  uint64_t amount = all ? 0 : u64(doc["amount"]);  // nanograms
  uint64_t seqno = u64(doc["seqno"]), until = u64(doc["valid_until"]);
  need(all || amount > 0, "zero amount");
  need(seqno < 0xffffffffULL && until > 0 && until <= 0xffffffffULL, "bad seqno or valid_until");
  String memo = doc["memo"] | "";
  need(memo.length() <= 100, "memo too long");
  approve("Send " + (all ? String("the ENTIRE balance of") : amountText(amount, 9)) + " GRAM -> " + doc["to"].as<String>() +
          (memo.length() ? "\n  memo " + memo : String("\n  no memo")) + "\n  network fee about 0.01 GRAM");

  Cell comment, message;
  message.num(0, 1);  // internal message
  message.num(1, 1);  // no hypercube routing
  message.put(bounce);
  message.put(0);      // not bounced
  message.num(0, 2);  // source filled in by the contract
  message.num(4, 3);  // standard address, no anycast
  message.num(0, 8);  // workchain
  message.bytes(to.data(), 32);
  message.coins(amount);
  message.num(0, 1 + 4 + 4);  // no other currencies, fees filled in by the network
  message.num(0, 64 + 32);    // time
  message.put(0);              // no state init
  if (memo.length()) {
    comment.num(0, 32);
    comment.bytes((const uint8_t *)memo.c_str(), memo.length());
    message.put(1);
    message.refs.push_back(&comment);
  } else message.put(0);

  Cell body;
  body.num(TON_WALLET_ID, 32);
  body.num(until, 32);
  body.num(seqno, 32);
  body.num(all ? 128 + 2 : 3, 8);  // send mode: fees paid separately, or everything
  body.refs.push_back(&message);
  Bytes hash = body.hash();
  edSign(false, seed, hash.data(), 32, sig);

  Cell signedBody;
  signedBody.bytes(sig, 64);
  for (int i = 0; i < body.bits; i++) signedBody.put(body.data[i / 8] & (0x80 >> (i % 8)));
  signedBody.refs = body.refs;

  Cell code, data, state, external;
  code.data.resize(strlen(TON_CODE) / 2);
  hexBytes(TON_CODE, code.data.data(), code.data.size());
  code.bits = 8 * code.data.size();
  data.num(0, 32);
  data.num(TON_WALLET_ID, 32);
  data.bytes(pub, 32);
  state.num(0b00110, 5);
  state.refs = {&code, &data};
  external.num(0b10, 2);  // external inbound message
  external.num(0, 2);     // no source
  external.num(4, 3);
  external.num(0, 8);
  external.bytes(self, 32);
  external.coins(0);
  if (seqno == 0) {  // the first transfer also deploys the wallet contract
    external.num(0b11, 2);
    external.refs.push_back(&state);
  } else external.put(0);
  external.put(1);
  external.refs.push_back(&signedBody);
  doc["signed_tx"] = base64(boc(external));
  doc["txid"] = toHex(external.hash());
}
