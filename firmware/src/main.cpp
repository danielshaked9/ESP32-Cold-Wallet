// ESP32 wallet: the private key is created and kept on the board.
// The private key is never sent over serial. Input: one JSON transaction per line.
#include <Arduino.h>
#include <nvs_flash.h>
#include "records.h"

SET_LOOP_TASK_STACK_SIZE(16 * 1024);
const size_t MAX_LINE = 24 * 1024;

// Collects one line; returns true when it is complete
static bool readLine(String &line) {
  static bool overflow = false;
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n') {
      bool ok = !overflow;
      overflow = false;
      if (ok) return true;
      line = "";
      Serial.println("ERROR transaction too long");
    } else if (line.length() < MAX_LINE) line += c;
    else overflow = true;
  }
  return false;
}

// Each key comes from its own button presses and needs its own backup.
typedef bool (*LoadKey)(uint32_t index, uint8_t out[32]);

// Account 0 is the stored key. Others are derived from it, so one backup covers them.
static void accountKey(const uint8_t master[32], uint32_t account, uint8_t out[32]) {
  if (account == 0) { memcpy(out, master, 32); return; }
  Bytes msg = {'a', 'c', 'c', 'o', 'u', 'n', 't'};
  le(msg, account, 4);
  hmac(master, msg, out);
}

static void handleRequest(const String &line, uint32_t keys, LoadKey load, Approve approve) {
  JsonDocument doc;
  try {
    if (deserializeJson(doc, line)) throw "not valid JSON";
    if (!doc["ping"].isNull()) { Serial.println("PONG"); return; }
    if (!doc["keys"].isNull()) { printKeys(); return; }
    if (!keys) throw "no key on the device yet";
    uint32_t index = firstKey();
    if (!doc["key"].isNull()) index = slotOf(doc["key"]);
    uint32_t account = 0;
    if (!doc["account"].isNull()) {
      if (!doc["account"].is<uint32_t>() || doc["account"].as<uint32_t>() > 999) throw "account must be 0-999";
      account = doc["account"];
    }
    uint8_t master[32], k[32];
    WIPE_ON_EXIT(master);
    WIPE_ON_EXIT(k);
    if (!load(index, master)) throw "stored key unreadable";
    accountKey(master, account, k);
    if (!doc["addresses"].isNull()) {
      if (!printAddresses(k)) throw "stored key unreadable";
      Serial.println("END");
      return;
    }
    Serial.printf("signing with key %u, account %u\n", (unsigned)index + 1, (unsigned)account + 1);
    signRequest(doc, k, approve);
    Serial.print("SIGNED ");
    serializeJson(doc, Serial);
    Serial.println();
  } catch (const char *e) {
    Serial.printf("ERROR %s\n", e);
  }
}

static void statusReply() { Serial.printf("STATUS %s\n", isLocked() ? "locked" : "unlocked"); }

#ifdef SELFTEST

// TEST BUILD: public keys sha256(0x01), sha256(0x02), no button, stored only in "testnvs"
String line;

static void yes(const uint8_t[32], uint32_t) {}

static void seedTestKeys() {
  for (uint32_t i = 0; i < 2; i++) {
    uint8_t seed = i + 1, k[32];
    sha256(&seed, 1, k);
    store.putBytes(keyName(i).c_str(), k, 32);
  }
}

void setup() {
  Serial.setRxBufferSize(MAX_LINE);
  Serial.begin(115200);
  psa_crypto_init();
  vaultPartition = "testnvs";
  if (!store.begin("wallet", false, vaultPartition)) {
    Serial.println("ERROR: test storage unavailable");
    while (true) delay(1000);
  }
  vaultTidy();
  if (!keyCount()) seedTestKeys();
  balancesBegin();
  Serial.println("\nTEST BUILD ready");
}

void loop() {
  if (!readLine(line)) return;
  JsonDocument doc;
  bool ok = !deserializeJson(doc, line);
  try {
    if (ok && !doc["reset"].isNull()) {  // wipes the TEST partition only
      store.end();
      nvs_flash_erase_partition("testnvs");
      store.begin("wallet", false, "testnvs");
      seedTestKeys();
      LittleFS.remove(BALANCES_FILE);
      balances.clear();
      Serial.println("RESET");
    } else if (ok && !doc["lock"].isNull()) { lockKeys(doc["lock"]); Serial.println("LOCKED"); }
    else if (ok && !doc["unlock"].isNull()) { unlockThrottled(doc["unlock"]); Serial.println("UNLOCKED"); }
    else if (ok && !doc["status"].isNull()) statusReply();
    else if (ok && !doc["show"].isNull()) {}  // no screen in the test build, and no reply either way
    else if (isLocked() && doc["ping"].isNull() && doc["keys"].isNull()) Serial.println("ERROR device is locked");
    else if (ok && handleRecords(doc, yes, yes, yes)) {}
    else handleRequest(line, keyCount(), loadKey, [](const String &t) { Serial.println(t); });
  } catch (const char *e) {
    Serial.printf("ERROR %s\n", e);
  }
  scrubStack();
  line = "";
}

#else

#include <bootloader_random.h>
#include "screen.h"

const int BUTTON_PIN = 0;  // BOOT
const uint32_t DEBOUNCE_MS = 30, START_HOLD_MS = 2000, END_HOLD_MS = 10000;
const int MIN_PRESSES = 128;  // at ~2 bits of timing entropy each

uint8_t pool[32];
uint32_t keys = 0;  // how many keys are stored
int totalsPage = -1;  // page of the totals screen being shown, -1 = showing an address
bool pending = false;  // a new key was requested and waits for a long press
bool generating = false, down = false, handled = false;
uint32_t changedAt = 0, pressedUs = 0, lastNotice = 0;
int presses = 0;
bool approved = false;      // the last request was approved on the device
String signer;              // "Key 1, account 1" of the request being signed
uint32_t idleAt = 0;        // when to go back to the address after a message
uint32_t shownKey = 0, shownAccount = 0;
String shownCoin = "BTC";

// pool = SHA-256(pool, timing, hardware random)
void mix(uint32_t a, uint32_t b) {
  struct { uint8_t pool[32]; uint32_t a, b, cycles; uint8_t rnd[32]; } in;
  memcpy(in.pool, pool, 32);
  in.a = a;
  in.b = b;
  in.cycles = ESP.getCycleCount();
  esp_fill_random(in.rnd, 32);
  sha256((uint8_t *)&in, sizeof in, pool);
  secureWipe(&in, sizeof in);
}

struct Capture : Print {
  String text;
  size_t write(uint8_t c) override { text += (char)c; return 1; }
};

// The deposit address of one coin, derived on the device
static String addressOf(uint32_t index, uint32_t account, const String &coin) {
  uint8_t master[32], k[32];
  WIPE_ON_EXIT(master);
  WIPE_ON_EXIT(k);
  if (!loadKey(index, master)) return "";
  accountKey(master, account, k);
  return coinAddress(k, coin);
}

// One line per coin, as last reported by the app
static std::vector<String> totalLines() {
  std::vector<String> lines;
  for (JsonPair p : balances["totals"].as<JsonObject>())
    for (const String &l : screenWrap(String(p.key().c_str()) + " " + p.value().as<String>())) lines.push_back(l);
  if (lines.empty()) lines = screenWrap("nothing stored yet\n\nuse the app to load\nbalances");
  return lines;
}

void showIdle() {
  idleAt = 0;
  if (isLocked()) {
    screenShow("LOCKED", "keys are encrypted\n\nunlock with your PIN\nin the app");
    return;
  }
  if (!keys) {
    screenShow("ESP32 WALLET", "no key yet\n\nhold BOOT 2 seconds\nto start");
    return;
  }
  totalsPage = -1;
  if (!hasKey(shownKey)) { shownKey = firstKey(); shownAccount = 0; }
  String body = addressOf(shownKey, shownAccount, shownCoin);
  String amount = balanceOf(shownCoin, shownKey, shownAccount);
  if (amount.length()) body += "\nbal " + amount;
  screenShow(shownCoin + " K" + String(shownKey + 1) + " A" + String(shownAccount + 1), body);
  scrubStack();
}

// A short message that gives way to the address after a few seconds
void notice(const String &title, const String &body) {
  screenShow(title, body);
  idleAt = millis() + 4000;
}

void showWallet() {
  uint8_t k[32];
  if (!loadKey(firstKey(), k) || !printAddresses(k)) Serial.println("ERROR: stored key unreadable");
  secureWipe(k, 32);
  scrubStack();
}

void startGenerating() {
  Serial.println("starting in 3 seconds...");
  screenShow("NEW KEY", "release BOOT\n\nstarting in 3 seconds");
  delay(3000);
  bootloader_random_enable();  // hardware noise source, needed with radios off
  esp_fill_random(pool, 32);
  presses = 0;
  generating = true;
  handled = true;  // ignore the release of the start press
  down = digitalRead(BUTTON_PIN) == LOW;
  Serial.println("generating: press key to generate, hold 10 seconds to end");
  screenShow("NEW KEY", "press BOOT with an\nirregular rhythm\n\n0 of " + String(MIN_PRESSES) + " presses");
}

void finish() {
  uint8_t check[32], pub[64];
  uECC_set_rng(eccRandom);
  while (!uECC_compute_public_key(pool, pub, uECC_secp256k1())) mix(0, 0);
  bootloader_random_disable();
  // only ever write to an unused slot, so no existing key can be overwritten
  uint32_t slot = freeSlot();
  String name = keyName(slot);
  bool saved = slot < MAX_KEYS && !isLocked() && !hasSealed(slot) && !store.isKey(name.c_str()) && store.putBytes(name.c_str(), pool, 32) == 32 &&
               store.getBytes(name.c_str(), check, 32) == 32 && memcmp(pool, check, 32) == 0;
  secureWipe(pool, 32);
  secureWipe(check, 32);
  scrubStack();
  generating = false;
  if (!saved) { notice("ERROR", "could not save\nthe key"); Serial.println("ERROR: could not save the key"); return; }
  keys++;
  shownKey = slot;
  shownAccount = 0;
  notice("SAVED", "key " + String(slot + 1) + " is stored\non the device");
  if (keys > 1) {
    Serial.printf("KEY ADDED %u\n", (unsigned)slot + 1);
    return;
  }
  Serial.println("private key saved. your public addresses:");
  showWallet();
}

void cancelNewKey() {
  if (generating) bootloader_random_disable();
  secureWipe(pool, 32);
  generating = pending = false;
  handled = true;
  notice("CANCELLED", "no key was added");
  Serial.println("ERROR cancelled");
}

// Waits for a 2 second hold on BOOT. A short press cancels.
void holdToConfirm(const String &title, const String &body) {
  screenShow(title, body);
  uint32_t start = millis();
  while (digitalRead(BUTTON_PIN) == LOW) delay(10);  // a press already in progress does not count
  delay(50);
  while (millis() - start < 60000) {
    delay(10);
    if (digitalRead(BUTTON_PIN) != LOW) continue;
    uint32_t t = millis();
    while (digitalRead(BUTTON_PIN) == LOW && millis() - t < 2000) delay(10);
    if (millis() - t >= 2000) {
      screenShow("WORKING", "release BOOT");
      Serial.println("confirmed, release BOOT");
      while (digitalRead(BUTTON_PIN) == LOW) delay(10);
      down = false;
      return;
    }
    if (millis() - t > DEBOUNCE_MS) {
      notice("CANCELLED", "nothing was changed");
      throw "cancelled";
    }
  }
  notice("TIMED OUT", "nothing was changed");
  throw "timed out waiting for approval";
}

void approve(const String &summary) {
  Serial.println("---- check this transaction ----");
  Serial.println(summary);
  Serial.println("hold BOOT for 2 seconds to SIGN, short press to CANCEL");
  holdToConfirm("AWAITING SIGNATURE", "\nhold BOOT 2s to sign\n\nshort press cancels");
  approved = true;
}

// What the key being backed up, removed or restored looks like, so it can be recognised
static String keyMark(const uint8_t key[32]) {
  return coinAddress(key, "BTC");
}

static void holdForKey(const String &title, const uint8_t key[32], uint32_t slot, const char *verb) {
  String mark = keyMark(key);
  Serial.printf("key %u, BTC address %s\n", (unsigned)slot + 1, mark.c_str());
  Serial.printf("hold BOOT for 2 seconds to %s, short press to CANCEL\n", verb);
  holdToConfirm(title, "key " + String(slot + 1) + "\n" + mark + "\nhold BOOT 2s " + verb);
  screenShow("WORKING", "do not unplug");
}
static void confirmBackup(const uint8_t key[32], uint32_t slot) { holdForKey("BACK UP KEY?", key, slot, "BACK UP"); }
static void confirmRemove(const uint8_t key[32], uint32_t slot) { holdForKey("DELETE KEY?", key, slot, "DELETE"); }
static void confirmRestore(const uint8_t key[32], uint32_t slot) { holdForKey("RESTORE KEY?", key, slot, "RESTORE"); }

// Locking also needs the button, so the computer alone can never lock you out
void changeLock(const char *pin, bool lock) {
  try {
    checkPin(pin);
    if (lock) {
      if (isLocked()) throw "already locked";
      Serial.println("hold BOOT for 2 seconds to LOCK, short press to CANCEL");
      holdToConfirm("LOCK KEYS?", "\nhold BOOT 2s to lock\n\nshort press cancels");
      screenShow("LOCKING", "encrypting keys,\ndo not unplug");
      Serial.println("locking, do not unplug...");
      lockKeys(pin);
      showIdle();
      Serial.println("LOCKED");
    } else {
      screenShow("UNLOCKING", "checking PIN,\ndo not unplug");
      unlockThrottled(pin);
      showIdle();
      Serial.println("UNLOCKED");
    }
  } catch (const char *e) {
    Serial.printf("ERROR %s\n", e);
    showIdle();
  }
  scrubStack();
}

// While a new key is being made only ping and cancel are answered
void handleLine(const String &line) {
  JsonDocument doc;
  bool ok = !deserializeJson(doc, line);
  if (ok && !doc["ping"].isNull()) Serial.println("PONG");
  else if (ok && !doc["status"].isNull()) statusReply();
  else if (generating || pending) {
    if (ok && !doc["cancel"].isNull()) cancelNewKey();
    else Serial.println("ERROR busy making a new key");
  } else if (ok && !doc["cancel"].isNull()) {
    // nothing to cancel
  } else if (ok && !doc["lock"].isNull()) {
    changeLock(doc["lock"], true);
  } else if (ok && !doc["unlock"].isNull()) {
    changeLock(doc["unlock"], false);
  } else if (isLocked() && !(ok && !doc["keys"].isNull())) {
    Serial.println("ERROR device is locked");
  } else if (ok && !doc["newkey"].isNull()) {
    if (!keys) Serial.println("ERROR make the first key with a long press on the device");
    else if (keys >= MAX_KEYS) Serial.println("ERROR no more key slots");
    else {
      pending = true;
      idleAt = 0;
      screenShow("NEW KEY", "hold BOOT 2 seconds\nto start\n\nshort press cancels");
      Serial.println("new key: hold BOOT 2 seconds to start, short press to cancel");
    }
  } else if (ok && !doc["show"].isNull()) {
    // the app asks for an address to be displayed, so it can be checked against the computer
    uint32_t index = doc["key"] | 0, account = doc["account"] | 0;
    if (hasKey(index) && account <= 999) {
      shownKey = index;
      shownAccount = account;
      shownCoin = doc["show"] | "BTC";
      showIdle();
    }
  } else if (ok && (!doc["setbalances"].isNull() || !doc["getbalances"].isNull() || !doc["export"].isNull() ||
                    !doc["remove"].isNull() || !doc["restore"].isNull())) {
    bool keysChange = doc["getbalances"].isNull() && doc["setbalances"].isNull();
    try {
      handleRecords(doc, confirmBackup, confirmRemove, confirmRestore);
      keys = keyCount();
      if (!doc["remove"].isNull()) notice("REMOVED", "the key is no longer\non the device");
      else if (!doc["restore"].isNull()) notice("RESTORED", "the key is back on\nthe device");
      else if (keysChange) showIdle();
      else if (!doc["setbalances"].isNull() && totalsPage < 0 && !idleAt) showIdle();
    } catch (const char *e) {
      Serial.printf("ERROR %s\n", e);
      if (keysChange && !idleAt) showIdle();
    }
    scrubStack();
  } else {
    approved = false;
    signer = "Key " + String((doc["key"] | 0) + 1) + ", account " + String((doc["account"] | 0) + 1);
    handleRequest(line, keys, loadKey, approve);
    scrubStack();
    if (approved) notice("SIGNED", "sent back to the\ncomputer");
  }
}

String line;

void setup() {
  Serial.setRxBufferSize(MAX_LINE);
  Serial.begin(115200);
  pinMode(BUTTON_PIN, INPUT_PULLUP);
  psa_crypto_init();
  screenBegin();
  if (!store.begin("wallet", false)) {
    Serial.println("ERROR: storage unavailable");
    while (true) delay(1000);
  }
  vaultTidy();
  keys = keyCount();
  shownKey = keys ? firstKey() : 0;
  balancesBegin();
  delay(200);
  Serial.println();
  if (isLocked()) Serial.println("locked");
  else if (keys) showWallet();
  else Serial.println("long press to start generate");
  showIdle();
}

void loop() {
  if (readLine(line)) {
    handleLine(line);
    for (unsigned i = 0; i < line.length(); i++) line.setCharAt(i, ' ');
    line = "";
  }
  uint32_t now = millis();
  bool level = digitalRead(BUTTON_PIN) == LOW;

  if (level != down && now - changedAt >= DEBOUNCE_MS) {
    uint32_t us = micros();
    down = level;
    if (down) {
      pressedUs = us;
      handled = false;
    } else if (!handled) {
      if (generating) {
        mix(pressedUs, us);
        presses++;
        Serial.printf("press %d/%d%s\n", presses, MIN_PRESSES, presses >= MIN_PRESSES ? " (ready, hold 10s to end)" : "");
        screenShow("NEW KEY", String(presses) + " of " + String(MIN_PRESSES) + " presses" +
                                  (presses >= MIN_PRESSES ? "\n\nREADY: hold BOOT\n10 seconds to save" : "\n\nkeep pressing"));
      } else if (pending) {
        cancelNewKey();
      } else if (keys && !isLocked()) {
        // each press: the next coin, then the totals pages, then around again
        static const char *coins[] = {"BTC", "ETH", "SOL", "XNO", "TRX", "LTC", "DOGE",
                                      "BCH", "ZEC", "XRP", "ADA", "GRAM", "AVAX"};
        static int next = 0;
        const int count = sizeof coins / sizeof *coins;
        std::vector<String> lines = totalLines();
        if (next == count - 1 && totalsPage + 1 < (int)screenPages(lines)) {
          screenPage("TOTALS", lines, ++totalsPage);
        } else {
          next = (next + 1) % count;
          shownCoin = coins[next];
          showIdle();
        }
      }
    }
    changedAt = now;
  }

  if (down && !handled) {
    uint32_t held = now - changedAt;
    if (!generating && (!keys || pending) && held >= START_HOLD_MS) {
      pending = false;
      startGenerating();
    } else if (generating && held >= END_HOLD_MS) {
      handled = true;
      if (presses >= MIN_PRESSES) finish();
      else {
        screenShow("NEW KEY", "not enough yet\n\n" + String(MIN_PRESSES - presses) + " more presses\nneeded");
        Serial.printf("not enough yet: %d more presses needed\n", MIN_PRESSES - presses);
      }
    }
  }

  if (idleAt && now >= idleAt && !generating && !pending) showIdle();

  if (!keys && !generating && now - lastNotice > 5000) {
    if (lastNotice) Serial.println("long press to start generate");
    lastNotice = now;
  }
}

#endif
