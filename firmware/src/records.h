// Commands shared by the real and the test build: the key list, removing and restoring keys,
// and the balances the app asks the board to remember. Balances are public information
// reported by the computer; the board only stores and displays them.
#pragma once
#include <LittleFS.h>
#include "vault.h"

#ifdef SELFTEST
static const char *BALANCES_FILE = "/test_balances.json";
#else
static const char *BALANCES_FILE = "/balances.json";
#endif
const size_t MAX_BALANCES = 8 * 1024;

static bool filesReady = false;
static JsonDocument balances;  // {"entries": [{coin, key, account, amount}], "totals": {coin: amount}}

static void balancesBegin() {
  filesReady = LittleFS.begin(true);  // formats the data partition the first time
  if (!filesReady) { Serial.println("ERROR: balance storage unavailable"); return; }
  File f = LittleFS.open(BALANCES_FILE, "r");
  if (f && deserializeJson(balances, f)) balances.clear();
}

static void saveBalances(JsonVariant v) {
  if (!v["entries"].is<JsonArray>() || !v["totals"].is<JsonObject>() || v["entries"].size() > 100)
    throw "bad balance list";
  if (measureJson(v) > MAX_BALANCES) throw "balance list too long";
  if (!filesReady) throw "balance storage unavailable";
  File f = LittleFS.open("/balances.tmp", "w");
  if (!f || serializeJson(v, f) != measureJson(v)) throw "could not save the balances";
  f.close();
  LittleFS.remove(BALANCES_FILE);
  if (!LittleFS.rename("/balances.tmp", BALANCES_FILE)) throw "could not save the balances";
  balances.set(v);
}

// The stored amount of one address, empty if none
static String balanceOf(const String &coin, uint32_t key, uint32_t account) {
  for (JsonObject e : balances["entries"].as<JsonArray>())
    if (coin == (e["coin"] | "") && (e["key"] | 0u) == key && (e["account"] | 0u) == account) return e["amount"] | "";
  return "";
}

// "KEYS <count> <slot>,<slot>..."
static void printKeys() {
  String slots;
  for (uint32_t i = 0; i < MAX_KEYS; i++)
    if (hasKey(i)) slots += (slots.length() ? "," : "") + String(i);
  Serial.printf("KEYS %u %s\n", (unsigned)keyCount(), slots.c_str());
}

typedef void (*KeyConfirm)(const uint8_t key[32], uint32_t slot);

static uint32_t slotOf(JsonVariant v) {
  if (!v.is<uint32_t>() || !hasKey(v.as<uint32_t>())) throw "no such key";
  return v;
}

// Returns false if the request is something else. Errors are thrown.
static bool handleRecords(JsonDocument &doc, KeyConfirm confirmBackup, KeyConfirm confirmRemove, KeyConfirm confirmRestore) {
  if (!doc["setbalances"].isNull()) {
    saveBalances(doc["setbalances"]);
    Serial.println("SAVED");
  } else if (!doc["getbalances"].isNull()) {
    Serial.print("BALANCES ");
    if (balances.isNull()) Serial.print("{}");
    else serializeJson(balances, Serial);
    Serial.println();
  } else if (!doc["export"].isNull()) {
    uint32_t slot = slotOf(doc["export"]);
    const char *pin = doc["pin"];
    checkPin(pin);
    uint8_t key[32], blob[BACKUP];
    WIPE_ON_EXIT(key);
    if (!loadKey(slot, key)) throw "no such key";
    confirmBackup(key, slot);
    makeBackup(slot, pin, blob);
    Serial.println("BACKUP " + toHex(Bytes(blob, blob + BACKUP)));
  } else if (!doc["remove"].isNull()) {
    uint32_t slot = slotOf(doc["remove"]);
    Bytes blob = fromHex(doc["backup"]);
    if (blob.size() != BACKUP) throw "bad backup";
    removeKey(slot, doc["pin"], blob.data(), confirmRemove);
    Serial.printf("REMOVED %u\n", (unsigned)slot);
  } else if (!doc["restore"].isNull()) {
    Bytes blob = fromHex(doc["restore"]);
    if (blob.size() != BACKUP) throw "bad backup";
    uint32_t slot = restoreKey(doc["pin"], blob.data(), confirmRestore);
    Serial.printf("RESTORED %u\n", (unsigned)slot);
  } else return false;
  return true;
}
