// Key storage, and encrypting the stored keys under a PIN ("locked mode").
// Slot i is "k"/"k<i>" in the clear, or "e<i>" encrypted. A key is only removed
// after its other form has been written and read back correctly.
#pragma once
#include <Preferences.h>
#include <bootloader_random.h>
#include <esp_partition.h>
#include "sign.h"
#include "pbkdf2.h"

const uint32_t MAX_KEYS = 20;
const uint32_t PIN_ITERATIONS = 50000;
const size_t SEALED = 16 + 32 + 32;  // salt, ciphertext, tag

static Preferences store;
static const char *vaultPartition = "nvs";

static String keyName(uint32_t i) { return i ? "k" + String(i) : String("k"); }
static String sealName(uint32_t i) { return "e" + String(i); }
static bool hasPlain(uint32_t i) { return store.isKey(keyName(i).c_str()); }
static bool hasSealed(uint32_t i) { return store.isKey(sealName(i).c_str()); }

// A key keeps its slot number for good, so removing one can leave a gap
static bool hasKey(uint32_t i) { return i < MAX_KEYS && (hasPlain(i) || hasSealed(i)); }

static uint32_t keyCount() {
  uint32_t n = 0;
  for (uint32_t i = 0; i < MAX_KEYS; i++) n += hasKey(i);
  return n;
}

// MAX_KEYS when there is none
static uint32_t firstKey() {
  uint32_t i = 0;
  while (i < MAX_KEYS && !hasKey(i)) i++;
  return i;
}
static uint32_t freeSlot() {
  uint32_t i = 0;
  while (i < MAX_KEYS && hasKey(i)) i++;
  return i;
}

static bool isLocked() {
  for (uint32_t i = 0; i < MAX_KEYS; i++)
    if (hasSealed(i) && !hasPlain(i)) return true;
  return false;
}

static bool loadKey(uint32_t index, uint8_t out[32]) {
  return !isLocked() && store.getBytes(keyName(index).c_str(), out, 32) == 32;
}

// NVS only marks deleted entries, the bytes stay in flash. Overwrite them with zeros.
static void scrubErased() {
  const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, vaultPartition);
  if (!p) throw "storage partition not found";
  for (size_t page = 0; page < p->size; page += 4096) {
    uint32_t state;
    uint8_t map[32], entry[32];
    esp_partition_read(p, page, &state, 4);
    esp_partition_read(p, page + 32, map, 32);
    if (state == 0xFFFFFFFF) continue;  // page never used
    for (int e = 0; e < 126; e++) {
      if ((map[e / 4] >> (2 * (e % 4))) & 3) continue;  // 0 means deleted
      size_t at = page + 64 + 32 * e;
      esp_partition_read(p, at, entry, 32);
      bool clear = true;
      for (uint8_t b : entry) clear &= b == 0;
      secureWipe(entry, 32);
      if (!clear && esp_partition_write(p, at, entry, 32) != ESP_OK) throw "could not erase old data";
    }
  }
}

// True if these 32 bytes are still anywhere in the storage partition
static bool foundInFlash(const uint8_t key[32]) {
  const esp_partition_t *p = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, vaultPartition);
  uint8_t buf[512 + 32];
  WIPE_ON_EXIT(buf);
  for (size_t at = 0; p && at < p->size; at += 512) {
    size_t n = p->size - at < sizeof buf ? p->size - at : sizeof buf;
    esp_partition_read(p, at, buf, n);
    for (size_t i = 0; i + 32 <= n; i++)
      if (!memcmp(buf + i, key, 32)) return true;
  }
  return false;
}

static void slotHmac(const uint8_t dk[32], const char *label, uint32_t slot, const uint8_t *data, size_t n, uint8_t out[32]) {
  Bytes msg(label, label + strlen(label));
  msg.push_back(slot);
  add(msg, data, n);
  hmac(dk, msg, out);
}

// sealed = salt | key xor pad | tag. The salt is new for every lock, so pads never repeat.
static void seal(const uint8_t dk[32], const uint8_t salt[16], uint32_t slot, const uint8_t key[32], uint8_t sealed[SEALED]) {
  uint8_t pad[32];
  WIPE_ON_EXIT(pad);
  memcpy(sealed, salt, 16);
  slotHmac(dk, "enc", slot, salt, 16, pad);
  for (int i = 0; i < 32; i++) sealed[16 + i] = key[i] ^ pad[i];
  slotHmac(dk, "mac", slot, sealed, 48, sealed + 48);
}

static bool unseal(const uint8_t dk[32], uint32_t slot, const uint8_t sealed[SEALED], uint8_t key[32]) {
  uint8_t pad[32], tag[32];
  WIPE_ON_EXIT(pad);
  slotHmac(dk, "mac", slot, sealed, 48, tag);
  uint8_t diff = 0;
  for (int i = 0; i < 32; i++) diff |= tag[i] ^ sealed[48 + i];
  if (diff) return false;
  slotHmac(dk, "enc", slot, sealed, 16, pad);
  for (int i = 0; i < 32; i++) key[i] = sealed[16 + i] ^ pad[i];
  return true;
}

static void checkPin(const char *pin) {
  size_t n = pin ? strlen(pin) : 0;
  if (n < 6 || n > 10) throw "the PIN must be 6 to 10 digits";
  for (size_t i = 0; i < n; i++)
    if (!isDigit(pin[i])) throw "the PIN must be 6 to 10 digits";
}

static void lockKeys(const char *pin) {
  checkPin(pin);
  if (isLocked()) throw "already locked";
  if (!keyCount()) throw "no key to lock";
  uint8_t salt[16], dk[32], keys[MAX_KEYS][32], sealed[SEALED], check[SEALED], back[32];
  WIPE_ON_EXIT(dk);
  WIPE_ON_EXIT(keys);
  WIPE_ON_EXIT(back);
  bool used[MAX_KEYS] = {false};
  esp_fill_random(salt, 16);
  pbkdf2(pin, salt, PIN_ITERATIONS, dk);
  // 1. write every encrypted copy and prove it decrypts, while the originals still exist
  for (uint32_t i = 0; i < MAX_KEYS; i++) {
    if (!hasPlain(i)) continue;
    used[i] = true;
    if (store.getBytes(keyName(i).c_str(), keys[i], 32) != 32) throw "stored key unreadable";
    seal(dk, salt, i, keys[i], sealed);
    if (store.putBytes(sealName(i).c_str(), sealed, SEALED) != SEALED ||
        store.getBytes(sealName(i).c_str(), check, SEALED) != SEALED || !unseal(dk, i, check, back) ||
        memcmp(back, keys[i], 32))
      throw "could not write the encrypted key, nothing was removed";
  }
  // 2. only now remove the originals, including the bytes left behind
  for (uint32_t i = 0; i < MAX_KEYS; i++)
    if (used[i] && !store.remove(keyName(i).c_str())) throw "could not remove a key, unlock and try again";
  scrubErased();
  for (uint32_t i = 0; i < MAX_KEYS; i++)
    if (used[i] && foundInFlash(keys[i])) throw "locked, but an unencrypted copy is still in flash";
}

static void unlockKeys(const char *pin) {
  checkPin(pin);
  if (!isLocked()) throw "not locked";
  uint8_t sealed[SEALED], salt[16], dk[32], keys[MAX_KEYS][32], back[32];
  bool need[MAX_KEYS] = {false};
  WIPE_ON_EXIT(dk);
  WIPE_ON_EXIT(keys);
  WIPE_ON_EXIT(back);
  bool derived = false;
  // 1. check the PIN against every encrypted key before writing anything
  for (uint32_t i = 0; i < MAX_KEYS; i++) {
    if (hasPlain(i) || !hasSealed(i)) continue;
    if (store.getBytes(sealName(i).c_str(), sealed, SEALED) != SEALED) throw "encrypted key unreadable";
    if (!derived || memcmp(salt, sealed, 16)) {
      memcpy(salt, sealed, 16);
      pbkdf2(pin, salt, PIN_ITERATIONS, dk);
      derived = true;
    }
    if (!unseal(dk, i, sealed, keys[i])) throw "wrong PIN";
    need[i] = true;
  }
  // 2. restore, verify, then drop the encrypted copies
  for (uint32_t i = 0; i < MAX_KEYS; i++) {
    if (!need[i]) continue;
    if (store.putBytes(keyName(i).c_str(), keys[i], 32) != 32 ||
        store.getBytes(keyName(i).c_str(), back, 32) != 32 || memcmp(back, keys[i], 32))
      throw "could not restore a key, it is still stored encrypted";
  }
  for (uint32_t i = 0; i < MAX_KEYS; i++)
    if (hasSealed(i)) store.remove(sealName(i).c_str());
  scrubErased();
}

// Wrong PINs make the next attempt wait longer. The count survives a restart.
static uint32_t pinWaitMs(const char *counter) {
  uint32_t fails = store.getUInt(counter, 0);
  if (fails < 3) return 0;
  uint32_t s = 5u << (fails - 3 < 10 ? fails - 3 : 10);
  return 1000 * (s < 3600 ? s : 3600);
}

static void unlockThrottled(const char *pin) {
  static uint32_t lastTry = 0;  // 0 = not since restart, so the wait also applies after one
  checkPin(pin);
  if (!isLocked()) throw "not locked";
  uint32_t wait = pinWaitMs("fails");
  if (millis() - lastTry < wait) throw "too many wrong PINs, wait and try again";
  lastTry = millis();
  store.putUInt("fails", store.getUInt("fails", 0) + 1);  // counted before checking
  unlockKeys(pin);
  store.putUInt("fails", 0);
}

// After a restart: finish whatever an interrupted lock or unlock left behind
static void vaultTidy() {
  if (!isLocked())
    for (uint32_t i = 0; i < MAX_KEYS; i++)
      if (hasSealed(i)) store.remove(sealName(i).c_str());
  scrubErased();
}

// ---------- removing a key, with a backup the computer keeps ----------
// backup = version | salt | key xor pad | tag. The encryption needs the PIN AND a random
// secret that never leaves this board, so the file alone cannot be guessed open.
const size_t BACKUP = 1 + SEALED;
const uint8_t BACKUP_SLOT = 0xb0;  // separates backup pads from lock pads

static void backupSecret(uint8_t out[32], bool create) {
  if (store.getBytes("bk", out, 32) == 32) return;
  if (!create) throw "this board has no backup secret, the backup was made elsewhere";
  uint8_t check[32];
  WIPE_ON_EXIT(check);
  bootloader_random_enable();
  esp_fill_random(out, 32);
  bootloader_random_disable();
  if (store.putBytes("bk", out, 32) != 32 || store.getBytes("bk", check, 32) != 32 || memcmp(out, check, 32))
    throw "could not create the backup secret";
}

static void backupKey(const char *pin, const uint8_t salt[16], bool create, uint8_t out[32]) {
  uint8_t secret[32], stretched[32];
  WIPE_ON_EXIT(secret);
  WIPE_ON_EXIT(stretched);
  backupSecret(secret, create);
  pbkdf2(pin, salt, PIN_ITERATIONS, stretched);
  Bytes msg(stretched, stretched + 32);
  hmac(secret, msg, out);
}

static void makeBackup(uint32_t slot, const char *pin, uint8_t out[BACKUP]) {
  checkPin(pin);
  uint8_t key[32], salt[16], dk[32], back[32];
  WIPE_ON_EXIT(key); WIPE_ON_EXIT(dk); WIPE_ON_EXIT(back);
  if (!loadKey(slot, key)) throw "no such key";
  esp_fill_random(salt, 16);
  backupKey(pin, salt, true, dk);
  out[0] = 1;
  seal(dk, salt, BACKUP_SLOT, key, out + 1);
  if (!unseal(dk, BACKUP_SLOT, out + 1, back) || memcmp(back, key, 32)) throw "backup check failed";
}

// A wrong PIN and a damaged or foreign file look the same
static void openBackup(const char *pin, const uint8_t in[BACKUP], uint8_t key[32]) {
  static uint32_t lastTry = 0;
  checkPin(pin);
  if (in[0] != 1) throw "unknown backup format";
  uint32_t wait = pinWaitMs("rfails");
  if (millis() - lastTry < wait) throw "too many wrong PINs, wait and try again";
  lastTry = millis();
  store.putUInt("rfails", store.getUInt("rfails", 0) + 1);
  uint8_t dk[32];
  WIPE_ON_EXIT(dk);
  backupKey(pin, in + 1, false, dk);
  if (!unseal(dk, BACKUP_SLOT, in + 1, key)) throw "wrong PIN, or the backup is damaged or from another board";
  store.putUInt("rfails", 0);
}

// Deletes slot only if the backup really holds its key. confirm() throws to stop.
static void removeKey(uint32_t slot, const char *pin, const uint8_t backup[BACKUP], void (*confirm)(const uint8_t key[32], uint32_t slot)) {
  if (isLocked()) throw "device is locked";
  uint8_t key[32], saved[32];
  WIPE_ON_EXIT(key); WIPE_ON_EXIT(saved);
  if (!loadKey(slot, key)) throw "no such key";
  openBackup(pin, backup, saved);
  if (memcmp(key, saved, 32)) throw "that backup holds a different key, nothing was removed";
  confirm(key, slot);
  if (!store.remove(keyName(slot).c_str())) throw "could not remove the key";
  if (hasSealed(slot)) store.remove(sealName(slot).c_str());
  scrubErased();
  if (foundInFlash(key)) throw "removed, but a copy is still in flash";
}

// Returns the slot used
static uint32_t restoreKey(const char *pin, const uint8_t backup[BACKUP], void (*confirm)(const uint8_t key[32], uint32_t slot)) {
  if (isLocked()) throw "device is locked";
  uint8_t key[32], other[32], check[32];
  WIPE_ON_EXIT(key); WIPE_ON_EXIT(other); WIPE_ON_EXIT(check);
  openBackup(pin, backup, key);
  for (uint32_t i = 0; i < MAX_KEYS; i++)
    if (loadKey(i, other) && !memcmp(other, key, 32)) throw "that key is already on the device";
  uint32_t slot = freeSlot();
  if (slot >= MAX_KEYS) throw "no free key slot";
  confirm(key, slot);
  if (store.putBytes(keyName(slot).c_str(), key, 32) != 32 || store.getBytes(keyName(slot).c_str(), check, 32) != 32 ||
      memcmp(key, check, 32))
    throw "could not restore the key";
  return slot;
}
