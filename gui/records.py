"""Files the app keeps on this computer: accounts, transaction history and key backups.
None of them contains a private key in readable form."""
import json
import os
import sys
import time
from decimal import Decimal

# a packaged app unpacks to a temporary folder, so its files live next to the executable
DATA = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(DATA, "accounts.json")
HISTORY_FILE = os.path.join(DATA, "history.json")
BACKUP_DIR = os.path.join(DATA, "backups")
TX_DIR = os.path.join(DATA, "transactions")  # every transaction the device has signed


def read_json(path, default):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def write_json(path, data):
    """Replaces the file in one step and makes sure it is on disk."""
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


# ---------- accounts: which numbers are opened and which are hidden (nothing secret) ----------
def count_name(key):
    return f"key{key}" if key else "count"


def account_count(key):
    try:
        return max(1, min(1000, int(read_json(ACCOUNTS_FILE, {})[count_name(key)])))
    except (ValueError, KeyError, TypeError):
        return 1


def hidden_accounts(key):
    return sorted(read_json(ACCOUNTS_FILE, {}).get("hidden", {}).get(str(key), []))


def visible_accounts(key):
    hidden = set(hidden_accounts(key))
    return [i for i in range(account_count(key)) if i not in hidden] or [0]


def save_accounts(key, count, hidden):
    data = read_json(ACCOUNTS_FILE, {})
    data[count_name(key)] = count
    data.setdefault("hidden", {})[str(key)] = sorted(hidden)
    write_json(ACCOUNTS_FILE, data)


# ---------- transaction history ----------
def history():
    return read_json(HISTORY_FILE, [])


def add_history(entry):
    write_json(HISTORY_FILE, history() + [{"time": time.strftime("%Y-%m-%d %H:%M"), "direction": "out", **entry}])


def direction(entry):
    # entries written before directions were stored: only an XNO receive has no sender
    return entry.get("direction") or ("out" if entry.get("from") else "in")


def tx_id(txid):
    """Services differ in upper and lower case for hex hashes. Other formats are case sensitive."""
    low = txid.lower()
    return low if all(c in "0123456789abcdefx" for c in low) else txid


def merge_history(found):
    """Adds transactions seen on the network. Returns how many were new."""
    stored = history()
    index = {(e["coin"], tx_id(e["txid"]), direction(e)): e for e in stored}
    added = 0
    for e in found:
        key = (e["coin"], tx_id(e["txid"]), e["direction"])
        old = index.get(key)
        if old is None:
            index[key] = e
            stored.append(e)
            added += 1
        elif old.get("amount") in ("max", "receive"):
            old["amount"] = e["amount"]  # now we know what it came to
    write_json(HISTORY_FILE, stored)
    return added


# ---------- signed transactions ----------
def save_transaction(tx):
    """Keeps each signed transaction in a file of its own. Returns the path."""
    os.makedirs(TX_DIR, exist_ok=True)
    stem, n = f"{time.strftime('%Y%m%d-%H%M%S')}-{tx['coin']}", 1
    path = os.path.join(TX_DIR, stem + ".json")
    while os.path.exists(path):
        n += 1
        path = os.path.join(TX_DIR, f"{stem}-{n}.json")
    write_json(path, tx)
    return path


# ---------- key backups ----------
def save_backup(slot, address, blob):
    """Writes the encrypted key and reads it back. Returns the path."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    path = os.path.join(BACKUP_DIR, f"key{slot + 1}-{address[-8:]}-{time.strftime('%Y%m%d-%H%M%S')}.json")
    record = {"type": "esp32-wallet-key-backup", "key_number": slot + 1, "btc_address": address,
              "accounts": account_count(slot), "hidden": hidden_accounts(slot), "backup": blob}
    write_json(path, record)
    if read_json(path, {}).get("backup") != blob:
        raise RuntimeError("the backup file could not be written, the key was not removed")
    return path


def load_backup(path):
    record = read_json(path, {})
    if record.get("type") != "esp32-wallet-key-backup":
        raise ValueError("that is not a key backup file")
    return record


# ---------- balances ----------
def merge_balance(entries, coin, key, account, amount):
    """Replaces one address's entry. An amount of zero just removes it."""
    rest = [e for e in entries if (e["coin"], e["key"], e["account"]) != (coin, key, account)]
    if amount not in ("", "0"):
        rest.append({"coin": coin, "key": key, "account": account, "amount": amount})
    return rest


def totals(entries):
    sums = {}
    for e in entries:
        sums[e["coin"]] = sums.get(e["coin"], Decimal(0)) + Decimal(e["amount"])
    return {c: f"{v:f}" for c, v in sorted(sums.items())}
