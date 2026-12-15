"""Requests to the board about its keys, stored balances and lock."""
import json
import time


def request(s, message, expect, show=None, timeout=15):
    """Sends one request and returns the reply line that starts with `expect`."""
    s.reset_input_buffer()
    s.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = s.readline().decode(errors="replace").strip()
        if line.startswith(expect):
            return line[len(expect):].strip()
        if line.startswith("ERROR"):
            raise RuntimeError(line[6:])
        if line and show:
            show(line)
    raise RuntimeError("the device did not answer (old firmware?)")


def key_slots(s):
    """Slot numbers (0 based) that hold a key."""
    parts = request(s, {"keys": 1}, "KEYS").split()
    if len(parts) < 1 or (int(parts[0]) and len(parts) < 2):
        raise RuntimeError("the board has old firmware, please update it")
    return [int(x) for x in parts[1].split(",")] if int(parts[0]) else []


def is_locked(s):
    return request(s, {"status": 1}, "STATUS") == "locked"


def set_lock(s, pin, lock, show):
    done = "LOCKED" if lock else "UNLOCKED"
    request(s, {"lock" if lock else "unlock": pin}, done, show, timeout=180)
    return lock


def read_balances(s):
    data = json.loads(request(s, {"getbalances": 1}, "BALANCES"))
    return data.get("entries", [])


def write_balances(s, entries, totals):
    request(s, {"setbalances": {"entries": entries, "totals": totals}}, "SAVED", timeout=30)


def export_key(s, slot, pin, show):
    return request(s, {"export": slot, "pin": pin}, "BACKUP", show, timeout=120)


def remove_key(s, slot, pin, blob, show):
    request(s, {"remove": slot, "pin": pin, "backup": blob}, "REMOVED", show, timeout=120)


def restore_key(s, pin, blob, show):
    return int(request(s, {"restore": blob, "pin": pin}, "RESTORED", show, timeout=120))
