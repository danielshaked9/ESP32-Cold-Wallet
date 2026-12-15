#!/usr/bin/env python3
"""Send a transaction to the ESP32 wallet and save the signed result.

  sign.py tx.json [-o signed.json]
"""
import argparse
import json
import sys
import time

import serial


def connect(port):
    s = serial.Serial(port, 115200, timeout=0.5)
    for _ in range(20):  # opening the port may reset the board
        s.write(b'{"ping":1}\n')
        deadline = time.time() + 0.5
        while time.time() < deadline:
            if s.readline().strip() == b"PONG":
                time.sleep(0.3)
                s.reset_input_buffer()
                return s
    sys.exit("wallet not responding (is the serial monitor still open?)")


def sign(s, tx, show=print):
    s.write(json.dumps(tx, separators=(",", ":")).encode() + b"\n")
    deadline = time.time() + 300
    while time.time() < deadline:
        line = s.readline().decode(errors="replace").strip()
        if line.startswith("SIGNED "):
            return json.loads(line[7:])
        if line.startswith("ERROR"):
            raise RuntimeError(line[6:])
        if line:
            show(line)
    raise RuntimeError("no answer from the wallet")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("tx")
    p.add_argument("-o", "--out")
    p.add_argument("--port", default="/dev/ttyUSB0")
    a = p.parse_args()
    with open(a.tx) as f:
        tx = json.load(f)
    try:
        signed = sign(connect(a.port), tx)
    except RuntimeError as e:
        sys.exit(f"not signed: {e}")
    out = a.out or a.tx.removesuffix(".json") + ".signed.json"
    with open(out, "w") as f:
        json.dump(signed, f, indent=2)
    print(f"saved {out}")


if __name__ == "__main__":
    main()
