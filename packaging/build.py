#!/usr/bin/env python3
"""Builds the wallet app as a single file for the system this runs on.

Run on Windows for an .exe, on Linux for a Linux program:
    python -m pip install pyinstaller pyserial qrcode ziglang
    python packaging/build.py
The result is in dist/.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINDOWS = os.name == "nt"
work = os.path.join(ROOT, "build")
os.makedirs(work, exist_ok=True)

# XNO proof of work helper. A generic x86-64 target so it runs on other computers too.
# NANO_WORK can point at a ready-made helper (used when cross-building under Wine).
helper = os.environ.get("NANO_WORK")
if not helper:
    helper = os.path.join(work, "nano_work.exe" if WINDOWS else "nano_work")
    target = "x86_64-windows-gnu" if WINDOWS else "x86_64-linux-gnu"
    subprocess.run([sys.executable, "-m", "ziglang", "cc", "-target", target, "-O3", "-s",
                    *([] if WINDOWS else ["-pthread"]),
                    os.path.join(ROOT, "network", "nano_work.c"), "-o", helper], check=True)

subprocess.run([sys.executable, "-m", "PyInstaller", "--onefile", "--windowed", "--noconfirm",
                "--name", "ESP32Wallet",
                "--paths", os.path.join(ROOT, "network"), "--paths", os.path.join(ROOT, "gui"),
                "--add-binary", helper + os.pathsep + ".",
                "--distpath", os.path.join(ROOT, "dist"), "--workpath", work, "--specpath", work,
                os.path.join(ROOT, "gui", "wallet_gui.py")], check=True)
