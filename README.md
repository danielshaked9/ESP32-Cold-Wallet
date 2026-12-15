<<<<<<< HEAD
# ESP32-Cold-Wallet
=======
# ESP32 cold wallet

```
firmware/        runs on the ESP32: key generation, addresses, signing
gui/             desktop app and USB communication with the ESP32
network/         balances, fees and broadcasting through public APIs
packaging/       builds the desktop app as a single executable
```

## Hardware

- ESP32 dev board (`esp32dev`) connected over USB
- 128x64 SSD1306 OLED on I2C: SDA = GPIO 21, SCL = GPIO 22, address 0x3C
- The board's BOOT button (GPIO 0) is used to confirm actions on the device

## 1. Build and flash the firmware

Requirements: Python 3.9+ and a USB cable. On Linux, your user must be allowed to use the serial port (`sudo usermod -aG dialout $USER`, then log in again).

```bash
python3 -m venv .venv
.venv/bin/pip install platformio pyserial qrcode pillow
cd firmware
../.venv/bin/pio run -e esp32dev -t upload
```

The serial port is set in `firmware/platformio.ini` (`upload_port`, `monitor_port`, default `/dev/ttyUSB0`). Change it if your board appears elsewhere (for example `COM3` on Windows).
PlatformIO downloads the ESP32 toolchain and libraries on the first build.

Notes:

- Do not erase the board's flash afterwards: it holds the only copy of the private key.
- The `selftest` environment signs with a public test key and is for testing only. Never use it for real funds.

## 2. Build and run the desktop app

Run directly from source:

```bash
.venv/bin/python gui/wallet_gui.py                      # the app
.venv/bin/python gui/sign.py gui/examples/eth.json      # sign a file without the app
```

`tkinter` must be installed (Linux: `sudo apt install python3-tk`).

Or build a single-file executable for the system you are on (Windows gives an `.exe`):

```bash
.venv/bin/pip install pyinstaller ziglang
.venv/bin/python packaging/build.py
```

The result is in `dist/`.

## Files the app creates

The app keeps these next to itself (in `gui/`, or in `dist/` for the packaged app). They are never part of the repository:

```
accounts.json    which accounts are shown (nothing secret)
history.json     transactions sent and received
transactions/    every signed transaction, one file each
backups/         keys removed from the board, encrypted
```

A key backup opens only with its PIN **and the same board**, which holds a second secret.
Erasing the board's flash makes every backup useless.
>>>>>>> main
