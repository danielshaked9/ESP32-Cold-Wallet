#!/usr/bin/env python3
"""512x512 window for the ESP32 wallet."""
import json
import os
import queue
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, simpledialog, ttk

import qrcode
import serial
from serial.tools import list_ports

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "network"))

import chains  # network/chains.py
import device
import history  # network/history.py
import records
import sign

USB_IDS = {(0x1A86, 0x7523), (0x10C4, 0xEA60)}  # CH340, CP210x


def find_port():
    return next((p.device for p in list_ports.comports() if (p.vid, p.pid) in USB_IDS), None)


def make_new_key(s, show):
    """Follows the button presses on the device until the new key is saved."""
    s.reset_input_buffer()
    s.write(b'{"newkey":1}\n')
    log = []
    while True:
        line = s.readline().decode(errors="replace").strip()
        if line.startswith("KEY ADDED "):
            return int(line.split()[2])
        if line.startswith("ERROR"):
            raise RuntimeError(line[6:])
        if line.startswith("BTC "):  # addresses are printed at boot
            raise RuntimeError("the board restarted, no key was added")
        if line:
            log.append(line)
            show("\n".join(log[-6:]))


def read_addresses(s, account=0, key=0):
    s.reset_input_buffer()
    s.write(json.dumps({"addresses": 1, "account": account, "key": key}).encode() + b"\n")
    found, deadline = {}, time.time() + 15
    while time.time() < deadline:
        parts = s.readline().decode(errors="replace").split()
        if parts and parts[0] == "END":
            return found
        if parts and parts[0] == "ERROR":
            raise RuntimeError(" ".join(parts[1:]))
        if len(parts) == 2 and parts[0] in chains.COINS:
            found[parts[0]] = parts[1]
    raise RuntimeError("the device did not send its addresses")


class App:
    def __init__(self, root):
        self.root = root
        root.title("ESP32 Wallet")
        root.geometry("512x512")
        root.resizable(False, False)
        self.results = queue.Queue()
        self.port = None
        self.link = None          # open serial connection
        self.addresses = {}
        self.account = None       # network data for the selected coin
        self.busy = False
        self.locked = False
        self.popup = None          # transaction summary while signing

        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        self.device = tk.Label(top, text="● no device", fg="#b00")
        self.device.pack(side="left")
        bar = ttk.Frame(root, padding=(8, 0, 8, 6))
        bar.pack(fill="x")
        self.key = 0              # selected key slot, 0 based
        self.slots = [0]          # slots that hold a key
        self.index = 0            # selected account, 0 based
        self.entries = []         # balances remembered by the board
        self.key_box = ttk.Combobox(bar, state="readonly", width=7)
        self.key_box.pack(side="left")
        self.key_box.bind("<<ComboboxSelected>>", lambda e: self.switch_key(self.slots[self.key_box.current()]))
        ttk.Button(bar, text="+ New key", command=self.new_key).pack(side="left", padx=(6, 16))
        self.accounts = ttk.Combobox(bar, state="readonly", width=12)
        self.accounts.pack(side="left")
        self.accounts.bind("<<ComboboxSelected>>",
                           lambda e: self.switch(records.visible_accounts(self.key)[self.accounts.current()]))
        ttk.Button(bar, text="+ New account", command=self.new_account).pack(side="left", padx=8)
        self.list_accounts()
        self.coin = tk.StringVar(value="BTC")
        box = ttk.Combobox(top, textvariable=self.coin, values=chains.COINS, state="readonly", width=12)
        box.pack(side="right")
        self.lock_button = ttk.Button(top, text="Lock", command=self.toggle_lock)
        self.lock_button.pack(side="right", padx=8)
        box.bind("<<ComboboxSelected>>", lambda e: self.select_coin())

        self.status = tk.Label(root, text="plug in the wallet", anchor="w", justify="left", wraplength=496, height=2)
        self.status.pack(side="bottom", fill="x", padx=8)
        tabs = ttk.Notebook(root)
        tabs.pack(fill="both", expand=True, padx=8)

        general = ttk.Frame(tabs, padding=8)
        tabs.add(general, text="General")
        self.build_general(general)

        dep = ttk.Frame(tabs, padding=8)
        tabs.add(dep, text="Deposit")
        self.qr = tk.Canvas(dep, width=230, height=230, bg="white", highlightthickness=0)
        self.qr.pack(pady=4)
        self.address = tk.StringVar()
        ttk.Entry(dep, textvariable=self.address, state="readonly", justify="center", width=72, font=("TkDefaultFont", 8)).pack(pady=4)
        buttons = ttk.Frame(dep)
        buttons.pack()
        ttk.Button(buttons, text="Copy address", command=self.copy).pack(side="left")
        self.receive_button = ttk.Button(buttons, text="Receive pending XNO", command=self.receive)
        self.note = ttk.Label(dep)
        self.note.pack()

        w = ttk.Frame(tabs, padding=8)
        tabs.add(w, text="Withdraw")
        w.columnconfigure(0, weight=1)
        self.balance = ttk.Label(w, text="Balance: —")
        self.balance.grid(row=0, column=0, sticky="w")
        self.refresh_button = ttk.Button(w, text="Load balance", command=self.load)
        self.refresh_button.grid(row=0, column=1, sticky="e")
        ttk.Label(w, text="Recipient address").grid(row=1, column=0, sticky="w", pady=(10, 0))
        self.to = ttk.Entry(w)
        self.to.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Label(w, text="Amount (in coins, e.g. 0.001)").grid(row=3, column=0, sticky="w", pady=(10, 0))
        self.amount = ttk.Entry(w)
        self.amount.grid(row=4, column=0, sticky="ew")
        ttk.Button(w, text="Max", command=self.use_max).grid(row=4, column=1, sticky="e")
        self.memo_text = ttk.Label(w)
        self.memo = ttk.Entry(w)
        self.fee_text = ttk.Label(w, text="Fee")
        self.fee_text.grid(row=7, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.fee = ttk.Scale(w, from_=1, to=20, command=lambda v: self.show_fee())
        self.fee.grid(row=8, column=0, columnspan=2, sticky="ew")
        self.send_button = ttk.Button(w, text="Sign on device", command=self.withdraw)
        self.send_button.grid(row=10, column=0, columnspan=2, pady=4)
        self.totals = ttk.Label(w, justify="left")
        self.totals.grid(row=9, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.amount.bind("<KeyRelease>", lambda e: self.show_totals())

        history = ttk.Frame(tabs, padding=8)
        tabs.add(history, text="History")
        self.build_history(history)
        settings = ttk.Frame(tabs, padding=8)
        tabs.add(settings, text="Settings")
        self.build_settings(settings)

        self.select_coin()
        self.watch()
        self.pump()

    # ---- general: what the board remembers ----
    def build_general(self, frame):
        ttk.Label(frame, text="Total per coin, all accounts (as of the last check)").pack(anchor="w")
        self.sums = ttk.Treeview(frame, columns=("coin", "total"), show="headings", height=4)
        self.parts = ttk.Treeview(frame, columns=("coin", "where", "amount"), show="headings", height=5)
        for tree, widths in ((self.sums, (120, 340)), (self.parts, (110, 130, 220))):
            for name, width in zip(tree["columns"], widths):
                tree.heading(name, text=name.capitalize())
                tree.column(name, width=width, stretch=False)
        self.sums.pack(fill="x", pady=(2, 8))
        ttk.Label(frame, text="Addresses with a balance").pack(anchor="w")
        self.parts.pack(fill="x", pady=2)
        row = ttk.Frame(frame)
        row.pack(pady=6)
        ttk.Button(row, text="Check all coins of this account", command=self.scan).pack(side="left")
        ttk.Button(row, text="Refresh listed", command=self.refresh_listed).pack(side="left", padx=8)

    def show_general(self):
        for tree in (self.sums, self.parts):
            tree.delete(*tree.get_children())
        for coin, total in records.totals(self.entries).items():
            self.sums.insert("", "end", values=(coin, total))
        for e in sorted(self.entries, key=lambda e: (e["coin"], e["key"], e["account"])):
            where = f"Key {e['key'] + 1}, account {e['account'] + 1}"
            self.parts.insert("", "end", values=(e["coin"], where, e["amount"]))

    def check_balances(self, pick):
        """pick() returns (coin, key, account) triples. Each is looked up and stored on the board."""
        if not self.link or self.locked:
            return self.say("connect and unlock the wallet first")
        link, entries = self.link, list(self.entries)

        def work():
            nonlocal entries
            wanted, addresses, failed = pick(), {}, []
            for n, (coin, key, account) in enumerate(wanted):
                self.results.put(("say", f"checking {coin} ({n + 1} of {len(wanted)})..."))
                if (key, account) not in addresses:
                    addresses[key, account] = read_addresses(link, account, key)
                try:
                    a = chains.fetch(coin, addresses[key, account][coin])
                    entries = records.merge_balance(entries, coin, key, account, chains.fmt(a.balance, coin))
                except Exception:  # one unreachable service must not stop the rest
                    failed.append(coin)
            device.write_balances(link, entries, records.totals(entries))
            return entries, failed

        self.run("asking the network...", work, self.checked)

    def checked(self, result):
        self.entries, failed = result
        self.show_general()
        self.say(f"could not check: {', '.join(failed)} (try again in a minute)" if failed else "balances saved on the device")

    def scan(self):
        if self.key not in self.slots:
            return self.say("there is no key to check")
        key, account = self.key, self.index
        self.check_balances(lambda: [(coin, key, account) for coin in chains.COINS])

    def refresh_listed(self):
        wanted = [(e["coin"], e["key"], e["account"]) for e in self.entries]
        if not wanted:
            return self.say("nothing listed yet: check an account first")
        self.check_balances(lambda: wanted)

    # ---- history: what was sent from here, plus what the network shows ----
    def build_history(self, frame):
        columns = ("time", "way", "coin", "amount", "address")
        self.history_list = ttk.Treeview(frame, columns=columns, show="headings", height=13)
        for name, width in zip(columns, (112, 36, 72, 90, 160)):
            self.history_list.heading(name, text=name.capitalize())
            self.history_list.column(name, width=width, stretch=False)
        self.history_list.pack(fill="x")
        self.history_list.bind("<Double-1>", lambda e: self.details())
        row = ttk.Frame(frame)
        row.pack(pady=8)
        ttk.Button(row, text="Check the blockchain", command=self.check_history).pack(side="left")
        ttk.Button(row, text="Details and links", command=self.details).pack(side="left", padx=8)
        self.show_history()

    def show_history(self):
        self.history_list.delete(*self.history_list.get_children())
        for n, h in sorted(enumerate(records.history()), key=lambda p: (p[1]["time"], p[0]), reverse=True):
            way = records.direction(h)
            other = h["from"] if way == "in" else h["to"]
            self.history_list.insert("", "end", iid=str(n), values=(h["time"], way, h["coin"], h["amount"], other))

    def lookup(self, coin, key, account, address):
        """Network history of one address, ready to be stored. Runs in the background."""
        known = {e["txid"] for e in records.history() if e["coin"] == coin and e["to" if records.direction(e) == "in" else "from"] == address}
        found = []
        for e in history.fetch(coin, address, known):
            when = time.localtime(e["time"]) if e["time"] else time.localtime()
            found.append({**e, "time": time.strftime("%Y-%m-%d %H:%M", when), "coin": coin, "key": key + 1,
                          "account": account + 1, "amount": chains.fmt(e["amount"], coin), "fee": "", "memo": ""})
        return found

    def check_history(self):
        """All coins of the selected account, and every other address that holds a balance."""
        if not self.ready() or self.key not in self.slots:
            return
        link, key, account = self.link, self.key, self.index
        wanted = [(coin, key, account) for coin in chains.COINS if coin not in history.NO_HISTORY]
        wanted += [(e["coin"], e["key"], e["account"]) for e in self.entries
                   if e["coin"] not in history.NO_HISTORY and (e["coin"], e["key"], e["account"]) not in wanted]

        def work():
            addresses, found, failed = {}, [], []
            for n, (coin, k, a) in enumerate(wanted):
                self.results.put(("say", f"reading {coin} history ({n + 1} of {len(wanted)})..."))
                if (k, a) not in addresses:
                    addresses[k, a] = read_addresses(link, a, k)
                try:
                    found += self.lookup(coin, k, a, addresses[k, a][coin])
                except Exception:  # one unreachable service must not stop the rest
                    failed.append(coin)
            return found, failed

        self.run("reading the history...", work, self.history_checked)

    def history_checked(self, result):
        found, failed = result
        added = records.merge_history(found)
        self.show_history()
        text = f"{added} new transaction{'' if added == 1 else 's'}. BNB and POL history is not available."
        self.say(text + (f"\nCould not check: {', '.join(failed)}" if failed else ""))

    def details(self):
        chosen = self.history_list.selection()
        if not chosen:
            return self.say("select a transaction first")
        h = records.history()[int(chosen[0])]
        window = tk.Toplevel(self.root)
        window.title(f"{h['coin']} transaction")
        window.transient(self.root)
        rows = [("Time", h["time"]), ("Direction", "received" if records.direction(h) == "in" else "sent"),
                ("Transaction hash", h["txid"]), ("Sender", h["from"]), ("Recipient", h["to"]),
                ("Amount", h["amount"]), ("Fee", h.get("fee")), ("Memo / tag", h.get("memo")),
                ("Wallet", f"key {h['key']}, account {h['account']}"), ("Signed file", h.get("file"))]
        links = {"Transaction hash": False, "Sender": True, "Recipient": True}
        for n, (name, value) in enumerate(r for r in rows if r[1]):
            ttk.Label(window, text=name).grid(row=n, column=0, sticky="w", padx=8, pady=3)
            field = ttk.Entry(window, width=44)
            field.insert(0, value)
            field.config(state="readonly")
            field.grid(row=n, column=1, pady=3)
            if name in links:
                url = chains.explorer(h["coin"], value, address=links[name])
                ttk.Button(window, text="Open", width=6, command=lambda u=url: webbrowser.open(u)).grid(row=n, column=2, padx=6)

    # ---- settings ----
    def build_settings(self, frame):
        for title, hint, buttons in (
                ("Accounts", "Accounts are calculated from their key, so hiding one deletes\n"
                             "nothing. Its money stays where it is and it can be shown again.",
                 (("Remove this account", self.remove_account), ("Restore an account", self.restore_account))),
                ("Keys", "A removed key is saved to this computer, encrypted with a PIN,\n"
                         "then erased from the board. Only THIS board can restore it.",
                 (("Remove this key...", self.remove_key), ("Restore a key...", self.restore_key)))):
            box = ttk.LabelFrame(frame, text=title, padding=10)
            box.pack(fill="x", pady=6)
            ttk.Label(box, text=hint, justify="left").pack(anchor="w")
            row = ttk.Frame(box)
            row.pack(anchor="w", pady=(8, 0))
            for text, command in buttons:
                ttk.Button(row, text=text, command=command).pack(side="left", padx=(0, 8))

    def ready(self):
        if self.busy:
            return False
        if not self.link or self.locked:
            self.say("connect and unlock the wallet first")
            return False
        return True

    def remove_account(self):
        if not self.ready() or self.key not in self.slots:
            return
        key, account, link = self.key, self.index, self.link
        if len(records.visible_accounts(key)) < 2:
            return messagebox.showinfo("Remove account", "This is the only account shown for this key.")
        held = [f"{e['amount']} {e['coin']}" for e in self.entries if (e["key"], e["account"]) == (key, account)]
        warning = "\n\nIt still holds: " + ", ".join(held) if held else ""
        if not messagebox.askokcancel("Remove account", f"Hide account {account + 1} of key {key + 1}?{warning}"):
            return
        records.save_accounts(key, records.account_count(key), records.hidden_accounts(key) + [account])
        entries = [e for e in self.entries if (e["key"], e["account"]) != (key, account)]

        def work():
            device.write_balances(link, entries, records.totals(entries))
            return self.read_device()

        self.run("removing the account...", work, self.opened)

    def restore_account(self):
        if not self.ready():
            return
        hidden = records.hidden_accounts(self.key)
        if not hidden:
            return messagebox.showinfo("Restore account", "No removed accounts for this key.")
        number = simpledialog.askinteger("Restore account", "Removed: " + ", ".join(str(i + 1) for i in hidden) +
                                         "\nWhich account number?", parent=self.root)
        if number is None or number - 1 not in hidden:
            return
        records.save_accounts(self.key, records.account_count(self.key), [i for i in hidden if i != number - 1])
        self.switch(number - 1)

    def button_log(self):
        lines = []

        def show(line):
            lines.append(line)
            self.results.put(("show", ("keys", "\n".join(lines[-4:]))))

        return show

    def remove_key(self):
        if not self.ready() or self.key not in self.slots:
            return
        key, link = self.key, self.link
        if not messagebox.askokcancel(
                "Remove key", f"Key {key + 1} and all its accounts will be erased from the board.\n\n"
                "First an encrypted backup is saved on this computer. To get the key back you need that file, "
                "its PIN and this same board. If any of the three is lost, so is the money.\n\n"
                "You will hold BOOT twice: to back up, then to delete."):
            return
        pin = self.ask_pin("Backup PIN", "Choose a PIN for the backup (6 to 10 digits):")
        if not pin:
            return
        if pin != self.ask_pin("Backup PIN", "Repeat the PIN:"):
            return messagebox.showerror("Remove key", "The PINs do not match. Nothing was changed.")
        show = self.button_log()

        def work():
            address = read_addresses(link, 0, key)["BTC"]
            blob = device.export_key(link, key, pin, show)
            path = records.save_backup(key, address, blob)
            device.remove_key(link, key, pin, records.load_backup(path)["backup"], show)
            entries = [e for e in self.entries if e["key"] != key]
            device.write_balances(link, entries, records.totals(entries))
            records.save_accounts(key, 1, [])
            return path, self.read_device()

        self.run("removing the key...", work, self.key_removed)

    def key_removed(self, result):
        path, state = result
        self.opened(state)
        messagebox.showinfo("Key removed", f"The encrypted backup is in:\n{path}\n\nKeep a copy of this file.")

    def restore_key(self):
        if not self.ready():
            return
        path = filedialog.askopenfilename(title="Key backup", filetypes=[("Key backup", "*.json")],
                                          initialdir=records.BACKUP_DIR if os.path.isdir(records.BACKUP_DIR) else records.DATA)
        if not path:
            return
        try:
            record = records.load_backup(path)
        except ValueError as e:
            return messagebox.showerror("Restore key", str(e))
        pin = self.ask_pin("Restore key", "PIN of this backup:")
        if not pin:
            return
        link, show = self.link, self.button_log()

        def work():
            slot = device.restore_key(link, pin, record["backup"], show)
            records.save_accounts(slot, record.get("accounts", 1), record.get("hidden", []))
            self.key, self.index = slot, 0
            return slot, self.read_device()

        self.run("restoring the key...", work, self.key_restored)

    def key_restored(self, result):
        slot, state = result
        self.opened(state)
        self.say(f"restored as key {slot + 1}. Use Check all coins to list its balances.")

    # ---- threading: slow work runs in the background, results return to the UI thread ----
    def run(self, message, work, done):
        if self.busy:
            return
        self.busy = True
        self.say(message)

        def job():
            try:
                self.results.put((done, work()))
            except BaseException as e:  # sign.connect exits on failure
                self.results.put((None, e))

        threading.Thread(target=job, daemon=True).start()

    def pump(self):
        while not self.results.empty():
            done, value = self.results.get()
            if done == "say":
                self.say(value)
                continue
            if done != "show" and self.popup:
                self.popup.destroy()
                self.popup = None
            if callable(done):
                self.busy = False
                done(value)
            elif done == "show":
                self.review(value)
            else:
                self.busy = False
                self.say(f"Error: {value}")
        self.root.after(100, self.pump)

    def review(self, text):
        kind = text[0] if isinstance(text, tuple) else "sign"
        if kind != "sign":
            text = text[1]
        new_key = kind == "key"
        if not self.popup:
            self.popup = tk.Toplevel(self.root)
            self.popup.title("Check, then hold BOOT 2s")
            self.popup.transient(self.root)
            self.popup.label = tk.Label(self.popup, justify="left", wraplength=470, padx=14, pady=14)
            self.popup.label.pack()
            if new_key:
                self.popup.title("New key")
                self.popup.label.config(width=48)
                ttk.Button(self.popup, text="Cancel", command=self.cancel_new_key).pack(pady=(0, 10))
                self.popup.protocol("WM_DELETE_WINDOW", self.cancel_new_key)
        self.popup.label.config(text=text)
        if kind == "lock":
            self.popup.title("Lock")
        if kind == "keys":
            self.popup.title("Confirm on the device")
        self.say("follow the steps with the BOOT button" if kind != "sign" else
                 "check the transaction on screen, then use the BOOT button")

    def say(self, text):
        self.status.config(text=text)

    # ---- lock ----
    def ask_pin(self, title, prompt):
        pin = simpledialog.askstring(title, prompt, show="•", parent=self.root)
        if pin is not None and not (pin.isascii() and pin.isdigit() and 6 <= len(pin) <= 10):
            messagebox.showerror(title, "The PIN must be 6 to 10 digits.")
            return None
        return pin

    def toggle_lock(self):
        if self.busy:
            return
        if not self.link:
            return self.say("connect the wallet first")
        lock = not self.locked
        if lock:
            if not messagebox.askokcancel(
                    "Lock the wallet", "All keys on the device will be encrypted with a PIN.\n\n"
                    "If you forget the PIN, the keys and their funds are lost for good. There is no reset.\n\n"
                    "Do not unplug the device while it is locking."):
                return
            pin = self.ask_pin("Lock", "New PIN (6 to 10 digits):")
            if pin and pin != self.ask_pin("Lock", "Repeat the PIN:"):
                return messagebox.showerror("Lock", "The PINs do not match. Nothing was changed.")
        else:
            pin = self.ask_pin("Unlock", "PIN:")
        if not pin:
            return
        link = self.link
        self.run("locking..." if lock else "unlocking...",
                 lambda: device.set_lock(link, pin, lock, lambda line: self.results.put(("show", ("lock", line)))),
                 self.lock_changed)

    def lock_changed(self, locked):
        self.locked = locked
        self.addresses, self.account = {}, None
        self.lock_button.config(text="Unlock" if locked else "Lock")
        if locked:
            self.entries = []
            self.show_general()
            self.say("locked: keys are encrypted, nothing can be signed")
            self.select_coin()
        else:
            self.reload()

    # ---- accounts ----
    def list_accounts(self):
        visible = records.visible_accounts(self.key)
        if self.index not in visible:
            self.index = visible[0]
        self.accounts.config(values=[f"Account {i + 1}" for i in visible])
        self.accounts.current(visible.index(self.index))
        self.key_box.config(values=[f"Key {i + 1}" for i in self.slots])
        if self.key in self.slots:
            self.key_box.current(self.slots.index(self.key))
        else:
            self.key_box.set("no key")

    def switch_key(self, key):
        if self.busy:
            return self.list_accounts()
        self.key = key
        self.switch(records.visible_accounts(key)[0])

    def new_key(self):
        if self.busy:
            return
        if not self.link or not self.addresses:
            return self.say("connect the wallet first")
        if not messagebox.askokcancel(
                "New key", "This makes a separate private key from new button presses.\n\n"
                           "It is NOT covered by any backup of your other keys: if the board is lost or erased, "
                           "its funds are gone.\n\nYou will need to press BOOT at least 128 times."):
            return
        link = self.link
        self.run("follow the instructions for the new key",
                 lambda: make_new_key(link, lambda text: self.results.put(("show", ("key", text)))), self.key_added)

    def cancel_new_key(self):
        if self.link:
            self.link.write(b'{"cancel":1}\n')

    def key_added(self, number):
        key = number - 1
        self.slots = sorted(set(self.slots) | {key})
        records.save_accounts(key, 1, [])  # the slot may have belonged to a removed key
        self.say(f"Key {number} created. It has its own addresses and needs its own backup.")
        self.switch_key(key)

    def new_account(self):
        if self.busy or self.key not in self.slots:
            return
        count, hidden = records.account_count(self.key), records.hidden_accounts(self.key)
        if count >= 1000:
            return
        records.save_accounts(self.key, count + 1, hidden)
        self.switch(count)

    def switch(self, index):
        if self.busy:  # never change account in the middle of a device operation
            return self.list_accounts()
        self.index = index
        self.list_accounts()
        self.addresses = {}
        self.select_coin()
        if self.link and not self.locked and self.key in self.slots:
            link, key, account = self.link, self.key, self.index
            self.run("reading addresses...", lambda: read_addresses(link, account, key), self.opened)

    # ---- device ----
    def watch(self):
        port = find_port()
        if port != self.port and not self.busy:
            self.port = port
            if self.link:
                self.link.close()
                self.link = None
            self.addresses, self.account = {}, None
            self.locked = False
            self.lock_button.config(text="Lock")
            self.key, self.slots, self.index, self.entries = 0, [0], 0, []
            self.show_general()
            self.list_accounts()
            self.select_coin()
            if port:
                self.device.config(text=f"● connected {port}", fg="#070")
                self.run("reading addresses...", lambda: self.open(port), self.opened)
            else:
                self.device.config(text="● no device", fg="#b00")
                self.say("plug in the wallet")
        elif self.link and not self.slots and not self.locked and not self.busy:
            self.reload()  # no key yet: notice when one is made with the button
        self.root.after(1000, self.watch)

    def open(self, port):
        self.link = sign.connect(port)
        self.link.write(b'{"cancel":1}\n')  # drop a new key left unfinished by an earlier run
        time.sleep(0.5)
        return self.read_device()

    def read_device(self):
        """Keys, lock state, balances and the addresses of the selected account."""
        slots = device.key_slots(self.link)
        if device.is_locked(self.link):
            return {"slots": slots, "locked": True}
        key = self.key if self.key in slots else (slots[0] if slots else 0)
        account = self.index if self.index in records.visible_accounts(key) else records.visible_accounts(key)[0]
        return {"slots": slots, "locked": False, "key": key, "account": account,
                "entries": device.read_balances(self.link),
                "addresses": read_addresses(self.link, account, key) if slots else {}}

    def reload(self):
        if self.link:
            self.run("reading the wallet...", self.read_device, self.opened)

    def opened(self, state):
        if "slots" not in state:  # only the addresses of another account
            self.addresses = state
            self.say("ready")
            return self.select_coin()
        self.slots = state["slots"]
        if state["locked"]:
            return self.lock_changed(True)
        self.key, self.index = state["key"], state["account"]
        self.entries, self.addresses = state["entries"], state["addresses"]
        self.list_accounts()
        self.show_general()
        self.say("ready" if self.slots else
                 "no key on the device: hold BOOT 2 seconds to make one, or restore one in Settings")
        self.select_coin()

    # ---- deposit ----
    def select_coin(self):
        coin = self.coin.get()
        self.account = None
        self.balance.config(text="Balance: —")
        self.to.delete(0, "end")
        self.amount.delete(0, "end")
        self.memo.delete(0, "end")
        if coin in chains.MEMO:
            self.memo_text.config(text=chains.MEMO[coin])
            self.memo_text.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))
            self.memo.grid(row=6, column=0, columnspan=2, sticky="ew")
        else:
            self.memo_text.grid_forget()
            self.memo.grid_forget()
        self.fee_text.config(text="Fee (load the balance first)")
        self.totals.config(text="")
        address = self.addresses.get(coin, "")
        self.address.set(address)
        network = {"USDT-TRC20": "Tron", "BNB": "BNB Smart Chain", "POL": "Polygon", "AVAX": "Avalanche C-Chain",
                   "ZEC": "Zcash (transparent)", "ADA": "Cardano", "GRAM": "TON"}.get(coin)
        if coin in chains.TOKENS:
            network = "Ethereum"
        name = coin.split("-")[0]
        self.note.config(text=f"Send only {name} on the {network} network" if network else f"Send only {name}")
        if coin == "XNO":
            self.receive_button.pack(side="left", padx=6)
        else:
            self.receive_button.pack_forget()
        self.draw_qr(address)
        if address and self.link and not self.busy:  # the board shows the same address for checking
            request = {"show": coin, "account": self.index, "key": self.key}
            try:
                self.link.write(json.dumps(request).encode() + b"\n")
            except serial.SerialException:
                pass

    def draw_qr(self, text):
        self.qr.delete("all")
        if not text:
            self.qr.create_text(115, 115, text="locked" if self.locked else "no address")
            return
        code = qrcode.QRCode(border=4)
        code.add_data(text)
        matrix = code.get_matrix()
        size = 230 // len(matrix)
        pad = (230 - size * len(matrix)) // 2
        for y, row in enumerate(matrix):
            for x, dark in enumerate(row):
                if dark:
                    self.qr.create_rectangle(pad + x * size, pad + y * size, pad + (x + 1) * size,
                                             pad + (y + 1) * size, fill="black", width=0)

    def copy(self):
        if self.address.get():
            self.root.clipboard_clear()
            self.root.clipboard_append(self.address.get())
            self.say("address copied. Check it matches after pasting.")

    # ---- withdraw ----
    def load(self):
        coin, address = self.coin.get(), self.address.get()
        if not address or not self.link:
            return self.say("connect the wallet first")
        link, key, account = self.link, self.key, self.index

        def work():
            a = chains.fetch(coin, address)
            entries = records.merge_balance(self.entries, coin, key, account, chains.fmt(a.balance, coin))
            device.write_balances(link, entries, records.totals(entries))
            try:
                found = self.lookup(coin, key, account, address)
            except Exception:  # the balance is what was asked for
                found = []
            return a, entries, found

        self.run("asking the network...", work, self.fetched)

    def fetched(self, result):
        a, self.entries, found = result
        if found:
            records.merge_history(found)
            self.show_history()
        self.show_general()
        self.loaded(a)

    def loaded(self, a):
        if a.coin != self.coin.get():
            return
        self.account = a
        extra = f"   (for fees: {a.gas_coin})" if a.gas_coin else ""
        self.balance.config(text=f"Balance: {chains.fmt(a.balance, a.coin)} {a.coin.split('-')[0]}{extra}")
        self.fee.config(from_=a.fee_min, to=max(a.fee_max, a.fee_min + 1))
        self.fee.set(a.fee_default)
        self.fee.state(["disabled" if a.fee_min == a.fee_max else "!disabled"])
        self.show_fee()
        self.say("ready")

    def rate(self):
        v = float(self.fee.get())
        coin = self.account.coin
        return round(v, 3) if coin in chains.EVM or coin in chains.TOKENS else round(v)

    def show_fee(self):
        if self.account:
            label = f"Fee rate: {self.rate():g} {self.account.fee_label}" if self.account.fee_label else "Fee"
            self.fee_text.config(text=label)
            self.show_totals()

    def show_totals(self):
        if not self.account:
            return self.totals.config(text="")
        try:
            text = chains.summary(self.account, self.amount.get(), self.rate())
        except (ValueError, ArithmeticError) as e:
            text = str(e) if "funds" in str(e) else "invalid amount"
        self.totals.config(text=text)

    def use_max(self):
        self.amount.delete(0, "end")
        self.amount.insert(0, "max")
        self.show_totals()

    def withdraw(self):
        to, amount, memo = self.to.get().strip(), self.amount.get().strip(), self.memo.get().strip()
        if not self.account or not self.link:
            return self.say("connect the wallet and load the balance first")
        if not to or not amount:
            return self.say("enter a recipient and an amount")
        account, rate, link, index = self.account, self.rate(), self.link, self.index
        if account.coin == "BCH":
            try:
                new = chains.bch_address(to)
            except ValueError as e:
                return self.say(str(e))
            if to[:1] in ("1", "3") and not messagebox.askyesno(
                    "Old address format", f"{to}\n\nis an old-style address, which looks the same as a BTC one. "
                    "Continue only if the recipient gave it to you for Bitcoin Cash (BCH).\n\n"
                    f"It will be sent as:\n{new}"):
                return
            to = new

        self.sign_flow(lambda: chains.build(account, to, amount, rate, memo), account, index, link,
                       {"from": account.address, "to": to, "amount": amount, "memo": memo})

    def receive(self):
        coin, address, link, index = self.coin.get(), self.address.get(), self.link, self.index
        if not address or not link:
            return self.say("connect the wallet first")

        def make():
            account = chains.fetch(coin, address)
            return chains.receive_request(account), "none"

        self.sign_flow(make, chains.Account(coin, address, 0, 0, 0, 0, ""), index, link,
                       {"direction": "in", "from": "", "to": address, "amount": "receive", "memo": ""})

    def sign_flow(self, make, account, index, link, details):
        log, key = [], self.key

        def line_log(line):
            log.append(line)
            return "\n".join(log)

        def work():
            request, fee = make()
            tron = request.pop("tron_tx", None)  # only raw_data_hex goes to the device
            request["account"] = index
            request["key"] = key
            signed = sign.sign(link, request, lambda line: self.results.put(("show", line_log(line))))
            if tron:
                signed["tron_tx"] = tron
            if signed["coin"] == "XNO":
                signed["account_address"] = account.address
            info = {"coin": signed["coin"], "key": key + 1, "account": index + 1, "fee": fee, **details}
            if signed["coin"] == "XNO" and details["amount"] == "receive":
                info["amount"] = chains.fmt(account_pending(request), "XNO")
            return signed, fee, info

        self.send_button.state(["disabled"])
        self.receive_button.state(["disabled"])
        self.run("building the transaction...", work, self.signed)
        self.restore_button()

    def restore_button(self):
        if self.busy:
            self.root.after(200, self.restore_button)
        else:
            self.send_button.state(["!disabled"])
            self.receive_button.state(["!disabled"])

    def signed(self, result):
        tx, fee, info = result
        path = records.save_transaction(tx)
        info["file"] = os.path.relpath(path, records.DATA)
        self.account = None  # its coins and nonce are now used
        if messagebox.askyesno("Broadcast?", f"Signed {tx['coin']} transaction.\nNetwork fee: {fee}\n\n"
                                             "Broadcast it now? This cannot be undone."):
            self.run("broadcasting... (XNO needs a few seconds of proof of work)", lambda: chains.broadcast(tx),
                     lambda txid: self.sent(txid, info))
        else:
            self.say(f"not sent. Saved in {info['file']}")

    def sent(self, txid, info):
        records.add_history({**info, "txid": txid})
        self.show_history()
        self.root.clipboard_clear()
        self.root.clipboard_append(txid)
        self.say(f"sent! txid (copied):\n{txid}")


def account_pending(request):
    """XNO receive: how much the new block adds."""
    before = int(request["previous_block"]["balance"]) if "previous_block" in request else 0
    return int(request["block"]["balance"]) - before


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
