"""Balances, transaction building and broadcasting. Uses public APIs, which see your addresses."""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, getcontext

getcontext().prec = 60  # XNO has 30 decimal places

USDT_TRON = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
ETH_RPC = "https://ethereum-rpc.publicnode.com"
EVM = {"ETH": (ETH_RPC, 1), "BNB": ("https://bsc-rpc.publicnode.com", 56),
       "POL": ("https://polygon-bor-rpc.publicnode.com", 137),
       "AVAX": ("https://avalanche-c-chain-rpc.publicnode.com", 43114)}  # C-Chain
TOKENS = {  # ERC-20 on Ethereum: contract, decimals (the device has its own copy)
    "USDT-ERC20": ("0xdAC17F958D2ee523a2206206994597C13D831ec7", 6),
    "USDC": ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6),
    "UNI": ("0x1f9840a85d5af5bf1d1762f925bdaddc4201f984", 18),
    "LINK": ("0x514910771af9ca656af840dff83e8264ecf986ca", 18),
    "DAI": ("0x6b175474e89094c44da98b954eedeac495271d0f", 18),
    "SHIB": ("0x95ad61b0a150d79219dcf64e1e6cc01f0b64c4ce", 18)}
TRON = "https://api.trongrid.io"
ESPLORA = {"BTC": "https://mempool.space/api", "LTC": "https://litecoinspace.org/api"}
HASKOIN = "https://api.blockchain.info/haskoin-store/bch"
CYPHER = "https://api.blockcypher.com/v1/doge/main"
SOL_RPC = "https://api.mainnet-beta.solana.com"
NANO_RPC = "https://rainstorm.city/api"
ZEC_API = "https://api.blockchair.com/zcash"
XRP_RPC = "https://xrplcluster.com/"
KOIOS = "https://api.koios.rest/api/v1"
TONCENTER = "https://toncenter.com/api/v2"

COINS = ["BTC", "ETH", "SOL", "XNO", "TRX", "LTC", "DOGE", "BCH", "BNB", "POL",
         "USDT-ERC20", "USDT-TRC20", "USDC", "UNI", "LINK", "DAI", "SHIB",
         "AVAX", "ZEC", "XRP", "ADA", "GRAM"]
DECIMALS = {"BTC": 8, "BCH": 8, "DOGE": 8, "LTC": 8, "ETH": 18, "BNB": 18, "POL": 18, "SOL": 9, "XNO": 30,
            "TRX": 6, "USDT-TRC20": 6, "AVAX": 18, "ZEC": 8, "XRP": 6, "ADA": 6, "GRAM": 9, **{c: d for c, (_, d) in TOKENS.items()}}
DUST = {"BTC": 546, "BCH": 546, "DOGE": 1_000_000, "LTC": 5460}
MEMO = {"XRP": "Destination tag (number, if the recipient gave one)", "GRAM": "Memo (if the recipient gave one)"}
SMALL_UNIT = {"ZEC": "zatoshis", "XRP": "drops", "BTC": "satoshis", "BCH": "satoshis", "LTC": "litoshis", "DOGE": "koinu", "SOL": "lamports"}
ZERO32 = "00" * 32
MIN_TIP = 100_000_000  # 0.1 gwei: Ethereum nodes may suggest almost nothing, which leaves it waiting

def http(url, body=None, raw=False, content_type=None):
    data = body
    headers = {"User-Agent": "wallet-client"}
    if body is not None and not isinstance(body, bytes):
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if content_type:
        headers["Content-Type"] = content_type
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=20) as r:
                text = r.read().decode()
            break
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 3:  # free services limit how fast we may ask
                time.sleep(1.5 * (attempt + 1))
                continue
            raise RuntimeError(f"{e.code}: {e.read().decode(errors='replace')[:200]}") from None
    return text if raw else json.loads(text)


def rpc(method, *params, url=ETH_RPC):
    r = http(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
    if "error" in r:
        raise RuntimeError(r["error"].get("message", "RPC error"))
    return r["result"]


def nano(action, **kw):
    return http(NANO_RPC, {"action": action, **kw})


def nano_key(address):
    """Public key hex of a nano_ address, checksum verified."""
    abc = "13456789abcdefghijkmnopqrstuwxyz"
    a = address.strip().replace("xrb_", "nano_")
    if len(a) != 65 or not a.startswith("nano_") or any(ch not in abc for ch in a[5:]) or a[5] not in "13":
        raise ValueError("invalid Nano address")
    n = 0
    for ch in a[5:]:
        n = n << 5 | abc.index(ch)
    key, check = (n >> 40).to_bytes(32, "big"), (n & (1 << 40) - 1).to_bytes(5, "big")
    if hashlib.blake2b(key, digest_size=5).digest()[::-1] != check:
        raise ValueError("Nano address checksum mismatch")
    return key.hex()


def nano_work(root, difficulty):
    """Proof of work computed on this computer."""
    name = "nano_work.exe" if os.name == "nt" else "nano_work"
    if getattr(sys, "frozen", False):  # packaged app: the program is bundled inside
        exe = os.path.join(sys._MEIPASS, name)
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        exe, src = os.path.join(here, name), os.path.join(here, "nano_work.c")
        if not os.path.exists(exe) or os.path.getmtime(exe) < os.path.getmtime(src):
            subprocess.run(["gcc", "-O3", "-march=native", "-pthread", src, "-o", exe], check=True)
    hidden = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # no console flash on Windows
    return subprocess.run([exe, root, difficulty], check=True, capture_output=True, text=True, timeout=600,
                          creationflags=hidden).stdout.strip()


def to_units(text, coin):
    d = Decimal(text.strip().replace(",", ".")).scaleb(DECIMALS[coin])
    if not d.is_finite() or d <= 0 or d != d.to_integral_value():
        raise ValueError("invalid amount")
    return int(d)


def fmt(units, coin):
    s = f"{Decimal(units).scaleb(-DECIMALS[coin]):f}"
    return s.rstrip("0").rstrip(".") if "." in s else s


def tron_hex(address):
    """20-byte hex of a base58 Tron address, checksum verified."""
    n = 0
    for c in address:
        n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
    b = n.to_bytes(25, "big")
    if b[0] != 0x41 or hashlib.sha256(hashlib.sha256(b[:21]).digest()).digest()[:4] != b[21:]:
        raise ValueError("invalid Tron address")
    return b[1:21].hex()


def bch_address(address):
    """Returns the CashAddr form of a BCH address. Accepts legacy (1... / 3...) addresses."""
    abc58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    address = address.strip()
    if address[:1] not in ("1", "3"):
        return address.lower()  # CashAddr ignores case, the device verifies the checksum
    n = 0
    for c in address:
        if c not in abc58:
            raise ValueError("invalid BCH address")
        n = n * 58 + abc58.index(c)
    if n >= 1 << 200:
        raise ValueError("invalid BCH address")
    b = n.to_bytes(25, "big")
    if b[0] not in (0, 5) or hashlib.sha256(hashlib.sha256(b[:21]).digest()).digest()[:4] != b[21:]:
        raise ValueError("invalid BCH address")

    bits = int.from_bytes(bytes([8 if b[0] == 5 else 0]) + b[1:21], "big") << 2  # 168 bits + padding
    data = [(bits >> shift) & 31 for shift in range(165, -1, -5)]
    check = 1
    for v in [c & 31 for c in b"bitcoincash"] + [0] + data + [0] * 8:
        top = check >> 35
        check = ((check & 0x07FFFFFFFF) << 5) ^ v
        for i, g in enumerate((0x98F2BC8E61, 0x79B76D99E2, 0xF33E5FB3C4, 0xAE2EABE2A8, 0x1E4F43E470)):
            if top >> i & 1:
                check ^= g
    data += [((check ^ 1) >> shift) & 31 for shift in range(35, -1, -5)]
    return "bitcoincash:" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[v] for v in data)


def token_balance(coin, address):
    data = "0x70a08231" + address[2:].rjust(64, "0")
    return int(rpc("eth_call", {"to": TOKENS[coin][0], "data": data}, "latest"), 16)


def utxos(coin, address):
    if coin in ESPLORA:
        return [(u["txid"], u["vout"], u["value"]) for u in http(f"{ESPLORA[coin]}/address/{address}/utxo")]
    if coin == "BCH":
        r = http(f"{HASKOIN}/address/{address}/unspent?limit=100")
        return [(u["txid"], u["index"], u["value"]) for u in r]
    r = http(f"{CYPHER}/addrs/{address}?unspentOnly=true")
    refs = r.get("txrefs", []) + r.get("unconfirmed_txrefs", [])
    return [(u["tx_hash"], u["tx_output_n"], u["value"]) for u in refs if u.get("tx_output_n", -1) >= 0]


@dataclass
class Account:
    """What the network knows about one address, plus the fee slider range."""
    coin: str
    address: str
    balance: int
    fee_min: float
    fee_max: float
    fee_default: float
    fee_label: str
    coins: list = None      # UTXO chains
    nonce: int = 0          # Ethereum
    tip: int = 0
    gas_coin: str = ""      # balance of the coin that pays fees, for tokens
    nano: tuple = None      # XNO: (frontier hash, frontier block or None, representative)
    pending: list = None    # XNO: incoming sends not yet received, as (hash, amount)
    native: int = 0         # EVM: balance of the coin that pays the gas, in wei
    extra: dict = None      # ZEC, XRP, ADA, GRAM: what else the transaction needs


def xrp(method, **params):
    r = http(XRP_RPC, {"method": method, "params": [params]})["result"]
    if r.get("status") == "error" and r.get("error") != "actNotFound":
        raise RuntimeError(r.get("error_message") or r.get("error"))
    return r


def ton(method, **params):
    r = http(f"{TONCENTER}/{method}?{urllib.parse.urlencode(params)}")
    if not r.get("ok"):
        raise RuntimeError(str(r.get("error", r))[:200])
    return r["result"]


def fetch_new(coin, address):
    if coin == "ZEC":
        r = http(f"{ZEC_API}/dashboards/address/{address}?limit=0,100")
        utxo = (r["data"].get(address) or {}).get("utxo", [])
        unspent = [(u["transaction_hash"], u["index"], u["value"]) for u in utxo]
        a = Account(coin, address, sum(u[2] for u in unspent), 0, 0, 0, "", coins=unspent)
        a.extra = {"height": r["context"]["state"]}
        return a
    if coin == "XRP":
        info = xrp("account_info", account=address, ledger_index="current")
        ledger = xrp("server_info")["info"]["validated_ledger"]
        data = info.get("account_data", {})
        reserve = Decimal(str(ledger["reserve_base_xrp"])) + Decimal(str(ledger["reserve_inc_xrp"])) * data.get("OwnerCount", 0)
        fee = max(20, int(xrp("fee")["drops"]["open_ledger_fee"]))
        a = Account(coin, address, int(data.get("Balance", 0)), 0, 0, 0, "")
        a.extra = {"sequence": data.get("Sequence"), "ledger": ledger["seq"], "fee": min(fee, 10_000),
                   "reserve": int(reserve * 1_000_000)}
        return a
    if coin == "ADA":
        utxo = http(f"{KOIOS}/address_utxos", {"_addresses": [address], "_extended": True})
        plain = [(u["tx_hash"], u["tx_index"], int(u["value"])) for u in utxo if not u.get("asset_list")]
        params = http(f"{KOIOS}/epoch_params?limit=1")[0]
        a = Account(coin, address, sum(u[2] for u in plain), 0, 0, 0, "", coins=plain)
        a.extra = {"a": params["min_fee_a"], "b": params["min_fee_b"], "slot": http(f"{KOIOS}/tip")[0]["abs_slot"]}
        return a
    r = ton("getWalletInformation", address=address)
    a = Account(coin, address, int(r["balance"]), 0, 0, 0, "")
    a.extra = {"seqno": r.get("seqno") or 0, "state": r["account_state"]}
    return a


def fetch(coin, address):
    if coin in ("ZEC", "XRP", "ADA", "GRAM"):
        return fetch_new(coin, address)
    if coin in DUST:
        unspent = utxos(coin, address)
        lo, default, hi = 1, 1, 20
        if coin in ESPLORA:
            f = http(f"{ESPLORA[coin]}/v1/fees/recommended")
            default, hi = f["halfHourFee"], max(20, f["fastestFee"] * 3)
        elif coin == "DOGE":  # koinu per byte; 1000 is the usual minimum
            lo, default, hi = 1000, 2000, 100_000
        unit = "koinu/byte" if coin == "DOGE" else "sat/vB"
        return Account(coin, address, sum(u[2] for u in unspent), lo, hi, default, unit, coins=unspent)
    if coin in ("TRX", "USDT-TRC20"):
        trx = http(f"{TRON}/wallet/getaccount", {"address": address, "visible": True}).get("balance", 0)
        if coin == "TRX":
            return Account(coin, address, trx, 0, 0, 0, "")
        r = http(f"{TRON}/wallet/triggerconstantcontract", {
            "owner_address": address, "contract_address": USDT_TRON, "visible": True,
            "function_selector": "balanceOf(address)", "parameter": tron_hex(address).rjust(64, "0")})
        return Account(coin, address, int(r["constant_result"][0], 16), 15, 200, 100, "TRX max fee",
                       gas_coin=f"{Decimal(trx).scaleb(-6):f} TRX")
    if coin == "SOL":
        lamports = rpc("getBalance", address, url=SOL_RPC)["value"]
        return Account(coin, address, lamports, 0, 1_000_000, 10_000, "priority (micro-lamports per unit)")
    if coin == "XNO":
        info = nano("account_info", account=address, representative="true")
        if "error" in info and "not found" not in info["error"].lower():
            raise RuntimeError(info["error"])
        frontier, block, rep, balance = ZERO32, None, address, 0  # a new account represents itself
        if "frontier" in info:
            frontier, rep, balance = info["frontier"], info["representative"], int(info["balance"])
            contents = nano("block_info", hash=frontier, json_block="true")["contents"]
            if contents["type"] != "state":
                raise RuntimeError("unsupported old Nano block type")
            block = {k: contents[k] for k in ("previous", "representative", "balance", "link")}
        r = nano("receivable", account=address, count="20", source="true", threshold="1", sorting="true")
        if "error" in r:
            raise RuntimeError(r["error"])
        pending = [(h, int(v["amount"])) for h, v in (r.get("blocks") or {}).items()]
        return Account(coin, address, balance, 0, 0, 0, "", nano=(frontier, block, rep), pending=pending)
    network = coin if coin in EVM else "ETH"
    url = EVM[network][0]
    native = int(rpc("eth_getBalance", address, "latest", url=url), 16)
    gwei = int(rpc("eth_gasPrice", url=url), 16) / 1e9
    tip = int(rpc("eth_maxPriorityFeePerGas", url=url), 16)
    nonce = int(rpc("eth_getTransactionCount", address, "pending", url=url), 16)
    a = Account(coin, address, native, round(gwei * 0.8, 3), round(gwei * 4, 3), round(gwei * 1.5, 3),
                "gwei max fee", nonce=nonce, tip=tip, native=native)
    if network == "ETH":  # the maximum has to cover the base fee and the minimum tip
        a.tip = max(tip, MIN_TIP)
        floor = MIN_TIP / 1e9
        a.fee_min = round(gwei + floor, 3)
        a.fee_default = round(2 * gwei + floor, 3)
        a.fee_max = round(max(4 * gwei + floor, 1.0), 3)
    if coin in TOKENS:
        a.balance = token_balance(coin, address)
        a.gas_coin = f"{fmt(native, 'ETH')} ETH"
    return a


def receive_request(acct):
    """XNO: the block that pockets the first pending payment."""
    if not acct.pending:
        raise ValueError("nothing waiting to be received")
    send_hash, amount = acct.pending[0]
    return nano_request(acct, acct.balance + amount, send_hash)


def nano_request(acct, new_balance, link):
    frontier, previous, rep = acct.nano
    req = {"coin": "XNO", "block": {"previous": frontier, "representative": rep,
                                    "balance": str(new_balance), "link": link}}
    if previous:
        req["previous_block"] = previous
    return req


def sol_fee(price):
    return 5000 + (int(price) * 1000 + 999_999) // 1_000_000


def tx_size(coin, n_in, n_out):
    if coin in ("BTC", "LTC"):
        return 11 + 68 * n_in + 43 * n_out  # 43 covers the largest output type
    return 10 + 148 * n_in + 34 * n_out


def select(acct, amount, rate):
    """Picks inputs, largest first. amount None sends everything. Returns (inputs, amount, change, fee)."""
    picked, total = [], 0
    for u in sorted(acct.coins, key=lambda u: -u[2])[:20]:
        picked.append(u)
        total += u[2]
        if amount is None:
            continue
        fee = int(rate * tx_size(acct.coin, len(picked), 2) + 0.999)
        if total >= amount + fee:
            change = total - amount - fee
            if change < DUST[acct.coin]:
                return picked, amount, 0, total - amount
            return picked, amount, change, fee
    if amount is None and picked:
        fee = int(rate * tx_size(acct.coin, len(picked), 1) + 0.999)
        if total - fee >= DUST[acct.coin]:
            return picked, total - fee, 0, fee
    raise ValueError("not enough funds for amount + fee")


TON_RESERVE = 10_000_000  # 0.01 GRAM kept aside for the network fee


def zec_select(acct, amount):
    """Fee set by ZIP-317: 5000 zatoshis per input or output, at least two."""
    picked, total = [], 0
    for u in sorted(acct.coins, key=lambda u: -u[2])[:20]:
        picked.append(u)
        total += u[2]
        if amount is not None:
            fee = 5000 * max(2, len(picked))
            if total >= amount + fee:
                change = total - amount - fee
                return picked, amount, (change if change >= 5000 else 0), (fee if change >= 5000 else fee + change)
    if amount is None and picked:
        fee = 5000 * max(2, len(picked))
        if total > fee:
            return picked, total - fee, 0, fee
    raise ValueError("not enough funds for amount + fee")


ADA_MIN = 1_000_000  # an output smaller than about 1 ADA is rejected by the network


def ada_select(acct, amount):
    def fee_for(n_in, n_out):
        return acct.extra["a"] * (200 + 45 * n_in + 75 * n_out) + acct.extra["b"]

    picked, total = [], 0
    for u in sorted(acct.coins, key=lambda u: -u[2])[:20]:
        picked.append(u)
        total += u[2]
        if amount is not None:
            change = total - amount - fee_for(len(picked), 2)
            if change >= ADA_MIN:
                return picked, amount, change, fee_for(len(picked), 2)
            left = total - amount - fee_for(len(picked), 1)
            if 0 <= left < ADA_MIN:  # too small to get back as change
                return picked, amount, 0, total - amount
    if amount is None and picked:
        fee = fee_for(len(picked), 1)
        if total - fee >= ADA_MIN:
            return picked, total - fee, 0, fee
    raise ValueError("not enough funds for amount + fee (ADA needs at least 1 ADA per payment)")


def new_fee_text(acct):
    """XRP and GRAM; ZEC and ADA fees are calculated from the inputs."""
    return f"{fmt(acct.extra['fee'], 'XRP')} XRP" if acct.coin == "XRP" else "about 0.01 GRAM"


def build_new(acct, to, amount, memo):
    coin, extra = acct.coin, acct.extra
    if coin in ("ZEC", "ADA"):
        picked, amount, change, fee = (zec_select if coin == "ZEC" else ada_select)(acct, amount)
        outputs = [{"address": to, "amount": amount}]
        if change:
            outputs.append({"address": acct.address, "amount": change})
        if coin == "ZEC":
            inputs = [{"txid": t, "vout": v, "amount": a} for t, v, a in picked]
            req = {"coin": coin, "inputs": inputs, "outputs": outputs, "expiry_height": extra["height"] + 200}
        else:
            if amount < ADA_MIN:
                raise ValueError("the smallest ADA payment is about 1 ADA")
            inputs = [{"txid": t, "index": i} for t, i, _ in picked]
            req = {"coin": coin, "inputs": inputs, "outputs": outputs, "fee": fee, "ttl": extra["slot"] + 7200}
        return req, f"{fmt(fee, coin)} {coin}"

    if coin == "XRP":
        if extra["sequence"] is None:
            raise ValueError("this address is not active yet: it needs a first payment of at least 1 XRP")
        spendable = acct.balance - extra["reserve"] - extra["fee"]
        amount = spendable if amount is None else amount
        if not 0 < amount <= spendable:
            raise ValueError(f"not enough funds: {fmt(max(spendable, 0), coin)} XRP can be sent "
                             f"({fmt(extra['reserve'], coin)} XRP must stay as the account reserve)")
        req = {"coin": coin, "to": to, "amount": amount, "fee": extra["fee"], "sequence": extra["sequence"],
               "last_ledger": extra["ledger"] + 60}
        if memo:
            if not (memo.isascii() and memo.isdigit() and int(memo) < 2 ** 32):
                raise ValueError("the destination tag is a number")
            req["destination_tag"] = int(memo)
        dest = xrp("account_info", account=to, ledger_index="current")
        if "account_data" not in dest:
            if amount < 1_000_000:
                raise ValueError("that address is new: the first payment to it must be at least 1 XRP")
        elif dest["account_data"].get("Flags", 0) & 0x00020000 and not memo:
            raise ValueError("this recipient requires a destination tag. Without it the money may be lost.")
        return req, f"{fmt(extra['fee'], coin)} XRP"

    if extra["state"] == "frozen":
        raise ValueError("this wallet is frozen on the network")
    send_all = amount is None
    if not send_all and amount + TON_RESERVE > acct.balance:
        raise ValueError("not enough funds: keep about 0.01 GRAM for the fee")
    if acct.balance <= TON_RESERVE:
        raise ValueError("balance is too small to pay the fee")
    if to.startswith("EQ") and ton("getAddressInformation", address=to)["state"] != "active":
        raise ValueError("that EQ... address is not active, the money would bounce back. Ask for the UQ... form.")
    req = {"coin": coin, "to": to, "amount": 0 if send_all else amount, "seqno": extra["seqno"],
           "valid_until": int(time.time()) + 600}
    if send_all:
        req["all"] = True
    if memo:
        if len(memo.encode()) > 100:
            raise ValueError("the memo is too long")
        req["memo"] = memo
    return req, "about 0.01 GRAM"


def summary(acct, amount_text, rate):
    """Amount, fee and total as shown before signing."""
    coin, text = acct.coin, amount_text.strip()
    send_all = text.lower() == "max"
    amount = None if send_all or not text else to_units(text, coin)

    def show(units, c=coin):
        small = SMALL_UNIT.get(c)
        return f"{fmt(units, c)} {c.split('-')[0]}" + (f"  =  {units:,} {small}" if small else "")

    if coin in ("ZEC", "ADA", "XRP", "GRAM"):
        if amount is None and not send_all:
            return "Enter an amount to see the fee"
        if coin in ("ZEC", "ADA"):
            _, amount, _, fee = (zec_select if coin == "ZEC" else ada_select)(acct, amount)
            return f"Send:  {show(amount)}\nFee:    {show(fee)}"
        return f"Send:  {'everything that can be sent' if send_all else show(amount)}\nFee:    {new_fee_text(acct)}"

    if coin in DUST:
        if amount is None and not send_all:
            return "Enter an amount to see the fee"
        _, amount, _, fee = select(acct, amount, rate)
        return f"Send:   {show(amount)}\nFee:     {show(fee)}\nTotal:  {show(amount + fee)}"

    shown = show(acct.balance if send_all else amount) if send_all or amount else "—"
    if coin == "XNO":
        return f"Send:  {shown}\nFee:    none"
    if coin == "TRX":
        return f"Send:  {shown}\nFee:    free bandwidth, or about 1 TRX" + ("  (Max keeps 1.5 TRX back)" if send_all else "")
    if coin == "SOL":
        fee = sol_fee(rate)
        if send_all:
            shown = show(max(acct.balance - fee, 0))
        return f"Send:  {shown}\nFee:    {show(fee)}"
    if coin == "USDT-TRC20":
        return f"Send:  {shown}\nFee:    up to {rate:g} TRX"
    fee = int(rate * 1e9) * (21000 if coin in EVM else 65000)  # typical gas
    if coin in EVM and send_all:
        shown = show(max(acct.balance - fee, 0))
    return f"Send:  {shown}\nFee:    about {show(fee, coin if coin in EVM else 'ETH')} at most"


def build(acct, to, amount_text, rate, memo=""):
    """Returns (request for the device, human readable fee). amount_text 'max' sends everything."""
    coin = acct.coin
    send_all = amount_text.strip().lower() == "max"
    amount = None if send_all else to_units(amount_text, coin)
    if coin in ("ZEC", "ADA", "XRP", "GRAM"):
        return build_new(acct, to, amount, memo)
    if coin in DUST:
        picked, amount, change, fee = select(acct, amount, rate)
        if amount < DUST[coin]:
            raise ValueError("amount is below the network minimum")
        inputs = []
        for txid, vout, value in picked:
            i = {"txid": txid, "vout": vout}
            if coin == "DOGE":
                i["prev_tx"] = http(f"{CYPHER}/txs/{txid}?includeHex=true&limit=1")["hex"]
            else:
                i["amount"] = value
            inputs.append(i)
        outputs = [{"address": to, "amount": amount}]
        if change:
            outputs.append({"address": acct.address, "amount": change})
        return {"coin": coin, "inputs": inputs, "outputs": outputs}, f"{fmt(fee, coin)} {coin}"

    if not send_all and amount > acct.balance:
        raise ValueError("not enough funds")
    amount = acct.balance if send_all else amount
    if amount <= 0:
        raise ValueError("balance is empty")
    if coin == "XNO":
        return nano_request(acct, acct.balance - amount, nano_key(to)), "none"
    if coin == "SOL":
        fee = sol_fee(rate)
        if send_all:
            amount = acct.balance - fee
        if amount <= 0 or amount + fee > acct.balance:
            raise ValueError("not enough funds for amount + fee")
        blockhash = rpc("getLatestBlockhash", url=SOL_RPC)["value"]["blockhash"]
        return {"coin": coin, "to": to, "amount": amount, "recent_blockhash": blockhash,
                "priority_fee": int(rate)}, f"{fmt(fee, coin)} SOL"
    if coin == "TRX":
        if send_all:
            amount -= 1_500_000  # left for the network fee
        if amount <= 0:
            raise ValueError("not enough funds for amount + fee")
        r = http(f"{TRON}/wallet/createtransaction",
                 {"owner_address": acct.address, "to_address": to, "amount": amount, "visible": True})
        if "raw_data_hex" not in r:
            raise RuntimeError(str(r.get("Error", r))[:200])
        return {"coin": coin, "raw_data_hex": r["raw_data_hex"], "tron_tx": r}, "about 1 TRX at most"
    if coin == "USDT-TRC20":
        limit = int(rate * 1_000_000)
        r = http(f"{TRON}/wallet/triggersmartcontract", {
            "owner_address": acct.address, "contract_address": USDT_TRON, "visible": True,
            "function_selector": "transfer(address,uint256)", "fee_limit": limit, "call_value": 0,
            "parameter": tron_hex(to).rjust(64, "0") + f"{amount:064x}"})
        if "transaction" not in r:
            raise RuntimeError(str(r.get("result", r))[:200])
        tx = r["transaction"]
        return {"coin": coin, "raw_data_hex": tx["raw_data_hex"], "tron_tx": tx}, f"up to {rate:g} TRX"

    network = coin if coin in EVM else "ETH"
    url, chain_id = EVM[network]
    max_fee = int(rate * 1e9)
    req = {"coin": coin, "chainId": chain_id, "nonce": acct.nonce, "to": to,
           "maxFeePerGas": str(max_fee), "maxPriorityFeePerGas": str(min(acct.tip, max_fee))}
    if coin in TOKENS:
        data = "0xa9059cbb" + to[2:].lower().rjust(64, "0") + f"{amount:064x}"
        call = {"from": acct.address, "to": TOKENS[coin][0], "data": data}
        def need_eth(gas_units):
            if acct.native < gas_units * max_fee:
                raise ValueError(f"not enough ETH for the fee: need about {fmt(gas_units * max_fee, 'ETH')} ETH, "
                                 f"this account has {fmt(acct.native, 'ETH')}. Send ETH to this same address first.")
        need_eth(65_000)  # typical transfer, checked before asking the node
        gas = int(rpc("eth_estimateGas", call, url=url), 16) * 12 // 10
        need_eth(gas)
        req.update(gas=gas, amount=str(amount))
    else:
        gas = int(rpc("eth_estimateGas", {"from": acct.address, "to": to, "value": "0x1"}, url=url), 16)
        if gas > 21000:
            gas = gas * 12 // 10  # the recipient is a contract
        if send_all:
            amount = acct.balance - gas * max_fee
        if amount <= 0 or amount + gas * max_fee > acct.balance:
            raise ValueError("not enough funds for amount + fee")
        req.update(gas=gas, value=str(amount))
    return req, f"up to {fmt(gas * max_fee, network)} {network}"


def broadcast(signed):
    coin = signed["coin"]
    if coin == "ZEC":
        r = http(f"{ZEC_API}/push/transaction", urllib.parse.urlencode({"data": signed["signed_tx"]}).encode(),
                 content_type="application/x-www-form-urlencoded")
        return r["data"]["transaction_hash"]
    if coin == "XRP":
        r = xrp("submit", tx_blob=signed["signed_tx"])
        if r.get("engine_result") not in ("tesSUCCESS", "terQUEUED"):
            raise RuntimeError(f"{r.get('engine_result')}: {r.get('engine_result_message')}")
        return signed["txid"]
    if coin == "ADA":
        http(f"{KOIOS}/submittx", bytes.fromhex(signed["signed_tx"]), content_type="application/cbor")
        return signed["txid"]
    if coin == "GRAM":
        r = http(f"{TONCENTER}/sendBocReturnHash", {"boc": signed["signed_tx"]})
        if not r.get("ok"):
            raise RuntimeError(str(r.get("error", r))[:200])
        return signed["txid"]
    if coin in ESPLORA:
        return http(f"{ESPLORA[coin]}/tx", signed["signed_tx"].encode(), raw=True)
    if coin == "BCH":
        return http(f"{HASKOIN}/transactions", signed["signed_tx"].encode())["txid"]
    if coin == "DOGE":
        return http(f"{CYPHER}/txs/push", {"tx": signed["signed_tx"]})["tx"]["hash"]
    if coin == "SOL":
        return rpc("sendTransaction", signed["signed_tx"], {"encoding": "base64"}, url=SOL_RPC)
    if coin == "XNO":
        block = signed["block"]
        receive = "previous_block" not in signed or int(block["balance"]) > int(signed["previous_block"]["balance"])
        account = signed["account_address"]
        root = nano_key(account) if block["previous"] == ZERO32 else block["previous"]
        work = nano_work(root, "fffffe0000000000" if receive else "fffffff800000000")
        r = nano("process", json_block="true", subtype="receive" if receive else "send", block={
            "type": "state", "account": account, **block, "signature": signed["signature"], "work": work})
        if "hash" not in r:
            raise RuntimeError(str(r.get("error", r))[:200])
        return r["hash"]
    if coin in ("TRX", "USDT-TRC20"):
        r = http(f"{TRON}/wallet/broadcasttransaction", {**signed["tron_tx"], "signature": signed["signature"]})
        if not r.get("result"):
            raise RuntimeError(str(r)[:200])
        return signed["txID"]
    return rpc("eth_sendRawTransaction", signed["signed_tx"], url=EVM[coin if coin in EVM else "ETH"][0])


EXPLORERS = {  # transaction page, address page
    "BTC": ("https://mempool.space/tx/{}", "https://mempool.space/address/{}"),
    "LTC": ("https://litecoinspace.org/tx/{}", "https://litecoinspace.org/address/{}"),
    "BCH": ("https://blockchair.com/bitcoin-cash/transaction/{}", "https://blockchair.com/bitcoin-cash/address/{}"),
    "DOGE": ("https://blockchair.com/dogecoin/transaction/{}", "https://blockchair.com/dogecoin/address/{}"),
    "ETH": ("https://etherscan.io/tx/{}", "https://etherscan.io/address/{}"),
    "BNB": ("https://bscscan.com/tx/{}", "https://bscscan.com/address/{}"),
    "POL": ("https://polygonscan.com/tx/{}", "https://polygonscan.com/address/{}"),
    "AVAX": ("https://snowtrace.io/tx/{}", "https://snowtrace.io/address/{}"),
    "SOL": ("https://solscan.io/tx/{}", "https://solscan.io/account/{}"),
    "XNO": ("https://nanolooker.com/block/{}", "https://nanolooker.com/account/{}"),
    "TRX": ("https://tronscan.org/#/transaction/{}", "https://tronscan.org/#/address/{}"),
    "ZEC": ("https://blockchair.com/zcash/transaction/{}", "https://blockchair.com/zcash/address/{}"),
    "XRP": ("https://livenet.xrpl.org/transactions/{}", "https://livenet.xrpl.org/accounts/{}"),
    "ADA": ("https://cardanoscan.io/transaction/{}", "https://cardanoscan.io/address/{}"),
    "GRAM": ("https://tonviewer.com/transaction/{}", "https://tonviewer.com/{}"),
}


def explorer(coin, value, address=False):
    base = "TRX" if coin == "USDT-TRC20" else "ETH" if coin in TOKENS else coin
    return EXPLORERS[base][address].format(urllib.parse.quote(value, safe=":"))
