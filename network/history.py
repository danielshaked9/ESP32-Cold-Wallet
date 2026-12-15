"""Past transactions of one address, both directions, from the same public services.

Every entry: txid, time (unix seconds, 0 if not yet confirmed), direction "in" or "out",
from, to, amount (in the coin's smallest unit).
"""
import base64
import calendar
import hashlib
import time
import urllib.parse

import chains

BLOCKSCOUT = "https://eth.blockscout.com/api/v2"
ROUTESCAN = "https://api.routescan.io/v2/network/mainnet/evm/43114/etherscan/api"
TONCENTER3 = "https://toncenter.com/api/v3"
NO_HISTORY = ("BNB", "POL")  # no free service lists their transactions
_transfers = {}


def entry(txid, when, direction, sender, recipient, amount):
    return {"txid": txid, "time": int(when or 0), "direction": direction,
            "from": sender or "", "to": recipient or "", "amount": int(amount)}


def iso(text):
    return calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")) if text else 0


def from_utxo(own, txid, when, inputs, outputs):
    """inputs and outputs are (address, units). Returns one entry, or None if own is not involved."""
    others = [(a, v) for a, v in outputs if a != own and a]
    mine = sum(v for a, v in outputs if a == own)
    if any(a == own for a, _ in inputs):
        if not others:  # sent to itself
            return entry(txid, when, "out", own, own, mine)
        main = max(others, key=lambda o: o[1])[0]
        return entry(txid, when, "out", own, main, sum(v for _, v in others))
    if mine:
        return entry(txid, when, "in", next((a for a, _ in inputs if a), ""), own, mine)
    return None


def by_sender(own, txid, when, sender, recipient, amount, same=str):
    """For account chains. Returns a list with zero, one or two (sent to itself) entries."""
    found = []
    if int(amount) > 0:  # zero-value transfers are used to plant look-alike addresses
        if same(sender or "") == same(own):
            found.append(entry(txid, when, "out", sender, recipient, amount))
        if same(recipient or "") == same(own):
            found.append(entry(txid, when, "in", sender, recipient, amount))
    return found


def esplora(coin, address):
    out = []
    for t in chains.http(f"{chains.ESPLORA[coin]}/address/{address}/txs"):
        inputs = [(p.get("scriptpubkey_address"), p["value"]) for p in (v.get("prevout") for v in t["vin"]) if p]
        outputs = [(o.get("scriptpubkey_address"), o["value"]) for o in t["vout"]]
        out.append(from_utxo(address, t["txid"], t["status"].get("block_time"), inputs, outputs))
    return out


def bch(address):
    out = []
    for t in chains.http(f"{chains.HASKOIN}/address/{address}/transactions/full?limit=50"):
        inputs = [(i.get("address"), i.get("value", 0)) for i in t["inputs"]]
        outputs = [(o.get("address"), o["value"]) for o in t["outputs"]]
        out.append(from_utxo(address, t["txid"], t.get("time"), inputs, outputs))
    return out


def doge(address):
    one = lambda x: (x.get("addresses") or [None])[0]
    out = []
    for t in chains.http(f"{chains.CYPHER}/addrs/{address}/full?limit=50").get("txs", []):
        inputs = [(one(i), i.get("output_value", 0)) for i in t["inputs"]]
        outputs = [(one(o), o["value"]) for o in t["outputs"]]
        out.append(from_utxo(address, t["hash"], iso(t.get("confirmed")), inputs, outputs))
    return out


def ether(address):
    hash_of = lambda x: (x or {}).get("hash", "")
    out = []
    for t in chains.http(f"{BLOCKSCOUT}/addresses/{address}/transactions")["items"]:
        if t.get("status") != "error":
            out += by_sender(address, t["hash"], iso(t.get("timestamp")), hash_of(t.get("from")),
                             hash_of(t.get("to")), t.get("value") or 0, str.lower)
    try:  # payments made by a contract, e.g. some exchange withdrawals
        for t in chains.http(f"{BLOCKSCOUT}/addresses/{address}/internal-transactions")["items"]:
            if t.get("success", True) and hash_of(t.get("from")).lower() != address.lower():
                out += by_sender(address, t["transaction_hash"], iso(t.get("timestamp")), hash_of(t.get("from")),
                                 hash_of(t.get("to")), t.get("value") or 0, str.lower)
    except (RuntimeError, OSError):
        pass  # that list is often slow; the normal transfers are already here
    return out


def token_transfers(address):
    """The latest transfers of all tokens, reused for a minute. Asking the service for one token
    at a time is too slow, so the sorting is done here."""
    when, items = _transfers.get(address, (0, []))
    if time.time() - when > 60:
        url = f"{BLOCKSCOUT}/addresses/{address}/token-transfers?type=ERC-20"
        items, more = [], ""
        for _ in range(3):  # pages of 50: unwanted tokens sent to you take up places too
            r = chains.http(url + more)
            items += r["items"]
            if not r.get("next_page_params"):
                break
            more = "&" + urllib.parse.urlencode(r["next_page_params"])
        _transfers[address] = time.time(), items
    return items


def erc20(coin, address):
    contract = chains.TOKENS[coin][0].lower()  # anyone can make a fake token with the same name
    out = []
    for t in token_transfers(address):
        token = t["token"].get("address_hash") or t["token"].get("address") or ""
        if token.lower() == contract:
            out += by_sender(address, t["transaction_hash"], iso(t.get("timestamp")), t["from"]["hash"],
                             t["to"]["hash"], (t.get("total") or {}).get("value") or 0, str.lower)
    return out


def avax(address):
    r = chains.http(f"{ROUTESCAN}?module=account&action=txlist&address={address}&page=1&offset=50&sort=desc")
    if not isinstance(r.get("result"), list):
        raise RuntimeError(str(r.get("message"))[:200])
    out = []
    for t in r["result"]:
        if t.get("isError") != "1":
            out += by_sender(address, t["hash"], t["timeStamp"], t["from"], t["to"], t["value"], str.lower)
    return out


def tron_address(hex41):
    raw = bytes.fromhex(hex41)
    raw += hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    n, text = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        text = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[r] + text
    return text


def trx(address):
    out = []
    for t in chains.http(f"{chains.TRON}/v1/accounts/{address}/transactions?limit=50")["data"]:
        contract = (t.get("raw_data") or {}).get("contract", [{}])[0]
        if contract.get("type") != "TransferContract" or t["ret"][0].get("contractRet") != "SUCCESS":
            continue
        v = contract["parameter"]["value"]
        out += by_sender(address, t["txID"], t["block_timestamp"] // 1000, tron_address(v["owner_address"]),
                         tron_address(v["to_address"]), v["amount"])
    return out


def trc20(address):
    url = f"{chains.TRON}/v1/accounts/{address}/transactions/trc20?limit=50&contract_address={chains.USDT_TRON}"
    out = []
    for t in chains.http(url)["data"]:
        if t.get("type") == "Transfer" and t["token_info"]["address"] == chains.USDT_TRON:
            out += by_sender(address, t["transaction_id"], t["block_timestamp"] // 1000, t["from"], t["to"], t["value"])
    return out


def sol(address, known):
    out = []
    signatures = chains.rpc("getSignaturesForAddress", address, {"limit": 20}, url=chains.SOL_RPC)
    for s in [s for s in signatures if s["signature"] not in known and not s.get("err")][:8]:
        time.sleep(0.4)  # the public node limits how fast we may ask
        t = chains.rpc("getTransaction", s["signature"],
                       {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 1}, url=chains.SOL_RPC)
        if not t:
            continue
        keys = [k["pubkey"] for k in t["transaction"]["message"]["accountKeys"]]
        change = [b - a for a, b in zip(t["meta"]["preBalances"], t["meta"]["postBalances"])]
        mine = change[keys.index(address)]
        if keys[0] == address:
            mine += t["meta"]["fee"]  # show the fee separately from the amount
        if mine > 0:
            sender = keys[change.index(min(change))]
            out.append(entry(s["signature"], s.get("blockTime"), "in", sender, address, mine))
        elif mine < 0:
            recipient = keys[change.index(max(change))]
            out.append(entry(s["signature"], s.get("blockTime"), "out", address, recipient, -mine))
    return out


def xno(address):
    r = chains.nano("account_history", account=address, count="50")
    if "error" in r:
        if "not found" in r["error"].lower():
            return []
        raise RuntimeError(r["error"])
    out = []
    for t in r.get("history") or []:
        if t.get("type") in ("send", "receive"):
            sent = t["type"] == "send"
            out.append(entry(t["hash"], t.get("local_timestamp"), "out" if sent else "in",
                             address if sent else t["account"], t["account"] if sent else address, t["amount"]))
    return out


def xrp(address):
    out = []
    for item in chains.xrp("account_tx", account=address, limit=50).get("transactions", []):
        tx, meta = item.get("tx_json") or item.get("tx") or {}, item.get("meta") or {}
        amount = meta.get("delivered_amount")
        # amounts that are not plain text are other currencies issued on the XRP ledger
        if (tx.get("TransactionType") == "Payment" and meta.get("TransactionResult") == "tesSUCCESS"
                and isinstance(amount, str) and amount.isdigit()):
            out += by_sender(address, item.get("hash") or tx.get("hash"), tx.get("date", 0) + 946684800,
                             tx["Account"], tx["Destination"], amount)
    return out


def zec(address, known):
    data = chains.http(f"{chains.ZEC_API}/dashboards/address/{address}?limit=20,0&transaction_details=true")["data"]
    out, looked = [], 0
    for t in (data.get(address) or {}).get("transactions", []):
        txid, change = t["hash"], int(t["balance_change"])
        if txid in known or not change:
            continue
        when = calendar.timegm(time.strptime(t["time"], "%Y-%m-%d %H:%M:%S")) if t.get("time") else 0
        found = None
        if looked < 5:  # one more request each to learn the other side
            looked += 1
            try:
                time.sleep(1)
                d = chains.http(f"{chains.ZEC_API}/dashboards/transaction/{txid}")["data"][txid]
                found = from_utxo(address, txid, when, [(i["recipient"], i["value"]) for i in d["inputs"]],
                                  [(o["recipient"], o["value"]) for o in d["outputs"]])
            except (RuntimeError, OSError, KeyError):
                pass
        out.append(found or (entry(txid, when, "in", "", address, change) if change > 0
                             else entry(txid, when, "out", address, "", -change)))
    return out


def ada(address, known):
    listed = chains.http(f"{chains.KOIOS}/address_txs", {"_addresses": [address]})
    new = [t["tx_hash"] for t in sorted(listed, key=lambda t: -t["block_time"]) if t["tx_hash"] not in known][:20]
    if not new:
        return []
    side = lambda x: (x["payment_addr"]["bech32"], int(x["value"]))
    return [from_utxo(address, t["tx_hash"], t["tx_timestamp"], list(map(side, t["inputs"])),
                      list(map(side, t["outputs"])))
            for t in chains.http(f"{chains.KOIOS}/tx_info", {"_tx_hashes": new, "_inputs": True})]


def gram(address):
    r = chains.http(f"{TONCENTER3}/transactions?{urllib.parse.urlencode({'account': address, 'limit': 50})}")
    book = r.get("address_book", {})
    name = lambda raw: (book.get(raw) or {}).get("user_friendly") or raw
    out = []
    for t in r.get("transactions", []):
        msg = t.get("in_msg") or {}
        # the same hash the device reports as txid for the messages it signs
        txid = base64.b64decode(msg.get("hash") or t["hash"]).hex()
        aborted = (t.get("description") or {}).get("aborted")
        if msg.get("source"):  # money arriving, unless it was sent straight back
            if int(msg.get("value") or 0) and not msg.get("bounced") and not (aborted and msg.get("bounce")):
                out.append(entry(txid, t["now"], "in", name(msg["source"]), address, msg["value"]))
        else:  # our own signed message: what it paid out
            for o in t.get("out_msgs", []):
                if int(o.get("value") or 0):
                    out.append(entry(txid, t["now"], "out", address, name(o.get("destination")), o["value"]))
    return out


def fetch(coin, address, known=()):
    """known: txids already stored, so that their details are not asked for again."""
    if coin in NO_HISTORY:
        raise RuntimeError(f"no free service lists {coin} transactions")
    if coin in chains.ESPLORA:
        found = esplora(coin, address)
    elif coin in chains.TOKENS:
        found = erc20(coin, address)
    elif coin in ("SOL", "ZEC", "ADA"):
        found = {"SOL": sol, "ZEC": zec, "ADA": ada}[coin](address, known)
    else:
        found = {"BCH": bch, "DOGE": doge, "ETH": ether, "AVAX": avax, "TRX": trx, "USDT-TRC20": trc20,
                 "XNO": xno, "XRP": xrp, "GRAM": gram}[coin](address)
    return [e for e in found if e]
