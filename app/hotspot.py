import base64, json, secrets, urllib.request
from datetime import datetime
from .db import get_db, get_setting

CURRENCIES = {
    "USD": ("$", {"1h": ("1 Hour Pass", 2, 60), "24h": ("24 Hours Pass", 5, 1440), "7d": ("7 Days Unlimited", 15, 10080)}),
    "KES": ("KES ", {"1h": ("1 Hour Access", 30, 60), "24h": ("24 Hours Pass", 100, 1440), "7d": ("7 Days Unlimited", 500, 10080)}),
    "EUR": ("€", {"1h": ("1 Hour Pass", 2, 60), "24h": ("24 Hours Pass", 5, 1440), "7d": ("7 Days Unlimited", 14, 10080)}),
    "GBP": ("£", {"1h": ("1 Hour Pass", 2, 60), "24h": ("24 Hours Pass", 4, 1440), "7d": ("7 Days Unlimited", 12, 10080)}),
}

def get_plans():
    cur = get_setting("hs_currency", "USD").upper()
    return CURRENCIES.get(cur, CURRENCIES["USD"])

def ensure_hotspot():
    c = get_db()
    c.execute("CREATE TABLE IF NOT EXISTS vouchers(code TEXT PRIMARY KEY, mins INTEGER, used_by TEXT, created_at TEXT)")
    c.commit(); c.close()

def make_voucher(mins: int) -> str:
    ensure_hotspot(); code = "WIFI-" + secrets.token_hex(2).upper()
    c = get_db(); c.execute("INSERT INTO vouchers(code,mins,used_by,created_at) VALUES(?,?,?,?)", (code, mins, "", datetime.now().strftime("%Y-%m-%d %H:%M"))); c.commit(); c.close()
    return code

def stk_push(phone: str, amount: int, ref: str):
    ck, cs, sc, pk, cb = [get_setting(k) for k in ("mpesa_key","mpesa_secret","mpesa_shortcode","mpesa_passkey","mpesa_callback")]
    if not (ck and cs and sc and pk): return False, "Mobile Money API not configured. Use Card Checkout or a Voucher Code."
    p = "254" + phone.lstrip("+").lstrip("0") if phone.startswith("254") else phone
    ts = datetime.now().strftime("%Y%m%d%H%M%S")
    pw = base64.b64encode(f"{sc}{pk}{ts}".encode()).decode()
    auth = base64.b64encode(f"{ck}:{cs}".encode()).decode()
    tok_req = urllib.request.Request("https://safaricom.co.ke", headers={"Authorization": f"Basic {auth}"})
    tok = json.loads(urllib.request.urlopen(tok_req, timeout=8).read().decode())["access_token"]
    body = json.dumps({"BusinessShortCode": sc, "Password": pw, "Timestamp": ts, "TransactionType": "CustomerPayBillOnline", "Amount": amount, "PartyA": p, "PartyB": sc, "PhoneNumber": p, "CallBackURL": cb or "https://example.com", "AccountReference": ref, "TransactionDesc": "WiFi Pass"}).encode()
    req = urllib.request.Request("https://safaricom.co.ke", data=body, headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
    res = json.loads(urllib.request.urlopen(req, timeout=10).read().decode())
    return (res.get("ResponseCode") == "0"), res.get("CustomerMessage", "Payment prompt sent to your phone.")
