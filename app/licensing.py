import hashlib, hmac, os, requests
from .db import get_setting, set_settings

SECRET = os.environ.get("HNG_LICENSE_SECRET", "HNG-2026-KENYA-PRO-SIGNING-SALT").encode()

def make_pro_key(customer_id: str) -> str:
    tag = hashlib.sha256(customer_id.strip().lower().encode()).hexdigest()[:8].upper()
    sig = hmac.new(SECRET, tag.encode(), hashlib.sha256).hexdigest()[:10].upper()
    return f"HNG-PRO-{tag}-{sig}"

def verify_key(key: str) -> tuple[bool, str]:
    k = key.strip()
    if k.startswith("HNG-PRO-") and len(k.split("-")) == 4:
        _, _, tag, sig = k.split("-")
        expected = hmac.new(SECRET, tag.encode(), hashlib.sha256).hexdigest()[:10].upper()
        if hmac.compare_digest(sig, expected):
            return True, "HomeNetGuard Pro activated (Offline License)."
    try:
        r = requests.post("https://lemonsqueezy.com", data={"license_key": k, "instance_name": "HomeNetGuard"}, timeout=6)
        if r.status_code == 200 and r.json().get("activated"):
            return True, "HomeNetGuard Pro activated via Lemon Squeezy."
    except Exception:
        pass
    return False, "Invalid or inactive license key."

def is_pro() -> bool:
    k = get_setting("pro_key", "")
    if not k: return False
    return verify_key(k)[0] if k.startswith("HNG-PRO-") else (get_setting("pro_verified") == "1")
