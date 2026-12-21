import hashlib, hmac, os
from .db import get_setting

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
            return True, "HomeNetGuard Pro activated!"
    return False, "Invalid license key."

def is_pro() -> bool:
    return verify_key(get_setting("pro_key", ""))[0]
