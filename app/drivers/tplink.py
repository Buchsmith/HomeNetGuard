import base64, hashlib, re, requests
from .base import BaseRouterDriver

class TpLinkDriver(BaseRouterDriver):
    """Driver for TP-Link Archer / TL-WR series routers (userRpm / Access Control)."""
    def __init__(self, host="192.168.0.1", username="admin", password=""):
        super().__init__(host, username or "admin", password)
        self.base = f"http://{host}"
        self.sess = requests.Session()
        auth_b64 = base64.b64encode(f"{self.username}:{hashlib.md5(self.password.encode()).hexdigest()}".encode()).decode()
        self.sess.cookies.set("Authorization", f"Basic {auth_b64}", domain=host, path="/")

    def test_connection(self):
        try:
            r = self.sess.get(f"{self.base}/userRpm/WlanMacFilterRpm.htm", headers={"Referer": f"{self.base}/"}, timeout=6)
            return (True, f"Connected to TP-Link at {self.host}.") if r.status_code == 200 and "wlanMacFilter" in r.text else (False, "TP-Link MAC filter page not found—use Universal Mode.")
        except Exception as e:
            return False, f"TP-Link error: {e}"

    def get_blocked_macs(self):
        r = self.sess.get(f"{self.base}/userRpm/WlanMacFilterRpm.htm", headers={"Referer": f"{self.base}/"}, timeout=6)
        return {m.lower().replace("-", ":") for m in re.findall(r"(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}", r.text)}

    def block_mac(self, mac: str) -> bool:
        tp = mac.upper().replace(":", "-")
        self.sess.get(f"{self.base}/userRpm/WlanMacFilterRpm.htm", params={"Mac": tp, "Desc": "HomeNetGuard", "entryEnabled": "1", "Changed": "0", "SelIndex": "0", "Page": "1", "Save": "Save"}, headers={"Referer": f"{self.base}/userRpm/WlanMacFilterRpm.htm"}, timeout=6)
        return mac.lower() in self.get_blocked_macs()

    def unblock_mac(self, mac: str) -> bool:
        tp = mac.upper().replace(":", "-")
        r = self.sess.get(f"{self.base}/userRpm/WlanMacFilterRpm.htm", headers={"Referer": f"{self.base}/"}, timeout=6)
        entries = re.findall(r'"([0-9A-F-]{17})"', r.text)
        if tp in entries:
            self.sess.get(f"{self.base}/userRpm/WlanMacFilterRpm.htm", params={"Del": entries.index(tp), "Page": "1"}, headers={"Referer": f"{self.base}/userRpm/WlanMacFilterRpm.htm"}, timeout=6)
        return mac.lower() not in self.get_blocked_macs()
