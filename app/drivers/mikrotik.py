import requests
from .base import BaseRouterDriver

class MikroTikDriver(BaseRouterDriver):
    """Driver for MikroTik RouterOS v7+ REST API (192.168.88.1)."""
    def __init__(self, host="192.168.88.1", username="admin", password=""):
        super().__init__(host, username or "admin", password)
        self.api = f"http://{host}/rest"
        self.auth = (self.username, self.password)

    def test_connection(self):
        try:
            r = requests.get(f"{self.api}/system/resource", auth=self.auth, timeout=6)
            return (True, f"Connected to MikroTik at {self.host}.") if r.status_code == 200 else (False, f"MikroTik HTTP {r.status_code}")
        except Exception as e:
            return False, f"MikroTik error: {e}"

    def get_blocked_macs(self):
        r = requests.get(f"{self.api}/interface/wireless/access-list", auth=self.auth, timeout=6)
        return {x["mac-address"].lower() for x in r.json() if not x.get("authentication", True) and "mac-address" in x}

    def block_mac(self, mac: str) -> bool:
        requests.put(f"{self.api}/interface/wireless/access-list", auth=self.auth, json={"mac-address": mac.upper(), "authentication": "false", "comment": "HomeNetGuard"}, timeout=6)
        return mac.lower() in self.get_blocked_macs()

    def unblock_mac(self, mac: str) -> bool:
        r = requests.get(f"{self.api}/interface/wireless/access-list", auth=self.auth, timeout=6)
        for x in r.json():
            if x.get("mac-address", "").lower() == mac.lower():
                requests.delete(f"{self.api}/interface/wireless/access-list/{x['.id']}", auth=self.auth, timeout=6)
        return mac.lower() not in self.get_blocked_macs()
