import re, requests
from .base import BaseRouterDriver

class TendaDriver(BaseRouterDriver):
    """Driver for Tenda N301 / F3 / AC10 routers (192.168.0.1)."""
    def __init__(self, host="192.168.0.1", username="admin", password=""):
        super().__init__(host, username, password)
        self.base = f"http://{host}"
        self.sess = requests.Session()

    def _login(self):
        if self.password:
            self.sess.post(f"{self.base}/login/Auth", data={"username": self.username or "admin", "password": self.password}, timeout=6)

    def test_connection(self):
        try:
            self._login()
            r = self.sess.get(f"{self.base}/goform/getWrlMacFilter", timeout=6)
            return (True, f"Connected to Tenda at {self.host}.") if r.status_code == 200 else (False, "Tenda MAC filter endpoint not found.")
        except Exception as e:
            return False, f"Tenda error: {e}"

    def get_blocked_macs(self):
        self._login()
        r = self.sess.get(f"{self.base}/goform/getWrlMacFilter", timeout=6)
        return {m.lower() for m in re.findall(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", r.text)}

    def block_mac(self, mac: str) -> bool:
        self._login()
        macs = self.get_blocked_macs() | {mac.lower()}
        self.sess.post(f"{self.base}/goform/setWrlMacFilter", data={"macFilterEn": "1", "macFilterMode": "deny", "macList": "\n".join(m.upper() for m in macs)}, timeout=6)
        return mac.lower() in self.get_blocked_macs()

    def unblock_mac(self, mac: str) -> bool:
        self._login()
        macs = self.get_blocked_macs() - {mac.lower()}
        self.sess.post(f"{self.base}/goform/setWrlMacFilter", data={"macFilterEn": "1" if macs else "0", "macFilterMode": "deny", "macList": "\n".join(m.upper() for m in macs)}, timeout=6)
        return mac.lower() not in self.get_blocked_macs()
