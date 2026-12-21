import hashlib, re, requests
from .base import BaseRouterDriver

class ZteOntDriver(BaseRouterDriver):
    """Driver for ZTE ZXHN F660 / F670L / F680 ONTs (e.g. Safaricom Home Fibre)."""
    def __init__(self, host="192.168.1.1", username="admin", password=""):
        super().__init__(host, username, password)
        self.base = f"http://{host}"
        self.sess = requests.Session()
        self.sess.headers.update({"User-Agent": "Mozilla/5.0"})

    def _login(self):
        r = self.sess.get(f"{self.base}/", timeout=6); r.raise_for_status()
        m = re.search(r'Frm_Logintoken["\']?\s*[,:=]\s*["\']?(\d+)', r.text)
        tok = m.group(1) if m else ""
        pw_hash = hashlib.sha256((self.password + tok).encode()).hexdigest()
        resp = self.sess.post(f"{self.base}/login.gch", data={"Username": self.username, "Password": pw_hash, "Frm_Logintoken": tok}, timeout=6)
        resp.raise_for_status()
        if "Frm_Username" in resp.text:
            raise RuntimeError("ZTE login rejected: check admin username/password.")

    def test_connection(self):
        try:
            self._login()
            return True, f"Connected to ZTE ONT at {self.host}."
        except Exception as e:
            return False, f"ZTE ONT error: {e}"

    def get_blocked_macs(self):
        self._login()
        r = self.sess.get(f"{self.base}/getpage.gch?pid=1002&nextpage=net_wlan_macfilter_t.gch", timeout=6)
        return {m.lower() for m in re.findall(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", r.text)}

    def block_mac(self, mac: str) -> bool:
        self._login()
        mac = mac.lower()
        r = self.sess.post(f"{self.base}/getpage.gch?pid=1002&nextpage=net_wlan_macfilter_t.gch", data={"IF_ACTION": "new", "Enable": "1", "MACAddress": mac}, timeout=6)
        return r.status_code == 200 and mac in self.get_blocked_macs()

    def unblock_mac(self, mac: str) -> bool:
        self._login()
        mac = mac.lower()
        r = self.sess.get(f"{self.base}/getpage.gch?pid=1002&nextpage=net_wlan_macfilter_t.gch", timeout=6)
        idx = re.search(rf"INSTNAME[^\"]*?(\d+)[^>]*>{re.escape(mac)}", r.text, re.I)
        if idx:
            self.sess.post(f"{self.base}/getpage.gch?pid=1002&nextpage=net_wlan_macfilter_t.gch", data={"IF_ACTION": "delete", "IF_INDEX": idx.group(1)}, timeout=6)
        return mac not in self.get_blocked_macs()

    def unblock_mac(self, mac: str) -> bool:
        self._login()
        mac = mac.lower()
        r = self.sess.get(f"{self.base}/getpage.gch?pid=1002&nextpage=net_wlan_macfilter_t.gch", timeout=6)
        idx = re.search(rf"INSTNAME[^\"]*?(\d+)[^>]*>{re.escape(mac)}", r.text, re.I)
        if idx:
            self.sess.post(f"{self.base}/getpage.gch?pid=1002&nextpage=net_wlan_macfilter_t.gch", data={"IF_ACTION": "delete", "IF_INDEX": idx.group(1)}, timeout=6)
        return mac not in self.get_blocked_macs()
