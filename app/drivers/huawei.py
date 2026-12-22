import base64, socket, http.client, logging, os, re, subprocess, threading, time
from dataclasses import dataclass
from typing import Callable, List, Optional, TypeVar
from urllib.parse import urlencode
import requests

_PAUSED_VPNS = []
def _vpn(on):
    global _PAUSED_VPNS
    if not on:
        out = subprocess.run(["sc", "query", "type=", "service", "state=", "active"], capture_output=True, text=True, creationflags=0x08000000).stdout
        svcs = [l.split(":",1)[1].strip() for l in out.splitlines() if "SERVICE_NAME:" in l and any(k in l.lower() for k in ("vpn","wireguard","openvpn"))]
        _PAUSED_VPNS = svcs
        for sv in svcs:
            subprocess.run(["net", "stop", sv, "/y"], capture_output=True, creationflags=0x08000000)
        subprocess.run(["powershell", "-WindowStyle", "Hidden", "-Command", "Disable-NetAdapter -Name '*Proton*' -Confirm:$false -ErrorAction SilentlyContinue"], capture_output=True, creationflags=0x08000000)
    else:
        subprocess.run(["powershell", "-WindowStyle", "Hidden", "-Command", "Enable-NetAdapter -Name '*Proton*' -Confirm:$false -ErrorAction SilentlyContinue"], capture_output=True, creationflags=0x08000000)
        for sv in reversed(_PAUSED_VPNS):
            subprocess.run(["net", "start", sv], capture_output=True, creationflags=0x08000000)
        _PAUSED_VPNS = []

logger = logging.getLogger("router_mac_filter")
_MODULE_LOCK = threading.RLock()
T = TypeVar("T")

@dataclass
class MacFilterEntry:
    domain: str
    ssid_name: str
    mac_address: str

class RouterError(RuntimeError): pass
class RouterAuthError(RouterError): pass
class RouterConfigError(RouterError): pass

class HuaweiRouterSession:
    FILTER_PATH = "/html/bbsp/wlanmacfilter/wlanmacfilter.asp"
    ADD_URL = "/html/bbsp/wlanmacfilter/add.cgi?x=InternetGatewayDevice.X_HW_Security.WLANMacFilter&RequestFile=html/bbsp/wlanmacfilter/wlanmacfilter.asp"
    DEL_URL = "/html/bbsp/wlanmacfilter/del.cgi?x=InternetGatewayDevice.X_HW_Security.WLANMacFilter&RequestFile=html/bbsp/wlanmacfilter/wlanmacfilter.asp"

    def __init__(self, host="192.168.100.1", username=None, password=None, timeout=10, max_attempts=3, backoff_seconds=1.5):
        self.host, self.base_url = host, f"http://{host}"
        self.filter_url = f"{self.base_url}{self.FILTER_PATH}"
        self.username = username or os.environ.get("ROUTER_USER")
        self.password = password or os.environ.get("ROUTER_PASS")
        if not self.username or not self.password:
            raise RouterConfigError("Router credentials missing: set ROUTER_USER/ROUTER_PASS or pass them.")
        self.timeout, self.max_attempts, self.backoff_seconds = timeout, max_attempts, backoff_seconds
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "Mozilla/5.0", "Referer": self.filter_url, "Connection": "close"})

    def login(self) -> None: self._run("login", self._login_once)
    def get_state(self) -> dict: return self._run("get_state", self._get_state_once)
    def block_mac(self, mac: str, ssids: Optional[List[str]] = None) -> dict:
        return self._run("block_mac", self._block_mac_once, self.normalize_mac(mac), list(ssids) if ssids else ["SSID-1", "SSID-2"])
    def unblock_mac(self, mac: str, ssids: Optional[List[str]] = None) -> dict:
        return self._run("unblock_mac", self._unblock_mac_once, self.normalize_mac(mac), ssids)

    def _run(self, op_name: str, fn: Callable[..., T], *args, **kwargs) -> T:
        with _MODULE_LOCK:
            last_exc: Optional[Exception] = None
            for attempt in range(1, self.max_attempts + 1):
                try: return fn(*args, **kwargs)
                except RouterConfigError: raise
                except Exception as exc:
                    last_exc = exc
                    retryable = isinstance(exc, (RouterAuthError, requests.RequestException, OSError))
                    logger.log(logging.WARNING if retryable else logging.ERROR, "%s attempt %d/%d failed: %s", op_name, attempt, self.max_attempts, exc)
                    if any(k in str(exc) for k in ("10013", "10054", "RemoteDisconnected", "ConnectionResetError")):
                        _vpn(False)
                        for _ in range(20):
                            try: socket.create_connection((self.host, 80), timeout=0.3).close(); break
                            except OSError: time.sleep(0.3)
                        try: self._login_once(); return fn(*args, **kwargs)
                        finally: _vpn(True)
                    if not retryable and attempt >= 2: raise
                    if attempt < self.max_attempts:
                        time.sleep(self.backoff_seconds * attempt)
                        try: self._login_once()
                        except Exception as le: logger.warning("Re-login before retry failed: %s", le)
            raise RouterError(f"{op_name} failed after {self.max_attempts} attempts") from last_exc

    def _login_once(self) -> None:
        self.session = requests.Session(); self.session.headers.update({"User-Agent": "Mozilla/5.0", "Referer": self.filter_url, "Connection": "close"})
        root_resp = requests.get(f"{self.base_url}/", timeout=self.timeout); root_resp.raise_for_status()
        langs = re.findall(r"\bLanguage\s*=\s*['\"]([^'\"]+)", root_resp.text)
        language = langs[-1] if langs else "english"
        conn = http.client.HTTPConnection(self.host, 80, timeout=self.timeout)
        try:
            conn.request("POST", "/asp/GetRandCount.asp", b"", {"User-Agent": "Mozilla/5.0", "Referer": f"{self.base_url}/", "Content-Length": "0"})
            token = conn.getresponse().read().decode("utf-8-sig", errors="replace").strip()
            if not re.fullmatch(r"[0-9A-Fa-f]{32}", token):
                raise RouterAuthError(f"Unexpected login token: {token[:80]!r}")
            conn.close(); conn = http.client.HTTPConnection(self.host, 80, timeout=self.timeout)
            body = urlencode({"UserName": self.username, "PassWord": base64.b64encode(self.password.encode()).decode("ascii"), "x.X_HW_Token": token}).encode()
            conn.request("POST", "/login.cgi", body, {"User-Agent": "Mozilla/5.0", "Referer": f"{self.base_url}/", "Content-Type": "application/x-www-form-urlencoded", "Connection": "close", "Cookie": f"Cookie=body:Language:{language}:id=-1"})
            login_resp = conn.getresponse(); login_resp.read()
            sc = login_resp.getheader("Set-Cookie")
            if not sc or "=" not in sc.split(";", 1)[0]:
                raise RouterAuthError("Router login failed: missing/malformed Set-Cookie.")
            k, v = sc.split(";", 1)[0].strip().split("=", 1)
            self.session.cookies.clear(); self.session.cookies.set(k, v, domain=self.host, path="/")
        finally: conn.close()
        html = self._fetch_filter_html()
        if "stMacFilter" not in html or "hwonttoken" not in html:
            raise RouterAuthError("Authenticated MAC filter page not returned.")

    def _fetch_filter_html(self) -> str:
        r = self.session.get(self.filter_url, timeout=self.timeout); r.raise_for_status(); return r.text

    def _get_state_once(self) -> dict:
        html = self._fetch_filter_html()
        if "stMacFilter" not in html:
            self._login_once(); html = self._fetch_filter_html()
            if "stMacFilter" not in html: raise RouterAuthError("Authenticated page still missing after re-login.")
        tm = re.search(r'id=["\']hwonttoken["\'][^>]*value=["\']([^"\']+)["\']', html) or re.search(r'value=["\']([^"\']+)["\'][^>]*id=["\']hwonttoken["\']', html)
        if not tm: raise RouterError("Could not extract hwonttoken")
        em = re.search(r"var\s+enableFilter\s*=\s*['\"](\d+)['\"]", html)
        mm = re.search(r"var\s+Mode\s*=\s*['\"](\d+)['\"]", html)
        entries = [MacFilterEntry(d, self._decode_hw_js_string(s), self.normalize_mac(self._decode_hw_js_string(m)))
                   for d, s, m in re.findall(r'new\s+stMacFilter\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)', html)]
        return {"token": tm.group(1), "enabled": (em.group(1) == "1") if em else False, "mode": mm.group(1) if mm else None, "entries": entries}

    def _block_mac_once(self, target_mac: str, target_ssids: List[str]) -> dict:
        state = self._get_state_once()
        if not state["enabled"] or state["mode"] != "0":
            raise RouterConfigError(f"Filter must be enabled in Blacklist mode (enabled={state['enabled']}, mode={state['mode']}).")
        existing = {(e.ssid_name, e.mac_address) for e in state["entries"]}
        added: List[str] = []
        for ssid in target_ssids:
            if (ssid, target_mac) in existing: continue
            fresh = self._get_state_once()
            r = self.session.post(self.base_url + self.ADD_URL, data={"x.SourceMACAddress": target_mac, "x.SSIDName": ssid, "x.Enable": "1", "x.X_HW_Token": fresh["token"]}, timeout=self.timeout)
            r.raise_for_status(); added.append(ssid)
        verified = self._get_state_once()
        active = [e.ssid_name for e in verified["entries"] if e.mac_address == target_mac]
        is_blocked = all(s in active for s in target_ssids)
        if not is_blocked and added:
            logger.error("Partial block of %s - rolling back added %s", target_mac, added)
            try: self._unblock_mac_once(target_mac, added)
            except Exception as rexc: logger.error("Rollback failed: %s", rexc)
        logger.info("block_mac %s -> verified=%s active=%s", target_mac, is_blocked, active)
        return {"mac": target_mac, "action": "block", "verified": is_blocked, "active_ssids": active, "sqlite_status": "blocked" if is_blocked else "failed"}

    def _unblock_mac_once(self, target_mac: str, ssids: Optional[List[str]]) -> dict:
        state = self._get_state_once()
        domains = [e.domain for e in state["entries"] if e.mac_address == target_mac and (ssids is None or e.ssid_name in ssids)]
        if domains:
            payload = {d: "" for d in domains}; payload["x.X_HW_Token"] = state["token"]
            r = self.session.post(self.base_url + self.DEL_URL, data=payload, timeout=self.timeout); r.raise_for_status()
        verified = self._get_state_once()
        rem = [e.ssid_name for e in verified["entries"] if e.mac_address == target_mac]
        ok = (len(rem) == 0) if ssids is None else not any(s in rem for s in ssids)
        logger.info("unblock_mac %s -> verified=%s remaining=%s", target_mac, ok, rem)
        return {"mac": target_mac, "action": "unblock", "verified": ok, "remaining_ssids": rem, "sqlite_status": "allowed" if ok else "failed"}

    @staticmethod
    def _decode_hw_js_string(raw: str) -> str:
        return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), raw)

    @staticmethod
    def normalize_mac(mac: str) -> str:
        c = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
        if len(c) != 12: raise ValueError(f"Invalid MAC address: {mac}")
        return ":".join(c[i:i + 2] for i in range(0, 12, 2))

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    s = HuaweiRouterSession(); st = s.get_state()
    print(f"mode={st['mode']} enabled={st['enabled']} entries={len(st['entries'])}")
    for e in st["entries"]: print(f"  {e.ssid_name}  {e.mac_address}")

from .base import BaseRouterDriver

class HuaweiDriver(BaseRouterDriver):
    def _client(self, attempts=3):
        return HuaweiRouterSession(host=self.host, username=self.username, password=self.password, max_attempts=attempts)

    def test_connection(self):
        try:
            st = self._client(attempts=2).get_state()
            if not st["enabled"] or st["mode"] != "0":
                return False, f"Connected, but MAC Filter must be Enabled in Blacklist mode (mode={st['mode']})."
            return True, f"Connected to Huawei ONT ({len(st['entries'])} active filter rules)."
        except Exception as e:
            s = str(e)
            if "10013" in s or "timed out" in s.lower(): return False, "Could not reach router. Check Wi-Fi connection or pause any VPN."
            if "auth" in s.lower() or "login" in s.lower(): return False, "Incorrect router password. Check the sticker under your router."
            return False, "Could not connect to router. Verify your password and try again."

    def get_blocked_macs(self):
        return {e.mac_address.lower() for e in self._client(attempts=1).get_state()["entries"]}
    def block_mac(self, mac: str) -> bool:
        return bool(self._client().block_mac(mac)["verified"])
    def unblock_mac(self, mac: str) -> bool:
        return bool(self._client().unblock_mac(mac)["verified"])

    def set_wifi(self, ssid: str, pwd: str):
        if len(pwd) < 8: return False, "Wi-Fi password must be at least 8 characters."
        try:
            c = self._client()
            def _do():
                c._login_once()
                r = c.session.get(f"{c.base_url}/html/amp/wlanbasic/WlanBasic.asp", timeout=c.timeout)
                import re
                tm = re.search(r"id=[\x27\"]hwonttoken[\x27\"][^>]*value=[\x27\"]([^\x27\"]+)", r.text)
                if not tm: return False, "Could not read Wi-Fi security token."
                url = f"{c.base_url}/html/amp/wlanbasic/set.cgi?x=InternetGatewayDevice.LANDevice.1.WLANConfiguration.1&y=InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.PreSharedKey.1&RequestFile=html/amp/wlanbasic/WlanBasic.asp"
                c.session.post(url, data={"x.SSID": ssid, "y.PreSharedKey": pwd, "x.X_HW_Token": tm.group(1)}, timeout=c.timeout)
                return True, f"Wi-Fi updated to {ssid}. Reconnect devices with the new password."
            return c._run("set_wifi", _do)
        except Exception as e:
            return False, f"Wi-Fi update failed: {e}"
