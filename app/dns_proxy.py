import socket, socketserver, subprocess, threading, time
from datetime import datetime
from .db import get_db, get_setting
from .licensing import is_pro

NOISE = ("_dns-sd","_tcp","_udp",".arpa",".local","msft","windowsupdate","microsoft","gvt1","gvt2","2mdn","doubleclick","googlesyndication","googletag","google-analytics","app-measurement","googleapis","gstatic","googleusercontent","crashlytics","fastly","digicert","cloudfront","amazonaws","akamai","bangcdn","shalltry","mtalk","taboola","sc-cdn","mediatek","palmplaystore","appsflyersdk","baidu","google.cn")
APPS = {"youtube.com":"YouTube","googlevideo.com":"YouTube","youtu.be":"YouTube","ytimg.com":"YouTube","spotify.com":"Spotify","spotifycdn.com":"Spotify","whatsapp.com":"WhatsApp","whatsapp.net":"WhatsApp","facebook.com":"Facebook","fbcdn.net":"Facebook","instagram.com":"Instagram","cdninstagram.com":"Instagram","tiktok.com":"TikTok","tiktokv.com":"TikTok","tiktokcdn.com":"TikTok","x.com":"X","twitter.com":"X","twimg.com":"X","roblox.com":"Roblox","rbxcdn.com":"Roblox"}
def match_app(dom):
    d = dom.strip(".").lower()
    if not d or "." not in d or any(n in d for n in NOISE): return "", ""
    for s, lbl in APPS.items():
        if d == s or d.endswith("." + s): return lbl, f"{lbl} ({s})"
    p = d.split("."); return "", (".".join(p[-2:]) if len(p) >= 2 else d)

def parse_q(d):
    i, o = 12, []
    while i < len(d) and d[i] != 0 and (d[i] & 0xC0) != 0xC0:
        n = d[i]; i += 1; o.append(d[i:i+n].decode("utf-8", "ignore")); i += n
    return ".".join(o).lower()

def sinkhole(q):
    return q[:2] + b"\x81\x83" + q[4:6] + b"\x00\x00\x00\x00\x00\x00" + q[12:]
class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        d, s = self.request; ip = self.client_address[0]
        app_lbl, dom = match_app(parse_q(d))
        blk = False
        if dom:
            try:
                c = get_db()
                r = c.execute("SELECT mac FROM devices WHERE ip=? ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
                mac = r["mac"].lower() if r else ""
                if is_pro() and mac and app_lbl and c.execute("SELECT 1 FROM blocked_apps WHERE mac=? AND app=?", (mac, app_lbl)).fetchone(): blk = True
                tag = f"[BLOCKED] {dom}" if blk else dom
                if not c.execute("SELECT 1 FROM dns_logs WHERE ip=? AND domain=? AND ts >= datetime('now','localtime','-2 minutes')", (ip, tag)).fetchone():
                    c.execute("INSERT INTO dns_logs(ts,ip,mac,domain) VALUES(?,?,?,?)", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ip, mac, tag))
                    c.execute("DELETE FROM dns_logs WHERE id NOT IN (SELECT id FROM dns_logs ORDER BY id DESC LIMIT 5000)"); c.commit()
                c.close()
            except Exception: pass
        if blk: s.sendto(sinkhole(d), self.client_address); return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(3.0); u.sendto(d, (get_setting("host", "192.168.100.1"), 53)); s.sendto(u.recvfrom(4096)[0], self.client_address)
        except Exception: pass

def dns_loop():
    srvs = {}
    while True:
        try:
            out = subprocess.check_output("ipconfig", text=True, errors="ignore")
            cur = {ln.split(":")[-1].strip() for ln in out.splitlines() if "IPv4" in ln and ("192.168." in ln or "10.0." in ln)}
            for ip in list(srvs):
                if ip not in cur: srvs[ip].shutdown(); srvs[ip].server_close(); del srvs[ip]
            for ip in cur:
                if ip not in srvs:
                    s = socketserver.ThreadingUDPServer((ip, 53), DNSHandler)
                    threading.Thread(target=s.serve_forever, daemon=True).start(); srvs[ip] = s
        except Exception: pass
        time.sleep(10)
