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
            except Exception as e: print("DB ERR:", e, flush=True)
        if blk: s.sendto(sinkhole(d), self.client_address); return
        import urllib.request
        for ip in ("1.1.1.3", "8.8.8.8"):
            try:
                req = urllib.request.Request(f"https://{ip}/dns-query", data=d, headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
                with urllib.request.urlopen(req, timeout=0.6) as r:
                    s.sendto(r.read(), self.client_address); return
            except Exception: pass
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(0.5); u.sendto(d, ("10.2.0.1", 53)); s.sendto(u.recvfrom(4096)[0], self.client_address)
        except Exception: pass
def dns_loop():
    for ip in ("192.168.100.5", "127.0.0.1"):
        threading.Thread(target=lambda a=ip: socketserver.ThreadingUDPServer((a, 53), DNSHandler).serve_forever(), daemon=True).start()
    while True: time.sleep(60)
    while True: time.sleep(60)
