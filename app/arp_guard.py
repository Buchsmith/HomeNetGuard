import time
from scapy.all import ARP, Ether, IP, TCP, UDP, Raw, sendp, getmacbyip, AsyncSniffer, conf
from .db import get_db, get_setting

DOMS = {"YouTube":(b"youtube",b"googlevideo",b"ytimg",b"youtu.be",b"ggpht",b"1e100"),"TikTok":(b"tiktok",b"musical.ly",b"byteoversea",b"ibytedtos"),"Instagram":(b"instagram",b"cdninstagram",b"fbcdn"),"Facebook":(b"facebook",b"fbcdn",b"fbsbx"),"Roblox":(b"roblox",b"rbxcdn"),"Spotify":(b"spotify",b"scdn.co"),"X":(b"twitter",b"twimg",b"x.com")}
STATE = {"rules": {}, "gw_mac": None, "my_mac": conf.iface.mac.lower() if getattr(conf.iface,"mac",None) else ""}

def _pkt(p):
    if not p.haslayer(Ether): return
    src = p[Ether].src.lower()
    apps = STATE["rules"].get(src)
    if not apps: return
    if p.haslayer(UDP) and p[UDP].dport == 443: return
    if p.haslayer(Raw):
        pay = bytes(p[Raw].load).lower()
        if any(k in pay for a in apps for k in DOMS.get(a, ())):
            if p.haslayer(TCP):
                sendp(Ether(src=p[Ether].dst, dst=src)/IP(src=p[IP].dst, dst=p[IP].src)/TCP(sport=p[TCP].dport, dport=p[TCP].sport, flags="RA", seq=p[TCP].ack, ack=p[TCP].seq+1), verbose=0)
            return
    if STATE["gw_mac"] and STATE["my_mac"] and p[Ether].dst.lower() == STATE["my_mac"]:
        p[Ether].src = STATE["my_mac"]; p[Ether].dst = STATE["gw_mac"]; sendp(p, verbose=0)

def arp_guard_loop():
    sniffer = None
    while True:
        try:
            gw = get_setting("host", "192.168.100.1")
            c = get_db(); rules = {}
            for r in c.execute("SELECT mac, app FROM blocked_apps"): rules.setdefault(r["mac"].lower(), set()).add(r["app"])
            devs = {r["mac"].lower(): r["ip"] for r in c.execute("SELECT mac, ip FROM devices")}
            c.close(); STATE["rules"] = rules
            if rules:
                if not sniffer: sniffer = AsyncSniffer(prn=_pkt, store=False); sniffer.start()
                gw_mac = STATE["gw_mac"] or getmacbyip(gw)
                if gw_mac: STATE["gw_mac"] = gw_mac.lower()
                for mac in rules:
                    ip = devs.get(mac)
                    if ip and gw_mac:
                        sendp(Ether(dst=mac)/ARP(op=2, pdst=ip, hwdst=mac, psrc=gw), verbose=0)
                        sendp(Ether(dst=gw_mac)/ARP(op=2, pdst=gw, hwdst=gw_mac, psrc=ip), verbose=0)
        except Exception: pass
        time.sleep(2)
