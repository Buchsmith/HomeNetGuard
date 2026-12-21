import socket, time
from scapy.all import ARP, Ether, sendp, getmacbyip
from .db import get_db, get_setting

def arp_guard_loop():
    cache = {}
    while True:
        try:
            gw = get_setting("host", "192.168.100.1")
            c = get_db()
            blkd_macs = {r["mac"].lower() for r in c.execute("SELECT DISTINCT mac FROM blocked_apps")}
            devs = {r["mac"].lower(): r["ip"] for r in c.execute("SELECT mac, ip FROM devices")}
            c.close()
            if blkd_macs:
                gw_mac = cache.get(gw) or getmacbyip(gw)
                if gw_mac: cache[gw] = gw_mac
                for mac in blkd_macs:
                    ip = devs.get(mac)
                    if ip and gw_mac:
                        sendp(Ether(dst=mac)/ARP(op=2, pdst=ip, hwdst=mac, psrc=gw), verbose=0)
                        sendp(Ether(dst=gw_mac)/ARP(op=2, pdst=gw, hwdst=gw_mac, psrc=ip), verbose=0)
        except Exception: pass
        time.sleep(2)
