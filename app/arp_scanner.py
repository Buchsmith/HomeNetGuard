import time
from scapy.all import ARP, Ether, srp
from .db import get_db, get_setting
from .oui import lookup_vendor

def scan_loop():
    while True:
        try:
            host = get_setting("host", "192.168.100.1")
            subnet = ".".join(host.split(".")[:3]) + ".0/24"
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet), timeout=2, verbose=0)
            c = get_db()
            for _, rcv in ans:
                mac = rcv.hwsrc.lower()
                vendor = lookup_vendor(mac)
                c.execute(
                    "INSERT INTO devices(ip,mac,last_seen,first_seen,label) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,last_seen=excluded.last_seen,"
                    "label=COALESCE(NULLIF(devices.label,''), excluded.label)",
                    (rcv.psrc, mac, now, now, vendor),
                )
            c.commit(); c.close()
        except Exception: pass
        time.sleep(30)
