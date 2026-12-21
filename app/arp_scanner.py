import time
from scapy.all import ARP, Ether, srp
from .db import get_db, get_setting

def scan_loop():
    while True:
        try:
            host = get_setting("host", "192.168.100.1")
            subnet = ".".join(host.split(".")[:3]) + ".0/24"
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet), timeout=2, verbose=0)
            c = get_db()
            for _, rcv in ans:
                c.execute("INSERT INTO devices(ip,mac,last_seen,first_seen) VALUES(?,?,?,?) ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,last_seen=excluded.last_seen", (rcv.psrc, rcv.hwsrc.lower(), now, now))
            c.commit(); c.close()
        except Exception: pass
        time.sleep(30)
