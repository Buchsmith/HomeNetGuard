import time
from datetime import datetime
from .db import get_db

def ensure_tables():
    c=get_db()
    c.execute("CREATE TABLE IF NOT EXISTS schedules(mac TEXT PRIMARY KEY,start_hm TEXT,end_hm TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS passes(mac TEXT PRIMARY KEY,expires_at INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS trusted(mac TEXT PRIMARY KEY)")
    c.commit();c.close()

def _in_w(n,s,e): return (s<=n<e) if s<=e else (n>=s or n<e)

def scheduler_loop():
    from .web import get_driver,_protected_ips
    ensure_tables()
    while True:
        try:
            nt,nh,c,pr,dr=int(time.time()),datetime.now().strftime("%H:%M"),get_db(),_protected_ips(),None
            devs={r["mac"].lower():r["ip"] for r in c.execute("SELECT mac,ip FROM devices")}
            blkd={r["mac"].lower() for r in c.execute("SELECT mac FROM blocked")}
            sc={r["mac"].lower():(r["start_hm"],r["end_hm"]) for r in c.execute("SELECT * FROM schedules")}
            ps={r["mac"].lower():r["expires_at"] for r in c.execute("SELECT * FROM passes")}
            if not sc and not ps: c.close(); time.sleep(20); continue
            for m,ip in devs.items():
                if ip in pr: continue
                wb=(nt>=ps[m]) if m in ps else (_in_w(nh,*sc[m]) if m in sc else None)
                if m in ps and wb: c.execute("DELETE FROM passes WHERE mac=?",(m,))
                if wb is True and m not in blkd:
                    dr=dr or get_driver()
                    if dr.block_mac(m): c.execute("INSERT OR IGNORE INTO blocked(mac) VALUES(?)",(m,))
                elif wb is False and m in blkd:
                    dr=dr or get_driver()
                    if dr.unblock_mac(m): c.execute("DELETE FROM blocked WHERE mac=?",(m,))
            c.commit();c.close()
        except Exception: pass
        time.sleep(20)
