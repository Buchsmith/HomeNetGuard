import os, sqlite3, sys
BASE_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "homenetguard.db")

def get_db():
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS devices (ip TEXT, mac TEXT PRIMARY KEY, last_seen TEXT, first_seen TEXT, label TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS blocked (mac TEXT PRIMARY KEY)")
    c.execute("CREATE TABLE IF NOT EXISTS dns_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ip TEXT, mac TEXT, domain TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS blocked_apps (mac TEXT, app TEXT, PRIMARY KEY (mac, app))")
    return c

def get_setting(key, default=""):
    c = get_db()
    r = c.execute("SELECT v FROM settings WHERE k=?", (key,)).fetchone()
    c.close()
    return r["v"] if r else default

def set_settings(pairs: dict):
    c = get_db()
    for k, v in pairs.items():
        c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
    c.commit(); c.close()
