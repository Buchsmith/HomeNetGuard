import os, socket, sys, time
from .scheduler import ensure_tables
from flask import Flask, redirect, render_template, request, session
from .db import get_db, get_setting, set_settings
from .licensing import is_pro, verify_key
from .drivers.huawei import HuaweiDriver
from .drivers.zte import ZteOntDriver
from .drivers.tplink import TpLinkDriver
from .drivers.tenda import TendaDriver
from .drivers.mikrotik import MikroTikDriver
from .drivers.universal import UniversalFallbackDriver
BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))
app.secret_key = get_setting("secret_key") or os.urandom(24).hex()
PIN_HTML = """<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>HomeNetGuard Login</title><style>body{background:#f1f5f9;color:#0f172a;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;padding:16px}.box{background:#ffffff;padding:28px;border-radius:14px;width:100%;max-width:340px;border:1px solid #cbd5e1;text-align:center}input{width:100%;padding:14px;font-size:20px;text-align:center;letter-spacing:6px;background:#f8fafc;border:1px solid #cbd5e1;color:#0f172a;border-radius:8px;margin:14px 0;box-sizing:border-box}button{width:100%;padding:14px;background:#2563eb;border:none;border-radius:8px;color:#fff;font-size:16px;font-weight:600;cursor:pointer}.err{color:#f87171;font-size:14px;margin-bottom:8px}</style></head><body><form class="box" method="POST" action="/login"><h2>HomeNetGuard</h2><p style="color:#475569;font-size:14px">Enter Admin PIN</p>{% if err %}<div class="err">{{ err }}</div>{% endif %}<input type="password" name="pin" inputmode="numeric" placeholder="••••" autofocus required><button>Unlock</button></form></body></html>"""

@app.before_request
def check_pin():
    if request.remote_addr in ("127.0.0.1", "::1") or request.path in ("/login", "/hotspot"): return
    if not session.get("authed"): return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    from flask import render_template_string
    err = ""
    if request.method == "POST":
        if request.form.get("pin", "") == (get_setting("admin_pin") or "1234"):
            session["authed"] = True
            return redirect("/")
        err = "Incorrect PIN"
    return render_template_string(PIN_HTML, err=err)


def get_driver():
    drv = get_setting("driver", "universal")
    host = get_setting("host", "192.168.100.1")
    if drv in ("huawei","zte","tplink","tenda","mikrotik"): return {"huawei":HuaweiDriver,"zte":ZteOntDriver,"tplink":TpLinkDriver,"tenda":TendaDriver,"mikrotik":MikroTikDriver}[drv](host, get_setting("user"), get_setting("pwd"))
    return UniversalFallbackDriver(host)

@app.route("/auto-detect")
def auto_detect():
    import json, subprocess, urllib.request
    out = subprocess.check_output("ipconfig", text=True, errors="ignore")
    gws = [l.split(":")[-1].strip() for l in out.splitlines() if "Default Gateway" in l and "." in l and not l.strip().endswith("0.0.0.0")]
    gw = next((g for g in gws if g.startswith(("192.168.", "10."))), gws[0] if gws else "192.168.100.1")
    drv, usr, pwd, isp = ("huawei","telecomadmin","admintelecom","Home Fibre") if gw.endswith(".100.1") else (("zte","admin","admin","Home Fibre") if gw.endswith(".1.1") else (("mikrotik","admin","","WISP / Router") if gw.endswith(".88.1") else ("tplink","admin","admin","Home Wi-Fi")))
    try:
        arp = subprocess.check_output(["arp", "-a", gw], text=True, errors="ignore").lower()
        if any(x in arp for x in ("c0-bf-c0","00-e0-fc","48-46-fb","d4-6a-a8","70-72-3c")): drv, usr, pwd = "huawei", "telecomadmin", "admintelecom"
        elif any(x in arp for x in ("50-3e-aa","b0-be-76","c0-25-e9","f4-f2-6d")): drv, usr, pwd = "tplink", "admin", "admin"
    except Exception: pass
    try:
        info = json.loads(urllib.request.urlopen("http://ip-api.com", timeout=1.5).read().decode())
        if info.get("isp"): isp = info["isp"]
    except Exception: pass
    return {"driver": drv, "host": gw, "user": usr, "pwd": pwd, "isp": isp}

@app.route("/setup", methods=["GET", "POST"])
def setup():
    msg = ""
    cfg = {"driver": get_setting("driver", "huawei"), "host": get_setting("host", "192.168.100.1"),
           "user": get_setting("user", "telecomadmin"), "pwd": get_setting("pwd", ""),
           "lan_ip": get_setting("lan_ip", socket.gethostbyname(socket.gethostname())), "admin_pin": get_setting("admin_pin", "1234")}
    if request.method == "POST":
        old_pwd = cfg["pwd"]
        cfg = {k: request.form.get(k, "").strip() for k in cfg}
        if not cfg["pwd"]: cfg["pwd"] = old_pwd
        drv = {"huawei":HuaweiDriver,"zte":ZteOntDriver,"tplink":TpLinkDriver,"tenda":TendaDriver,"mikrotik":MikroTikDriver}.get(cfg["driver"], UniversalFallbackDriver)(cfg["host"], cfg["user"], cfg["pwd"])
        ok, msg = drv.test_connection()
        if ok:
            set_settings({**cfg, "configured": "1"})
            return redirect("/")
    return render_template("setup.html", cfg=cfg, msg=msg)

APPS = ["YouTube", "TikTok", "Instagram", "Facebook", "Roblox", "Spotify", "X"]

def _protected_ips():
    ips = {"127.0.0.1", get_setting("host", "192.168.100.1"), get_setting("lan_ip", "")}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET): ips.add(info[4][0])
    except Exception: pass
    return {x for x in ips if x}

@app.route("/")
def index():
    if get_setting("configured") != "1": return redirect("/setup")
    ensure_tables(); now_ts = int(time.time()); c = get_db()
    devs = [dict(r) for r in c.execute("SELECT * FROM devices ORDER BY last_seen DESC")]
    blkd = {r["mac"].lower() for r in c.execute("SELECT mac FROM blocked")}
    by_mac = {}
    for r in c.execute("SELECT mac, app FROM blocked_apps"): by_mac.setdefault(r["mac"].lower(), set()).add(r["app"])
    scheds = {r["mac"].lower(): (r["start_hm"], r["end_hm"]) for r in c.execute("SELECT * FROM schedules")}
    passes = {r["mac"].lower(): r["expires_at"] for r in c.execute("SELECT * FROM passes")}
    trst = {r["mac"].lower() for r in c.execute("SELECT mac FROM trusted")}
    c.close()
    for d in devs:
        m = d["mac"].lower()
        d["blocked"] = m in blkd; d["protected"] = d["ip"] in _protected_ips()
        d["blocked_apps"] = by_mac.get(m, set()); d["sched"] = scheds.get(m)
        d["pass_left"] = max(1, (passes[m] - now_ts) // 60) if m in passes and passes[m] > now_ts else 0
        d["trusted"] = m in trst or d["protected"]
        d["is_new"] = bool(d.get("first_seen") and d["first_seen"] == d.get("last_seen") and not d["trusted"])
    return render_template("index.html", devs=devs, apps=APPS, pro=is_pro(), msg=request.args.get("msg", ""))

@app.route("/label", methods=["POST"])
def label():
    mac, lbl = request.form.get("mac", "").strip().lower(), request.form.get("label", "").strip()
    if mac:
        c = get_db(); c.execute("UPDATE devices SET label=? WHERE LOWER(mac)=?", (lbl, mac)); c.commit(); c.close()
    return redirect("/")

@app.route("/toggle-app", methods=["POST"])
def toggle_app():
    if not is_pro(): return redirect("/license?msg=Pro+license+required+for+Per-Device+App+Blocking")
    mac, app_name = request.form.get("mac", "").strip().lower(), request.form.get("app", "").strip()
    if mac and app_name:
        c = get_db()
        if c.execute("SELECT 1 FROM blocked_apps WHERE mac=? AND app=?", (mac, app_name)).fetchone():
            c.execute("DELETE FROM blocked_apps WHERE mac=? AND app=?", (mac, app_name))
        else:
            c.execute("INSERT INTO blocked_apps(mac, app) VALUES(?, ?)", (mac, app_name))
        c.commit(); c.close()
    return redirect("/")

@app.route("/block", methods=["POST"])
def block():
    mac = request.form.get("mac", "").strip().lower()
    if mac:
        c = get_db(); row = c.execute("SELECT ip FROM devices WHERE LOWER(mac)=?", (mac,)).fetchone(); c.close()
        if row and row["ip"] in _protected_ips(): return redirect("/?msg=Cannot+block+router+or+admin+PC")
        try:
            if not get_driver().block_mac(mac): return redirect("/?msg=Router+block+unverified")
            c = get_db(); c.execute("INSERT OR IGNORE INTO blocked(mac) VALUES(?)", (mac,)); c.commit(); c.close()
        except Exception as e: return redirect(f"/?msg=Block+error:+{e}")
    return redirect("/")

@app.route("/unblock", methods=["POST"])
def unblock():
    mac = request.form.get("mac", "").strip().lower()
    if mac:
        try:
            if not get_driver().unblock_mac(mac): return redirect("/?msg=Router+unblock+unverified")
            c = get_db(); c.execute("DELETE FROM blocked WHERE LOWER(mac)=?", (mac,)); c.commit(); c.close()
        except Exception as e: return redirect(f"/?msg=Unblock+error:+{e}")
    return redirect("/")

@app.route("/activity")
def activity():
    c = get_db()
    rows = c.execute("SELECT g.ts, g.ip, g.domain, COALESCE((SELECT label FROM devices WHERE LOWER(mac)=LOWER(g.mac) AND label!='' LIMIT 1), (SELECT label FROM devices WHERE ip=g.ip AND label!='' LIMIT 1), 'Unnamed') AS name FROM dns_logs g ORDER BY g.id DESC LIMIT 150").fetchall()
    c.close()
    trs = "".join(f"<tr><td>{r['ts']}</td><td><b>{r['name']}</b></td><td>{r['ip']}</td><td>{r['domain']}</td></tr>" for r in rows)
    return f"<body style='background:#f1f5f9;color:#0f172a;font-family:sans-serif;padding:32px'><h1>Domain Activity</h1><a href='/' style='color:#2563eb'>← Back</a><table border=1 cellpadding=10 style='margin-top:16px;width:100%;border-collapse:collapse'><tr><th>Time</th><th>Device</th><th>IP</th><th>App / Site</th></tr>{trs or '<tr><td colspan=4>No queries yet</td></tr>'}</table></body>"

@app.route("/license", methods=["GET", "POST"])
def license_page():
    msg = request.args.get("msg", "")
    if request.method == "POST":
        key = request.form.get("key", "").strip()
        ok, msg = verify_key(key)
        if ok:
            set_settings({"pro_key": key})
            return redirect("/?msg=Pro+Edition+Unlocked!")
    st = "PRO ACTIVE" if is_pro() else "FREE EDITION"
    banner = f"<div style='background:#dbeafe;color:#1e40af;padding:10px;border-radius:6px;margin-bottom:12px'>{msg}</div>" if msg else ""
    return f"<body style='background:#f1f5f9;color:#0f172a;font-family:sans-serif;display:flex;justify-content:center;padding:40px'><div style='background:#ffffff;padding:32px;border-radius:12px;max-width:440px;width:100%'><h2>HomeNetGuard License ({st})</h2><p style='color:#475569;font-size:14px'>Enter your Pro license key to unlock Per-Device DNS App Blocking.</p>{banner}<form method='POST'><input name='key' placeholder='HNG-PRO-XXXXXXXX-XXXXXXXXXX' style='width:100%;padding:10px;background:#f8fafc;border:1px solid #cbd5e1;color:#0f172a;border-radius:6px;box-sizing:border-box' required><button style='margin-top:14px;width:100%;padding:12px;background:#2563eb;color:#fff;border:none;border-radius:6px;font-weight:600;cursor:pointer'>Activate Pro License</button></form><p style='margin-top:16px'><a href='/' style='color:#2563eb'>Back to Dashboard</a></p></div></body>"

@app.route("/schedule", methods=["POST"])
def set_schedule():
    ensure_tables()
    mac, s, e = request.form.get("mac", "").strip().lower(), request.form.get("start_hm", "").strip(), request.form.get("end_hm", "").strip()
    c = get_db()
    if request.form.get("clear") or not (s and e): c.execute("DELETE FROM schedules WHERE mac=?", (mac,))
    else: c.execute("INSERT INTO schedules(mac,start_hm,end_hm) VALUES(?,?,?) ON CONFLICT(mac) DO UPDATE SET start_hm=excluded.start_hm,end_hm=excluded.end_hm", (mac, s, e))
    c.commit(); c.close()
    try:
        from datetime import datetime
        from .scheduler import _in_w
        now_hm = datetime.now().strftime("%H:%M")
        if request.form.get("clear") or not (s and e):
            if get_driver().unblock_mac(mac):
                c = get_db(); c.execute("DELETE FROM blocked WHERE mac=?", (mac,)); c.commit(); c.close()
        elif _in_w(now_hm, s, e):
            if get_driver().block_mac(mac):
                c = get_db(); c.execute("INSERT OR IGNORE INTO blocked(mac) VALUES(?)", (mac,)); c.commit(); c.close()
    except Exception: pass
    return redirect("/?msg=Schedule+updated")

@app.route("/pass", methods=["POST"])
def grant_pass():
    ensure_tables()
    mac, mins = request.form.get("mac", "").strip().lower(), int(request.form.get("mins", 0))
    c = get_db()
    if mins <= 0: c.execute("DELETE FROM passes WHERE mac=?", (mac,))
    else:
        c.execute("INSERT INTO passes(mac,expires_at) VALUES(?,?) ON CONFLICT(mac) DO UPDATE SET expires_at=excluded.expires_at", (mac, int(time.time()) + mins * 60))
        try:
            if get_driver().unblock_mac(mac): c.execute("DELETE FROM blocked WHERE mac=?", (mac,))
        except Exception: pass
    c.commit(); c.close()
    return redirect(f"/?msg=Guest+pass+granted+({mins}+mins)" if mins > 0 else "/?msg=Guest+pass+cleared")

@app.route("/trust", methods=["POST"])
def toggle_trust():
    ensure_tables()
    mac = request.form.get("mac", "").strip().lower()
    c = get_db()
    if c.execute("SELECT 1 FROM trusted WHERE mac=?", (mac,)).fetchone(): c.execute("DELETE FROM trusted WHERE mac=?", (mac,))
    else: c.execute("INSERT OR IGNORE INTO trusted(mac) VALUES(?)", (mac,))
    c.commit(); c.close()
    return redirect("/")

@app.route("/freeze-guests", methods=["POST"])
def freeze_guests():
    ensure_tables()
    c = get_db(); prot = _protected_ips()
    trst = {r["mac"].lower() for r in c.execute("SELECT mac FROM trusted")}
    blkd = {r["mac"].lower() for r in c.execute("SELECT mac FROM blocked")}
    targets = [r["mac"].lower() for r in c.execute("SELECT mac, ip FROM devices") if r["ip"] not in prot and r["mac"].lower() not in trst and r["mac"].lower() not in blkd]
    drv = get_driver() if targets else None; count = 0
    for mac in targets:
        try:
            if drv.block_mac(mac): c.execute("INSERT OR IGNORE INTO blocked(mac) VALUES(?)", (mac,)); count += 1
        except Exception: pass
    c.commit(); c.close()
    return redirect(f"/?msg=Froze+{count}+untrusted+guest+device(s)")

@app.route("/wifi-settings", methods=["GET", "POST"])
def wifi_settings():
    msg = ""
    if request.method == "POST":
        ssid, pwd = request.form.get("ssid","").strip(), request.form.get("pwd","").strip()
        if ssid and pwd:
            ok, msg = get_driver().set_wifi(ssid, pwd)
            if ok: return redirect(f"/?msg={msg}")
    banner = f"<div style='background:#dbeafe;color:#1e40af;padding:11px;border-radius:10px;margin-bottom:14px;font-size:13px'>{msg}</div>" if msg else ""
    return f"<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'><title>Wi-Fi Settings</title></head><body style='background:#f1f5f9;color:#0f172a;font-family:system-ui,sans-serif;display:flex;justify-content:center;padding:28px 14px;margin:0'><div style='background:#fff;padding:26px;border-radius:16px;max-width:420px;width:100%;border:1px solid #cbd5e1'><h2 style='margin:0 0 6px'>Change Wi-Fi Name & Password</h2><p style='color:#475569;font-size:14px;margin:0 0 16px'>Update your router Wi-Fi instantly without opening the ISP admin panel.</p>{banner}<form method='POST'><label style='font-size:13px;font-weight:600'>New Wi-Fi Name (SSID)</label><input name='ssid' placeholder='e.g. Safari_Guest_WiFi' required style='width:100%;padding:11px;margin:6px 0 14px;border:1px solid #cbd5e1;border-radius:10px;box-sizing:border-box;font-size:15px'><label style='font-size:13px;font-weight:600'>New Wi-Fi Password (min 8 chars)</label><input name='pwd' minlength='8' placeholder='New strong password' required style='width:100%;padding:11px;margin:6px 0 18px;border:1px solid #cbd5e1;border-radius:10px;box-sizing:border-box;font-size:15px'><button style='width:100%;padding:13px;background:#2563eb;color:#fff;border:none;border-radius:10px;font-weight:700;font-size:15px;cursor:pointer'>Save & Apply Wi-Fi</button></form><p style='margin-top:14px;text-align:center'><a href='/' style='color:#2563eb;font-size:14px;text-decoration:none'>← Back to Dashboard</a></p>{("<hr style='border:none;border-top:1px solid #e2e8f0;margin:18px 0'><div style='font-size:13px;font-weight:700;margin-bottom:8px'>Admin: Generate Guest Voucher</div><form method='POST' style='display:flex;gap:6px'><button name='gen_mins' value='60' style='flex:1;padding:9px;background:#0f766e;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer'>+ 1h</button><button name='gen_mins' value='1440' style='flex:1;padding:9px;background:#0f766e;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer'>+ 24h</button><button name='gen_mins' value='10080' style='flex:1;padding:9px;background:#0f766e;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer'>+ 7d</button></form><p style='margin-top:12px;text-align:center'><a href='/' style='color:#2563eb;font-size:13px;text-decoration:none'>← Back to Dashboard</a></p>") if is_adm else ""}</div></body></html>"
