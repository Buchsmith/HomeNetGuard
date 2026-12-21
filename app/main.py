import os, sys, threading, webbrowser
import pystray
from PIL import Image, ImageDraw

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.arp_scanner import scan_loop
from app.dns_proxy import dns_loop
from app.scheduler import scheduler_loop
from app.arp_guard import arp_guard_loop
from app.web import app

URL = "http://127.0.0.1:5050"

def make_icon():
    img = Image.new("RGB", (64, 64), "#0f172a")
    d = ImageDraw.Draw(img)
    d.polygon([(32, 6), (56, 16), (52, 42), (32, 58), (12, 42), (8, 16)], fill="#2563eb", outline="#38bdf8")
    return img

def run_tray():
    menu = pystray.Menu(
        pystray.MenuItem("Open Dashboard", lambda: webbrowser.open(URL), default=True),
        pystray.MenuItem("Domain Activity", lambda: webbrowser.open(f"{URL}/activity")),
        pystray.MenuItem("Quit HomeNetGuard", lambda: os._exit(0)),
    )
    pystray.Icon("HomeNetGuard", make_icon(), "HomeNetGuard", menu).run()

if __name__ == "__main__":
    threading.Thread(target=scan_loop, daemon=True).start()
    threading.Thread(target=dns_loop, daemon=True).start()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    threading.Thread(target=arp_guard_loop, daemon=True).start()
    threading.Thread(target=lambda: app.run(host="0.0.0.0", port=5050, debug=False, threaded=True), daemon=True).start()
    webbrowser.open(URL)
    run_tray()
