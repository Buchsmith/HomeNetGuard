import socket, subprocess, time
from contextlib import contextmanager

def _set_vpn(on: bool, paused: list):
    if not on:
        out = subprocess.run(["sc", "query", "type=", "service", "state=", "active"], capture_output=True, text=True, creationflags=0x08000000).stdout
        svcs = [l.split(":",1)[1].strip() for l in out.splitlines() if "SERVICE_NAME:" in l and any(k in l.lower() for k in ("wireguard","openvpn","vpn"))]
        svcs.sort(key=lambda s: 0 if "wireguard" in s.lower() else 1)
        paused[:] = svcs
        for sv in svcs:
            subprocess.run(["sc", "stop", sv], capture_output=True, creationflags=0x08000000)
            time.sleep(0.4)
    else:
        for sv in reversed(paused):
            subprocess.run(["sc", "start", sv], capture_output=True, creationflags=0x08000000)
            time.sleep(0.4)

@contextmanager
def router_reachability(host: str, port: int = 80):
    paused = []
    try:
        socket.create_connection((host, port), timeout=0.4).close()
    except OSError:
        _set_vpn(False, paused)
        for _ in range(25):
            try: socket.create_connection((host, port), timeout=0.3).close(); break
            except OSError: time.sleep(0.25)
    try:
        yield
    finally:
        if paused:
            _set_vpn(True, paused)
