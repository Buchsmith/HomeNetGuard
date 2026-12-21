from .base import BaseRouterDriver
from ..db import get_db

class UniversalFallbackDriver(BaseRouterDriver):
    """Works on any router via local SQLite state + DNS sinkhole without router admin API."""
    def test_connection(self):
        return True, "Universal DNS-Only mode active (no router API required)."

    def get_blocked_macs(self):
        c = get_db()
        macs = {r["mac"].lower() for r in c.execute("SELECT mac FROM blocked")}
        c.close()
        return macs

    def block_mac(self, mac: str) -> bool:
        return True

    def unblock_mac(self, mac: str) -> bool:
        return True
