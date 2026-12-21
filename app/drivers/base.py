from abc import ABC, abstractmethod

class BaseRouterDriver(ABC):
    def __init__(self, host: str, username: str = "", password: str = ""):
        self.host, self.username, self.password = host, username, password

    @abstractmethod
    def test_connection(self) -> tuple[bool, str]: pass

    @abstractmethod
    def get_blocked_macs(self) -> set[str]: pass

    @abstractmethod
    def block_mac(self, mac: str) -> bool: pass

    @abstractmethod
    def unblock_mac(self, mac: str) -> bool: pass
