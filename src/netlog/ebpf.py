import os


class EbpfCollector:
    def __init__(self, out_path: str, interval: float) -> None:
        self.out_path = out_path
        self.interval = interval

    @staticmethod
    def available() -> bool:
        try:
            import bcc  # noqa: F401
        except Exception:
            return False
        return True

    @staticmethod
    def is_root() -> bool:
        return os.geteuid() == 0

    @staticmethod
    def implemented() -> bool:
        return False

    def run(self) -> None:
        raise NotImplementedError(
            "ebpf mode is scaffolded but not implemented yet. "
            "See docs/ARCHITECTURE.md for the planned hooks."
        )
