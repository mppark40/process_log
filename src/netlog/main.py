import argparse
import os
import sys

from .ebpf import EbpfCollector
from .procfs import ProcfsCollector


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Process-level network session logger")
    parser.add_argument(
        "--mode",
        choices=["auto", "procfs", "ebpf"],
        default="auto",
        help="collection mode",
    )
    parser.add_argument(
        "--out",
        default="logs/sessions.jsonl",
        help="output JSONL path",
    )
    parser.add_argument("--interval", type=float, default=1.0, help="poll interval seconds")
    parser.add_argument("--tcp-idle", type=float, default=300.0, help="tcp idle timeout seconds")
    parser.add_argument("--udp-idle", type=float, default=60.0, help="udp idle timeout seconds")
    parser.add_argument(
        "--pid-scan-interval",
        type=float,
        default=5.0,
        help="how often to rescan /proc for inode->pid mapping",
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()

    mode = args.mode
    if mode == "auto":
        if EbpfCollector.available() and EbpfCollector.is_root() and EbpfCollector.implemented():
            mode = "ebpf"
        else:
            mode = "procfs"

    if mode == "ebpf":
        if not EbpfCollector.available():
            print("ebpf mode requires python-bcc or libbpf bindings", file=sys.stderr)
            return 2
        if not EbpfCollector.is_root():
            print("ebpf mode requires root", file=sys.stderr)
            return 2
        if not EbpfCollector.implemented():
            print("ebpf mode is not implemented yet", file=sys.stderr)
            return 2
        collector = EbpfCollector(args.out, args.interval)
    else:
        collector = ProcfsCollector(
            out_path=args.out,
            interval=args.interval,
            tcp_idle=args.tcp_idle,
            udp_idle=args.udp_idle,
            pid_scan_interval=args.pid_scan_interval,
        )

    try:
        collector.run()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
