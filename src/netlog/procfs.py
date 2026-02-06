import json
import os
import socket
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

TCP_STATE_NAMES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}

LISTEN_STATE = "0A"


@dataclass(frozen=True)
class SocketInfo:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state_hex: str
    state_name: str
    inode: str

    def key(self, pid: int) -> Tuple[int, str, int, str, int]:
        return (pid, self.local_ip, self.local_port, self.remote_ip, self.remote_port)


@dataclass
class SessionInfo:
    first_seen: float
    last_seen: float
    pid: int
    comm: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str


def _hex_to_ipv4(addr_hex: str) -> str:
    raw = bytes.fromhex(addr_hex)
    return socket.inet_ntoa(raw[::-1])


def _hex_to_ipv6(addr_hex: str) -> str:
    raw = bytes.fromhex(addr_hex)
    return socket.inet_ntop(socket.AF_INET6, raw)


def _parse_addr(addr: str, ipv6: bool) -> Tuple[str, int]:
    ip_hex, port_hex = addr.split(":")
    port = int(port_hex, 16)
    if ipv6:
        ip = _hex_to_ipv6(ip_hex)
    else:
        ip = _hex_to_ipv4(ip_hex)
    return ip, port


def parse_proc_net(path: str, proto: str, ipv6: bool) -> List[SocketInfo]:
    items: List[SocketInfo] = []
    try:
        with open(path, "r", encoding="ascii", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return items

    for line in lines[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 10:
            continue
        local_raw = parts[1]
        remote_raw = parts[2]
        state_hex = parts[3]
        inode = parts[9]
        local_ip, local_port = _parse_addr(local_raw, ipv6)
        remote_ip, remote_port = _parse_addr(remote_raw, ipv6)
        state_name = TCP_STATE_NAMES.get(state_hex.upper(), state_hex)
        items.append(
            SocketInfo(
                proto=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state_hex=state_hex.upper(),
                state_name=state_name,
                inode=inode,
            )
        )
    return items


def _read_comm(pid: str) -> str:
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="ascii", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def scan_inode_map(target_inodes: Set[str]) -> Dict[str, Tuple[int, str]]:
    inode_map: Dict[str, Tuple[int, str]] = {}
    if not target_inodes:
        return inode_map

    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        comm: Optional[str] = None
        for fd in fds:
            fd_path = os.path.join(fd_dir, fd)
            try:
                link = os.readlink(fd_path)
            except OSError:
                continue
            if not link.startswith("socket:["):
                continue
            inode = link[8:-1]
            if inode not in target_inodes:
                continue
            if comm is None:
                comm = _read_comm(pid)
            inode_map[inode] = (int(pid), comm or "")
    return inode_map


def _is_zero_addr(ip: str, port: int) -> bool:
    if port != 0:
        return False
    return ip in ("0.0.0.0", "::")


def _format_endpoint(ip: str, port: int) -> str:
    return f"{ip}:{port}"


def _write_event(out, payload: dict) -> None:
    out.write(json.dumps(payload, separators=(",", ":")) + "\n")


class ProcfsCollector:
    def __init__(
        self,
        out_path: str,
        interval: float,
        tcp_idle: float,
        udp_idle: float,
        pid_scan_interval: float,
    ) -> None:
        self.out_path = out_path
        self.interval = interval
        self.tcp_idle = tcp_idle
        self.udp_idle = udp_idle
        self.pid_scan_interval = pid_scan_interval
        self._tcp_sessions: Dict[Tuple[int, str, int, str, int], SessionInfo] = {}
        self._udp_flows: Dict[Tuple[int, str, int, str, int], SessionInfo] = {}
        self._inode_cache: Dict[str, Tuple[int, str, float]] = {}
        self._last_pid_scan = 0.0

    def run(self) -> None:
        os.makedirs(os.path.dirname(self.out_path), exist_ok=True)
        with open(self.out_path, "a", encoding="ascii", buffering=1) as out:
            while True:
                start = time.monotonic()
                now = time.time()
                self._tick(out, now)
                elapsed = time.monotonic() - start
                sleep_for = self.interval - elapsed
                if sleep_for > 0:
                    time.sleep(sleep_for)

    def _tick(self, out, now: float) -> None:
        tcp = parse_proc_net("/proc/net/tcp", "tcp", False)
        tcp6 = parse_proc_net("/proc/net/tcp6", "tcp", True)
        udp = parse_proc_net("/proc/net/udp", "udp", False)
        udp6 = parse_proc_net("/proc/net/udp6", "udp", True)
        all_sockets = tcp + tcp6 + udp + udp6
        target_inodes = {s.inode for s in all_sockets}
        inode_map = self._inode_map(target_inodes, now)

        seen_tcp: Set[Tuple[int, str, int, str, int]] = set()
        for sock in tcp + tcp6:
            if sock.state_hex == LISTEN_STATE:
                continue
            owner = inode_map.get(sock.inode)
            if not owner:
                continue
            pid, comm = owner
            key = sock.key(pid)
            seen_tcp.add(key)
            existing = self._tcp_sessions.get(key)
            if existing is None:
                info = SessionInfo(
                    first_seen=now,
                    last_seen=now,
                    pid=pid,
                    comm=comm,
                    local_ip=sock.local_ip,
                    local_port=sock.local_port,
                    remote_ip=sock.remote_ip,
                    remote_port=sock.remote_port,
                    state=sock.state_name,
                )
                self._tcp_sessions[key] = info
                _write_event(
                    out,
                    {
                        "ts": now,
                        "event": "tcp_start",
                        "proto": "tcp",
                        "pid": pid,
                        "comm": comm,
                        "local": _format_endpoint(sock.local_ip, sock.local_port),
                        "remote": _format_endpoint(sock.remote_ip, sock.remote_port),
                        "state": sock.state_name,
                        "mode": "procfs",
                    },
                )
            else:
                existing.last_seen = now
                existing.state = sock.state_name

        seen_udp: Set[Tuple[int, str, int, str, int]] = set()
        for sock in udp + udp6:
            if _is_zero_addr(sock.remote_ip, sock.remote_port):
                continue
            owner = inode_map.get(sock.inode)
            if not owner:
                continue
            pid, comm = owner
            key = sock.key(pid)
            seen_udp.add(key)
            existing = self._udp_flows.get(key)
            if existing is None:
                info = SessionInfo(
                    first_seen=now,
                    last_seen=now,
                    pid=pid,
                    comm=comm,
                    local_ip=sock.local_ip,
                    local_port=sock.local_port,
                    remote_ip=sock.remote_ip,
                    remote_port=sock.remote_port,
                    state="",
                )
                self._udp_flows[key] = info
                _write_event(
                    out,
                    {
                        "ts": now,
                        "event": "udp_flow_start",
                        "proto": "udp",
                        "pid": pid,
                        "comm": comm,
                        "local": _format_endpoint(sock.local_ip, sock.local_port),
                        "remote": _format_endpoint(sock.remote_ip, sock.remote_port),
                        "direction": "unknown",
                        "mode": "procfs",
                    },
                )
            else:
                existing.last_seen = now

        # Close expired TCP sessions
        expired_tcp = [
            key
            for key, info in self._tcp_sessions.items()
            if key not in seen_tcp and now - info.last_seen >= self.tcp_idle
        ]
        for key in expired_tcp:
            info = self._tcp_sessions.pop(key)
            _write_event(
                out,
                {
                    "ts": now,
                    "event": "tcp_end",
                    "proto": "tcp",
                    "pid": info.pid,
                    "comm": info.comm,
                    "local": _format_endpoint(info.local_ip, info.local_port),
                    "remote": _format_endpoint(info.remote_ip, info.remote_port),
                    "state": info.state,
                    "mode": "procfs",
                },
            )

        # Close expired UDP flows
        expired_udp = [
            key
            for key, info in self._udp_flows.items()
            if key not in seen_udp and now - info.last_seen >= self.udp_idle
        ]
        for key in expired_udp:
            info = self._udp_flows.pop(key)
            _write_event(
                out,
                {
                    "ts": now,
                    "event": "udp_flow_end",
                    "proto": "udp",
                    "pid": info.pid,
                    "comm": info.comm,
                    "local": _format_endpoint(info.local_ip, info.local_port),
                    "remote": _format_endpoint(info.remote_ip, info.remote_port),
                    "direction": "unknown",
                    "mode": "procfs",
                },
            )

    def _inode_map(self, target_inodes: Set[str], now: float) -> Dict[str, Tuple[int, str]]:
        inode_map: Dict[str, Tuple[int, str]] = {}
        # Use cached entries first
        for inode, entry in self._inode_cache.items():
            pid, comm, ts = entry
            if inode in target_inodes and now - ts <= self.pid_scan_interval:
                inode_map[inode] = (pid, comm)

        should_scan = now - self._last_pid_scan >= self.pid_scan_interval
        if should_scan:
            scanned = scan_inode_map(target_inodes)
            for inode, (pid, comm) in scanned.items():
                inode_map[inode] = (pid, comm)
                self._inode_cache[inode] = (pid, comm, now)
            self._last_pid_scan = now

        return inode_map
