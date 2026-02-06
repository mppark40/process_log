# process-netlog

Low-overhead process-level TCP session and UDP flow logger for Linux.

## Goals
- Track TCP sessions: start/end timestamps, local/remote endpoints, process PID/comm.
- Track UDP activity: inbound/outbound events when possible, plus flow lifetimes.
- Keep host overhead low by avoiding per-packet processing in user space.

## Modes
1) procfs (default)
   - Reads /proc/net/tcp*, /proc/net/udp* and maps sockets to PIDs via /proc/*/fd.
   - Low risk, no kernel modules, but cannot see per-packet direction for UDP.
2) ebpf (preferred when available)
   - Uses BPF hooks to log TCP state changes and UDP send/recv events.
   - Lowest overhead and best fidelity, but requires root and bcc/libbpf.

## Output
JSON Lines (one event per line). Example keys:
- ts (unix seconds with fractional)
- event (tcp_start, tcp_end, udp_flow_start, udp_flow_end, udp_send, udp_recv)
- proto (tcp/udp)
- pid, comm
- local (ip:port)
- remote (ip:port)
- direction (inbound/outbound) for UDP when available
- state (TCP state name)

## Quick start (procfs)
```
PYTHONPATH=src python -m netlog --mode procfs --out logs/sessions.jsonl --interval 1.0 --tcp-idle 300 --udp-idle 60
```

## Notes
- Linux only.
- procfs mode approximates UDP "flows" based on socket presence, not packets.
- ebpf mode is stubbed but structured; implement BPF hooks for full fidelity.

## Windows (WFP prototype)
See `src/wfp_netlog/README.md` for the Windows 11 WFP-based skeleton.

## Project layout
- src/netlog/main.py: CLI and runner
- src/netlog/procfs.py: procfs sampler
- src/netlog/ebpf.py: eBPF mode (skeleton)
- docs/ARCHITECTURE.md: design and tradeoffs
