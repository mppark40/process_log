# Architecture

## Why two modes
- procfs: zero kernel dependencies and easy deployment, but limited fidelity.
- ebpf: precise session boundaries and UDP direction at low overhead, but requires root and BPF support.

## procfs mode flow
1) Read /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, /proc/net/udp6.
2) Extract socket inodes and tuple info.
3) Map inode -> (pid, comm) by scanning /proc/<pid>/fd symlinks.
4) Track TCP sessions and UDP flows in memory with idle timeouts.
5) Emit JSONL start/end events.

## ebpf mode plan
- TCP
  - Hook tcp_v4_connect / tcp_v6_connect for outbound session start.
  - Hook tcp_set_state for state changes and close.
- UDP
  - Hook udp_sendmsg for outbound events.
  - Hook udp_recvmsg for inbound events.
- Use a ring buffer to send compact events to user space.
- User space correlates with pid/comm and writes JSONL.

## Performance considerations
- procfs: scanning /proc can be heavy if run too frequently. Use 1-2s intervals, cache inode mappings, and short timeouts.
- ebpf: avoid per-packet user-space parsing; only emit flow or direction events.

