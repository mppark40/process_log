# WFP Netlog Design

## Requirements
- UDP: packet-level logging with src/dst preserved
- TCP: session-end logging (one line per session)
- IPv4 and IPv6
- Fields: process name, PID, PPID, 5-tuple, timestamp, duration
- CSV output, rotated every 30 minutes on the clock (00/30)

## Data path
- Kernel driver receives WFP callouts and emits `WFPNETLOG_EVENT` records into a ring buffer.
- User-mode collector reads batches via IOCTL and prints CSV lines.
- Python rotator runs the collector and writes CSV files with a 30-minute rotation.

## WFP layers
- UDP outbound: `FWPM_LAYER_DATAGRAM_DATA_V4/V6`
- UDP inbound (better PID accuracy): `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`
- UDP bind cache: `FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4/V6`
- TCP sessions: `FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4/V6` with `flowDeleteFn` for session end

## PID and process metadata
- Kernel side uses `FWPS_METADATA_FIELD_PROCESS_ID` when available.
- UDP uses a lightweight bind cache from `ALE_RESOURCE_ASSIGNMENT` as a fallback when metadata PID is missing (bounded, 5-minute TTL), and removes entries on `ALE_ENDPOINT_CLOSURE`.
- User-mode collector resolves `PID -> PPID + process name` with caching.
- Missing PID can occur for inbound UDP, kernel traffic, or shared-port sockets.

## CSV format
Default header:
```
process,pid,ppid,src_ip,src_port,protocol,dst_ip,dst_port,start_ts_ms,end_ts_ms,duration_ms
```
- UDP: `start_ts_ms` only (end/duration empty).
- TCP: `start_ts_ms` is derived from `end_ts_ms - duration_ms` when the flow is deleted.

## Rotation policy
- Files are rotated on the wall clock at minute 00 or 30.
- File name format: `netlog_YYYYMMDD_HHMM.csv`.

## Known limitations
- 100% PID labeling is not guaranteed.
- Ring buffer overflow drops events under sustained high PPS.
- Some fields and action types must be validated against your WDK version.
