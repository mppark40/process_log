# WFP Netlog (Windows 11)

UDP packet-level logging (outbound at DATAGRAM_DATA, inbound at ALE_AUTH_RECV_ACCEPT for better PID accuracy) and TCP session-end logging via WFP callouts, with a user-mode collector and Python rotation.

## Components
- `driver/`: WFP callout driver (kernel-mode)
- `collector/`: C++ user-mode collector, prints CSV to stdout
- `rotator/`: Python CSV rotator, writes 30-minute files on the half hour
- `include/`: shared event structs and IOCTLs

## Build prerequisites
- Windows 11
- Visual Studio + Windows SDK
- Windows Driver Kit (WDK) for the kernel driver

## Build notes
- The driver code is a skeleton with TODOs; validate WFP layer fields against the WDK you target.
- Driver installation requires test signing or a signed driver.

## Example build/run flow
```
# build driver with VS/WDK (project files not included yet)
# install driver (example)
sc create wfpnetlog type= kernel start= demand binPath= C:\path\to\wfpnetlog.sys
sc start wfpnetlog

# build collector.exe (VS or CMake)
# run rotator (writes unknown PID rows to logs\unknown pid.txt)
python src\wfp_netlog\rotator\rotator.py --collector C:\path\to\collector.exe --out-dir logs
```

## CSV output
Default header:
```
process,pid,ppid,src_ip,src_port,protocol,dst_ip,dst_port,start_ts_ms,end_ts_ms,duration_ms
```
- UDP: `start_ts_ms` only (end/duration empty)
- TCP: one row written on session end; `start_ts_ms` is derived from `end_ts_ms - duration_ms`

## Unknown PID list
By default the rotator writes unmatched PID rows to `unknown pid.txt` in the output directory.
You can override this path via `--unknown` on the rotator or collector.

## Limitations
- 100% PID labeling is not guaranteed.
- UDP PID uses a lightweight bind cache as a fallback, but PID may still be missing for some inbound UDP, kernel traffic, or shared-port cases.
- High PPS can overflow the ring buffer and drop events.

## TODO
- Validate WFP layer fields and action types for your WDK
- Add bind/assignment callouts for stronger PID mapping on UDP inbound
- Add build projects for driver and collector
