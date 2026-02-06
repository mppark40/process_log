#pragma once
#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

#define WFPNETLOG_DEVICE_NAME      L"\\Device\\WfpNetlog"
#define WFPNETLOG_SYMBOLIC_NAME    L"\\DosDevices\\WfpNetlog"
#define WFPNETLOG_WIN32_NAME       L"\\\\.\\WfpNetlog"

#define WFPNETLOG_EVENT_UDP_PACKET 1
#define WFPNETLOG_EVENT_TCP_END    2

#define IOCTL_WFPNETLOG_READ CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_OUT_DIRECT, FILE_READ_ACCESS)

#define WFPNETLOG_DIR_UNKNOWN 0
#define WFPNETLOG_DIR_INBOUND 1
#define WFPNETLOG_DIR_OUTBOUND 2

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

typedef struct _WFPNETLOG_EVENT {
    uint64_t ts_100ns;      // KeQuerySystemTimePrecise() absolute time
    uint32_t pid;
    uint16_t protocol;      // IPPROTO_UDP=17, IPPROTO_TCP=6
    uint8_t  ip_version;    // 4 or 6
    uint8_t  event_type;    // WFPNETLOG_EVENT_*
    uint8_t  direction;     // WFPNETLOG_DIR_* (UDP only)
    uint8_t  reserved[3];
    uint32_t duration_ms;   // 0 for UDP
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  src_ip[16];    // IPv4 stored in last 4 bytes
    uint8_t  dst_ip[16];    // IPv4 stored in last 4 bytes
} WFPNETLOG_EVENT;
