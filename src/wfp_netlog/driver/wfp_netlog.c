#include <ntddk.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <initguid.h>
#include "../include/wfp_netlog_shared.h"

#define WFPNETLOG_TAG 'gLpW'
#define WFPNETLOG_RING_CAPACITY 8192
#define WFPNETLOG_PIDMAP_CAPACITY 16384
#define WFPNETLOG_PIDMAP_TTL_100NS (300ULL * 1000ULL * 10000ULL) // 300s

// {8D54B85C-4F90-4C5B-8DAB-1F0E9B0C9C01}
DEFINE_GUID(WFPNETLOG_SUBLAYER,
0x8d54b85c,0x4f90,0x4c5b,0x8d,0xab,0x1f,0x0e,0x9b,0x0c,0x9c,0x01);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B01}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_V4,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x01);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B02}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_V6,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x02);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B05}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_RECV_V4,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x05);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B06}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_RECV_V6,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x06);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B07}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_ASSIGN_V4,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x07);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B08}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_ASSIGN_V6,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x08);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B09}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_CLOSE_V4,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x09);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B0A}
DEFINE_GUID(WFPNETLOG_CALLOUT_UDP_CLOSE_V6,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x0a);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B03}
DEFINE_GUID(WFPNETLOG_CALLOUT_TCP_V4,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x03);

// {A2B6EE2D-8D8E-4EA5-9A7C-2C3C49C54B04}
DEFINE_GUID(WFPNETLOG_CALLOUT_TCP_V6,
0xa2b6ee2d,0x8d8e,0x4ea5,0x9a,0x7c,0x2c,0x3c,0x49,0xc5,0x4b,0x04);

typedef struct _EVENT_RING {
    KSPIN_LOCK lock;
    ULONG head;
    ULONG tail;
    WFPNETLOG_EVENT* events;
    ULONG capacity;
    ULONG dropped;
} EVENT_RING;

typedef struct _FLOW_CONTEXT {
    UINT64 start_ts_100ns;
    UINT32 pid;
    UINT8 ip_version;
    UINT16 local_port;
    UINT16 remote_port;
    UINT8 local_ip[16];
    UINT8 remote_ip[16];
} FLOW_CONTEXT;

typedef struct _PID_MAP_ENTRY {
    UINT8 state;
    UINT8 ip_version;
    UINT8 protocol;
    UINT8 reserved;
    UINT16 local_port;
    UINT32 pid;
    UINT64 last_seen_100ns;
    UINT8 local_ip[16];
} PID_MAP_ENTRY;

enum {
    PIDMAP_EMPTY = 0,
    PIDMAP_USED = 1,
    PIDMAP_DELETED = 2,
};

static EVENT_RING g_ring;
static HANDLE g_engine = NULL;
static UINT32 g_callout_udp_v4 = 0;
static UINT32 g_callout_udp_v6 = 0;
static UINT32 g_callout_udp_recv_v4 = 0;
static UINT32 g_callout_udp_recv_v6 = 0;
static UINT32 g_callout_udp_assign_v4 = 0;
static UINT32 g_callout_udp_assign_v6 = 0;
static UINT32 g_callout_udp_close_v4 = 0;
static UINT32 g_callout_udp_close_v6 = 0;
static UINT32 g_callout_tcp_v4 = 0;
static UINT32 g_callout_tcp_v6 = 0;
static PDEVICE_OBJECT g_device = NULL;
static PID_MAP_ENTRY* g_pid_map = NULL;
static KSPIN_LOCK g_pid_map_lock;

static void RingInit(EVENT_RING* ring) {
    KeInitializeSpinLock(&ring->lock);
    ring->capacity = WFPNETLOG_RING_CAPACITY;
    ring->head = 0;
    ring->tail = 0;
    ring->dropped = 0;
    ring->events = (WFPNETLOG_EVENT*)ExAllocatePoolWithTag(NonPagedPoolNx,
        sizeof(WFPNETLOG_EVENT) * ring->capacity, WFPNETLOG_TAG);
}

static void RingFree(EVENT_RING* ring) {
    if (ring->events) {
        ExFreePoolWithTag(ring->events, WFPNETLOG_TAG);
        ring->events = NULL;
    }
}

static BOOLEAN RingPush(EVENT_RING* ring, const WFPNETLOG_EVENT* ev) {
    KIRQL irql;
    BOOLEAN ok = FALSE;
    KeAcquireSpinLock(&ring->lock, &irql);
    ULONG next = (ring->head + 1) % ring->capacity;
    if (next != ring->tail) {
        ring->events[ring->head] = *ev;
        ring->head = next;
        ok = TRUE;
    } else {
        ring->dropped++;
    }
    KeReleaseSpinLock(&ring->lock, irql);
    return ok;
}

static ULONG RingPopBatch(EVENT_RING* ring, WFPNETLOG_EVENT* out, ULONG maxCount) {
    KIRQL irql;
    ULONG count = 0;
    KeAcquireSpinLock(&ring->lock, &irql);
    while (ring->tail != ring->head && count < maxCount) {
        out[count] = ring->events[ring->tail];
        ring->tail = (ring->tail + 1) % ring->capacity;
        count++;
    }
    KeReleaseSpinLock(&ring->lock, irql);
    return count;
}

static UINT64 Now100ns(void) {
    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);
    return (UINT64)now.QuadPart;
}

static UINT32 GetPidFromMeta(const FWPS_INCOMING_METADATA_VALUES0* meta) {
    if (meta && (meta->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID)) {
        return (UINT32)meta->processId;
    }
    return 0;
}

static void CopyV4To16(UINT8 dst[16], UINT32 v4) {
    RtlZeroMemory(dst, 16);
    dst[12] = (UINT8)((v4 >> 24) & 0xFF);
    dst[13] = (UINT8)((v4 >> 16) & 0xFF);
    dst[14] = (UINT8)((v4 >> 8) & 0xFF);
    dst[15] = (UINT8)(v4 & 0xFF);
}

static UINT32 HashPidKey(const UINT8 ip[16], UINT16 port, UINT8 ipVersion, UINT8 protocol) {
    UINT32 h = 2166136261u;
    for (int i = 0; i < 16; ++i) {
        h ^= ip[i];
        h *= 16777619u;
    }
    h ^= (UINT8)(port & 0xFF);
    h *= 16777619u;
    h ^= (UINT8)((port >> 8) & 0xFF);
    h *= 16777619u;
    h ^= ipVersion;
    h *= 16777619u;
    h ^= protocol;
    h *= 16777619u;
    return h;
}

static BOOLEAN PidKeyEqual(const PID_MAP_ENTRY* entry, const UINT8 ip[16],
                           UINT16 port, UINT8 ipVersion, UINT8 protocol) {
    if (entry->ip_version != ipVersion || entry->protocol != protocol || entry->local_port != port) {
        return FALSE;
    }
    return (RtlCompareMemory(entry->local_ip, ip, 16) == 16);
}

static NTSTATUS PidMapInit(void) {
    KeInitializeSpinLock(&g_pid_map_lock);
    g_pid_map = (PID_MAP_ENTRY*)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(PID_MAP_ENTRY) * WFPNETLOG_PIDMAP_CAPACITY, WFPNETLOG_TAG);
    if (!g_pid_map) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_pid_map, sizeof(PID_MAP_ENTRY) * WFPNETLOG_PIDMAP_CAPACITY);
    return STATUS_SUCCESS;
}

static void PidMapFree(void) {
    if (g_pid_map) {
        ExFreePoolWithTag(g_pid_map, WFPNETLOG_TAG);
        g_pid_map = NULL;
    }
}

static BOOLEAN PidMapGet(const UINT8 ip[16], UINT16 port, UINT8 ipVersion,
                         UINT8 protocol, UINT64 now, UINT32* pidOut) {
    if (!g_pid_map) return FALSE;
    UINT32 hash = HashPidKey(ip, port, ipVersion, protocol);
    KIRQL irql;
    KeAcquireSpinLock(&g_pid_map_lock, &irql);
    for (ULONG i = 0; i < WFPNETLOG_PIDMAP_CAPACITY; ++i) {
        ULONG idx = (hash + i) % WFPNETLOG_PIDMAP_CAPACITY;
        PID_MAP_ENTRY* entry = &g_pid_map[idx];
        if (entry->state == PIDMAP_EMPTY) {
            break;
        }
        if (entry->state == PIDMAP_USED) {
            if (now - entry->last_seen_100ns > WFPNETLOG_PIDMAP_TTL_100NS) {
                entry->state = PIDMAP_DELETED;
                continue;
            }
            if (PidKeyEqual(entry, ip, port, ipVersion, protocol)) {
                entry->last_seen_100ns = now;
                *pidOut = entry->pid;
                KeReleaseSpinLock(&g_pid_map_lock, irql);
                return TRUE;
            }
        }
    }
    KeReleaseSpinLock(&g_pid_map_lock, irql);
    return FALSE;
}

static void PidMapPut(const UINT8 ip[16], UINT16 port, UINT8 ipVersion,
                      UINT8 protocol, UINT64 now, UINT32 pid) {
    if (!g_pid_map || pid == 0) return;
    UINT32 hash = HashPidKey(ip, port, ipVersion, protocol);
    ULONG firstDeleted = (ULONG)-1;
    KIRQL irql;
    KeAcquireSpinLock(&g_pid_map_lock, &irql);
    for (ULONG i = 0; i < WFPNETLOG_PIDMAP_CAPACITY; ++i) {
        ULONG idx = (hash + i) % WFPNETLOG_PIDMAP_CAPACITY;
        PID_MAP_ENTRY* entry = &g_pid_map[idx];
        if (entry->state == PIDMAP_USED) {
            if (now - entry->last_seen_100ns > WFPNETLOG_PIDMAP_TTL_100NS) {
                entry->state = PIDMAP_DELETED;
                if (firstDeleted == (ULONG)-1) firstDeleted = idx;
                continue;
            }
            if (PidKeyEqual(entry, ip, port, ipVersion, protocol)) {
                entry->pid = pid;
                entry->last_seen_100ns = now;
                KeReleaseSpinLock(&g_pid_map_lock, irql);
                return;
            }
        } else if (entry->state == PIDMAP_DELETED) {
            if (firstDeleted == (ULONG)-1) firstDeleted = idx;
        } else {
            if (firstDeleted != (ULONG)-1) idx = firstDeleted;
            entry = &g_pid_map[idx];
            entry->state = PIDMAP_USED;
            entry->ip_version = ipVersion;
            entry->protocol = protocol;
            entry->local_port = port;
            entry->pid = pid;
            entry->last_seen_100ns = now;
            RtlCopyMemory(entry->local_ip, ip, 16);
            KeReleaseSpinLock(&g_pid_map_lock, irql);
            return;
        }
    }

    if (firstDeleted != (ULONG)-1) {
        PID_MAP_ENTRY* entry = &g_pid_map[firstDeleted];
        entry->state = PIDMAP_USED;
        entry->ip_version = ipVersion;
        entry->protocol = protocol;
        entry->local_port = port;
        entry->pid = pid;
        entry->last_seen_100ns = now;
        RtlCopyMemory(entry->local_ip, ip, 16);
    }
    KeReleaseSpinLock(&g_pid_map_lock, irql);
}

static void PidMapDelete(const UINT8 ip[16], UINT16 port, UINT8 ipVersion, UINT8 protocol) {
    if (!g_pid_map) return;
    UINT32 hash = HashPidKey(ip, port, ipVersion, protocol);
    KIRQL irql;
    KeAcquireSpinLock(&g_pid_map_lock, &irql);
    for (ULONG i = 0; i < WFPNETLOG_PIDMAP_CAPACITY; ++i) {
        ULONG idx = (hash + i) % WFPNETLOG_PIDMAP_CAPACITY;
        PID_MAP_ENTRY* entry = &g_pid_map[idx];
        if (entry->state == PIDMAP_EMPTY) {
            break;
        }
        if (entry->state == PIDMAP_USED && PidKeyEqual(entry, ip, port, ipVersion, protocol)) {
            entry->state = PIDMAP_DELETED;
            break;
        }
    }
    KeReleaseSpinLock(&g_pid_map_lock, irql);
}

static void WriteUdpEventV4(const FWPS_INCOMING_VALUES0* inFixedValues,
                            const FWPS_INCOMING_METADATA_VALUES0* inMetaValues) {
    WFPNETLOG_EVENT ev = {0};
    ev.ts_100ns = Now100ns();
    UINT32 pid = GetPidFromMeta(inMetaValues);
    ev.protocol = IPPROTO_UDP;
    ev.ip_version = 4;
    ev.event_type = WFPNETLOG_EVENT_UDP_PACKET;
    ev.duration_ms = 0;

    UINT32 localAddr = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_ADDRESS].value.uint32;
    UINT32 remoteAddr = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_PORT].value.uint16;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_PORT].value.uint16;
    UINT32 direction = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION].value.uint32;

    if (direction != FWP_DIRECTION_OUTBOUND) {
        return;
    }
    UINT8 localIp[16];
    CopyV4To16(localIp, localAddr);
    if (pid == 0) {
        UINT32 cached = 0;
        if (PidMapGet(localIp, localPort, 4, IPPROTO_UDP, ev.ts_100ns, &cached)) {
            pid = cached;
        }
    }
    ev.pid = pid;
    ev.direction = WFPNETLOG_DIR_OUTBOUND;
    ev.src_port = localPort;
    ev.dst_port = remotePort;
    CopyV4To16(ev.src_ip, localAddr);
    CopyV4To16(ev.dst_ip, remoteAddr);

    RingPush(&g_ring, &ev);
}

static void WriteUdpEventV6(const FWPS_INCOMING_VALUES0* inFixedValues,
                            const FWPS_INCOMING_METADATA_VALUES0* inMetaValues) {
    WFPNETLOG_EVENT ev = {0};
    ev.ts_100ns = Now100ns();
    UINT32 pid = GetPidFromMeta(inMetaValues);
    ev.protocol = IPPROTO_UDP;
    ev.ip_version = 6;
    ev.event_type = WFPNETLOG_EVENT_UDP_PACKET;
    ev.duration_ms = 0;

    const FWP_BYTE_ARRAY16* localAddr = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_ADDRESS].value.byteArray16;
    const FWP_BYTE_ARRAY16* remoteAddr = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_ADDRESS].value.byteArray16;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_LOCAL_PORT].value.uint16;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_IP_REMOTE_PORT].value.uint16;
    UINT32 direction = inFixedValues->incomingValue[FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION].value.uint32;

    if (direction != FWP_DIRECTION_OUTBOUND) {
        return;
    }
    UINT8 localIp[16] = {0};
    if (localAddr) RtlCopyMemory(localIp, localAddr->byteArray16, 16);
    if (pid == 0) {
        UINT32 cached = 0;
        if (PidMapGet(localIp, localPort, 6, IPPROTO_UDP, ev.ts_100ns, &cached)) {
            pid = cached;
        }
    }
    ev.pid = pid;
    ev.direction = WFPNETLOG_DIR_OUTBOUND;
    ev.src_port = localPort;
    ev.dst_port = remotePort;
    if (localAddr) RtlCopyMemory(ev.src_ip, localAddr->byteArray16, 16);
    if (remoteAddr) RtlCopyMemory(ev.dst_ip, remoteAddr->byteArray16, 16);

    RingPush(&g_ring, &ev);
}

static void WriteUdpRecvEventV4(const FWPS_INCOMING_VALUES0* inFixedValues,
                                const FWPS_INCOMING_METADATA_VALUES0* inMetaValues) {
    WFPNETLOG_EVENT ev = {0};
    ev.ts_100ns = Now100ns();
    UINT32 pid = GetPidFromMeta(inMetaValues);
    ev.protocol = IPPROTO_UDP;
    ev.ip_version = 4;
    ev.event_type = WFPNETLOG_EVENT_UDP_PACKET;
    ev.direction = WFPNETLOG_DIR_INBOUND;
    ev.duration_ms = 0;

    UINT32 localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS].value.uint32;
    UINT32 remoteAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT].value.uint16;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT].value.uint16;

    UINT8 localIp[16];
    CopyV4To16(localIp, localAddr);
    if (pid == 0) {
        UINT32 cached = 0;
        if (PidMapGet(localIp, localPort, 4, IPPROTO_UDP, ev.ts_100ns, &cached)) {
            pid = cached;
        }
    }
    ev.pid = pid;
    ev.src_port = remotePort;
    ev.dst_port = localPort;
    CopyV4To16(ev.src_ip, remoteAddr);
    CopyV4To16(ev.dst_ip, localAddr);

    RingPush(&g_ring, &ev);
}

static void WriteUdpRecvEventV6(const FWPS_INCOMING_VALUES0* inFixedValues,
                                const FWPS_INCOMING_METADATA_VALUES0* inMetaValues) {
    WFPNETLOG_EVENT ev = {0};
    ev.ts_100ns = Now100ns();
    UINT32 pid = GetPidFromMeta(inMetaValues);
    ev.protocol = IPPROTO_UDP;
    ev.ip_version = 6;
    ev.event_type = WFPNETLOG_EVENT_UDP_PACKET;
    ev.direction = WFPNETLOG_DIR_INBOUND;
    ev.duration_ms = 0;

    const FWP_BYTE_ARRAY16* localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS].value.byteArray16;
    const FWP_BYTE_ARRAY16* remoteAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS].value.byteArray16;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT].value.uint16;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT].value.uint16;

    UINT8 localIp[16] = {0};
    if (localAddr) RtlCopyMemory(localIp, localAddr->byteArray16, 16);
    if (pid == 0) {
        UINT32 cached = 0;
        if (PidMapGet(localIp, localPort, 6, IPPROTO_UDP, ev.ts_100ns, &cached)) {
            pid = cached;
        }
    }
    ev.pid = pid;
    ev.src_port = remotePort;
    ev.dst_port = localPort;
    if (remoteAddr) RtlCopyMemory(ev.src_ip, remoteAddr->byteArray16, 16);
    if (localAddr) RtlCopyMemory(ev.dst_ip, localAddr->byteArray16, 16);

    RingPush(&g_ring, &ev);
}

static void WriteUdpAssignV4(const FWPS_INCOMING_VALUES0* inFixedValues,
                             const FWPS_INCOMING_METADATA_VALUES0* inMetaValues) {
    UINT8 proto = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_UDP) return;
    UINT32 pid = GetPidFromMeta(inMetaValues);
    if (pid == 0) return;

    UINT32 localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_ADDRESS].value.uint32;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_PORT].value.uint16;
    UINT8 localIp[16];
    CopyV4To16(localIp, localAddr);
    PidMapPut(localIp, localPort, 4, IPPROTO_UDP, Now100ns(), pid);
}

static void WriteUdpAssignV6(const FWPS_INCOMING_VALUES0* inFixedValues,
                             const FWPS_INCOMING_METADATA_VALUES0* inMetaValues) {
    UINT8 proto = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_UDP) return;
    UINT32 pid = GetPidFromMeta(inMetaValues);
    if (pid == 0) return;

    const FWP_BYTE_ARRAY16* localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_LOCAL_ADDRESS].value.byteArray16;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V6_IP_LOCAL_PORT].value.uint16;
    UINT8 localIp[16] = {0};
    if (localAddr) RtlCopyMemory(localIp, localAddr->byteArray16, 16);
    PidMapPut(localIp, localPort, 6, IPPROTO_UDP, Now100ns(), pid);
}

static void WriteUdpCloseV4(const FWPS_INCOMING_VALUES0* inFixedValues) {
    UINT8 proto = inFixedValues->incomingValue[FWPS_FIELD_ALE_ENDPOINT_CLOSURE_V4_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_UDP) return;
    UINT32 localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_ENDPOINT_CLOSURE_V4_IP_LOCAL_ADDRESS].value.uint32;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_ENDPOINT_CLOSURE_V4_IP_LOCAL_PORT].value.uint16;
    UINT8 localIp[16];
    CopyV4To16(localIp, localAddr);
    PidMapDelete(localIp, localPort, 4, IPPROTO_UDP);
}

static void WriteUdpCloseV6(const FWPS_INCOMING_VALUES0* inFixedValues) {
    UINT8 proto = inFixedValues->incomingValue[FWPS_FIELD_ALE_ENDPOINT_CLOSURE_V6_IP_PROTOCOL].value.uint8;
    if (proto != IPPROTO_UDP) return;
    const FWP_BYTE_ARRAY16* localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_ENDPOINT_CLOSURE_V6_IP_LOCAL_ADDRESS].value.byteArray16;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_ENDPOINT_CLOSURE_V6_IP_LOCAL_PORT].value.uint16;
    UINT8 localIp[16] = {0};
    if (localAddr) RtlCopyMemory(localIp, localAddr->byteArray16, 16);
    PidMapDelete(localIp, localPort, 6, IPPROTO_UDP);
}

static void NTAPI UdpClassifyV4(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpEventV4(inFixedValues, inMetaValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpClassifyV6(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpEventV6(inFixedValues, inMetaValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpAssignClassifyV4(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpAssignV4(inFixedValues, inMetaValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpAssignClassifyV6(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpAssignV6(inFixedValues, inMetaValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpCloseClassifyV4(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpCloseV4(inFixedValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpCloseClassifyV6(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpCloseV6(inFixedValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpRecvClassifyV4(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpRecvEventV4(inFixedValues, inMetaValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI UdpRecvClassifyV6(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    WriteUdpRecvEventV6(inFixedValues, inMetaValues);
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI TcpFlowDeleteV4(UINT16 layerId, UINT32 calloutId, UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);

    FLOW_CONTEXT* ctx = (FLOW_CONTEXT*)(UINT_PTR)flowContext;
    if (!ctx) return;

    WFPNETLOG_EVENT ev = {0};
    ev.ts_100ns = Now100ns();
    ev.pid = ctx->pid;
    ev.protocol = IPPROTO_TCP;
    ev.ip_version = 4;
    ev.event_type = WFPNETLOG_EVENT_TCP_END;
    ev.duration_ms = (UINT32)((ev.ts_100ns - ctx->start_ts_100ns) / 10000);
    ev.src_port = ctx->local_port;
    ev.dst_port = ctx->remote_port;
    RtlCopyMemory(ev.src_ip, ctx->local_ip, 16);
    RtlCopyMemory(ev.dst_ip, ctx->remote_ip, 16);

    RingPush(&g_ring, &ev);
    ExFreePoolWithTag(ctx, WFPNETLOG_TAG);
}

static void NTAPI TcpFlowDeleteV6(UINT16 layerId, UINT32 calloutId, UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);

    FLOW_CONTEXT* ctx = (FLOW_CONTEXT*)(UINT_PTR)flowContext;
    if (!ctx) return;

    WFPNETLOG_EVENT ev = {0};
    ev.ts_100ns = Now100ns();
    ev.pid = ctx->pid;
    ev.protocol = IPPROTO_TCP;
    ev.ip_version = 6;
    ev.event_type = WFPNETLOG_EVENT_TCP_END;
    ev.duration_ms = (UINT32)((ev.ts_100ns - ctx->start_ts_100ns) / 10000);
    ev.src_port = ctx->local_port;
    ev.dst_port = ctx->remote_port;
    RtlCopyMemory(ev.src_ip, ctx->local_ip, 16);
    RtlCopyMemory(ev.dst_ip, ctx->remote_ip, 16);

    RingPush(&g_ring, &ev);
    ExFreePoolWithTag(ctx, WFPNETLOG_TAG);
}

static void TcpFlowStartCommon(const FWPS_INCOMING_VALUES0* inFixedValues,
                               const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                               UINT8 ipVersion,
                               UINT16 localPort,
                               UINT16 remotePort,
                               const UINT8 localIp[16],
                               const UINT8 remoteIp[16],
                               UINT64 flowHandle,
                               UINT32 calloutId) {
    if (!(inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_FLOW_HANDLE)) {
        return;
    }

    FLOW_CONTEXT* ctx = (FLOW_CONTEXT*)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(FLOW_CONTEXT), WFPNETLOG_TAG);
    if (!ctx) return;
    RtlZeroMemory(ctx, sizeof(FLOW_CONTEXT));

    ctx->start_ts_100ns = Now100ns();
    ctx->pid = GetPidFromMeta(inMetaValues);
    ctx->ip_version = ipVersion;
    ctx->local_port = localPort;
    ctx->remote_port = remotePort;
    RtlCopyMemory(ctx->local_ip, localIp, 16);
    RtlCopyMemory(ctx->remote_ip, remoteIp, 16);

    FwpsFlowAssociateContext0(flowHandle, (UINT16)inFixedValues->layerId, calloutId, (UINT64)(UINT_PTR)ctx);
}

static void NTAPI TcpClassifyV4(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    if (!inMetaValues) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    UINT32 localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS].value.uint32;
    UINT32 remoteAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT].value.uint16;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value.uint16;

    UINT8 localIp[16];
    UINT8 remoteIp[16];
    CopyV4To16(localIp, localAddr);
    CopyV4To16(remoteIp, remoteAddr);

    TcpFlowStartCommon(inFixedValues, inMetaValues, 4, localPort, remotePort, localIp, remoteIp,
                       inMetaValues->flowHandle, g_callout_tcp_v4);

    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static void NTAPI TcpClassifyV6(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER0* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }

    if (!inMetaValues) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    const FWP_BYTE_ARRAY16* localAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_ADDRESS].value.byteArray16;
    const FWP_BYTE_ARRAY16* remoteAddr = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS].value.byteArray16;
    UINT16 localPort = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT].value.uint16;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT].value.uint16;

    UINT8 localIp[16] = {0};
    UINT8 remoteIp[16] = {0};
    if (localAddr) RtlCopyMemory(localIp, localAddr->byteArray16, 16);
    if (remoteAddr) RtlCopyMemory(remoteIp, remoteAddr->byteArray16, 16);

    TcpFlowStartCommon(inFixedValues, inMetaValues, 6, localPort, remotePort, localIp, remoteIp,
                       inMetaValues->flowHandle, g_callout_tcp_v6);

    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static NTSTATUS RegisterCallout(const GUID* calloutKey, FWPS_CALLOUT_CLASSIFY_FN0 classifyFn,
                                FWPS_CALLOUT_NOTIFY_FN0 notifyFn, FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 flowDeleteFn,
                                UINT32* calloutId, const GUID* layerKey, const wchar_t* name) {
    FWPS_CALLOUT0 callout = {0};
    callout.calloutKey = *calloutKey;
    callout.classifyFn = classifyFn;
    callout.notifyFn = notifyFn;
    callout.flowDeleteFn = flowDeleteFn;

    NTSTATUS status = FwpsCalloutRegister(g_device, &callout, calloutId);
    if (!NT_SUCCESS(status)) return status;

    FWPM_CALLOUT0 mCallout = {0};
    mCallout.calloutKey = *calloutKey;
    mCallout.displayData.name = (wchar_t*)name;
    mCallout.applicableLayer = *layerKey;

    status = FwpmCalloutAdd0(g_engine, &mCallout, NULL, NULL);
    return status;
}

static NTSTATUS AddFilterProto(const GUID* layerKey, const GUID* calloutKey,
                               const wchar_t* name, UINT8 protocol) {
    FWPM_FILTER0 filter = {0};
    FWPM_FILTER_CONDITION0 cond = {0};

    cond.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_UINT8;
    cond.conditionValue.uint8 = protocol;

    filter.displayData.name = (wchar_t*)name;
    filter.layerKey = *layerKey;
    filter.subLayerKey = WFPNETLOG_SUBLAYER;
    filter.weight.type = FWP_EMPTY;
    filter.numFilterConditions = 1;
    filter.filterCondition = &cond;
    filter.action.type = FWP_ACTION_CALLOUT_INSPECTION;
    filter.action.calloutKey = *calloutKey;
    return FwpmFilterAdd0(g_engine, &filter, NULL, NULL);
}

static NTSTATUS RegisterWfp(void) {
    FWPM_SESSION0 session = {0};
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    NTSTATUS status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_engine);
    if (!NT_SUCCESS(status)) return status;

    FWPM_SUBLAYER0 sublayer = {0};
    sublayer.subLayerKey = WFPNETLOG_SUBLAYER;
    sublayer.displayData.name = L"WfpNetlog";
    sublayer.weight = 0x100;

    status = FwpmSubLayerAdd0(g_engine, &sublayer, NULL);
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_V4, UdpClassifyV4, NULL, NULL,
                             &g_callout_udp_v4, &FWPM_LAYER_DATAGRAM_DATA_V4, L"WfpNetlog UDP v4");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_V6, UdpClassifyV6, NULL, NULL,
                             &g_callout_udp_v6, &FWPM_LAYER_DATAGRAM_DATA_V6, L"WfpNetlog UDP v6");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_ASSIGN_V4, UdpAssignClassifyV4, NULL, NULL,
                             &g_callout_udp_assign_v4, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, L"WfpNetlog UDP assign v4");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_ASSIGN_V6, UdpAssignClassifyV6, NULL, NULL,
                             &g_callout_udp_assign_v6, &FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, L"WfpNetlog UDP assign v6");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_CLOSE_V4, UdpCloseClassifyV4, NULL, NULL,
                             &g_callout_udp_close_v4, &FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4, L"WfpNetlog UDP close v4");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_CLOSE_V6, UdpCloseClassifyV6, NULL, NULL,
                             &g_callout_udp_close_v6, &FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V6, L"WfpNetlog UDP close v6");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_RECV_V4, UdpRecvClassifyV4, NULL, NULL,
                             &g_callout_udp_recv_v4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, L"WfpNetlog UDP recv v4");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_UDP_RECV_V6, UdpRecvClassifyV6, NULL, NULL,
                             &g_callout_udp_recv_v6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, L"WfpNetlog UDP recv v6");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_TCP_V4, TcpClassifyV4, NULL, TcpFlowDeleteV4,
                             &g_callout_tcp_v4, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, L"WfpNetlog TCP v4");
    if (!NT_SUCCESS(status)) return status;

    status = RegisterCallout(&WFPNETLOG_CALLOUT_TCP_V6, TcpClassifyV6, NULL, TcpFlowDeleteV6,
                             &g_callout_tcp_v6, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, L"WfpNetlog TCP v6");
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_DATAGRAM_DATA_V4, &WFPNETLOG_CALLOUT_UDP_V4,
                            L"WfpNetlog UDP v4 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_DATAGRAM_DATA_V6, &WFPNETLOG_CALLOUT_UDP_V6,
                            L"WfpNetlog UDP v6 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, &WFPNETLOG_CALLOUT_UDP_ASSIGN_V4,
                            L"WfpNetlog UDP assign v4 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, &WFPNETLOG_CALLOUT_UDP_ASSIGN_V6,
                            L"WfpNetlog UDP assign v6 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4, &WFPNETLOG_CALLOUT_UDP_CLOSE_V4,
                            L"WfpNetlog UDP close v4 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V6, &WFPNETLOG_CALLOUT_UDP_CLOSE_V6,
                            L"WfpNetlog UDP close v6 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &WFPNETLOG_CALLOUT_UDP_RECV_V4,
                            L"WfpNetlog UDP recv v4 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, &WFPNETLOG_CALLOUT_UDP_RECV_V6,
                            L"WfpNetlog UDP recv v6 filter", IPPROTO_UDP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, &WFPNETLOG_CALLOUT_TCP_V4,
                            L"WfpNetlog TCP v4 filter", IPPROTO_TCP);
    if (!NT_SUCCESS(status)) return status;

    status = AddFilterProto(&FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, &WFPNETLOG_CALLOUT_TCP_V6,
                            L"WfpNetlog TCP v6 filter", IPPROTO_TCP);
    return status;
}

static void UnregisterWfp(void) {
    if (g_engine) {
        FwpmEngineClose0(g_engine);
        g_engine = NULL;
    }

    if (g_callout_udp_v4) FwpsCalloutUnregisterById(g_callout_udp_v4);
    if (g_callout_udp_v6) FwpsCalloutUnregisterById(g_callout_udp_v6);
    if (g_callout_udp_recv_v4) FwpsCalloutUnregisterById(g_callout_udp_recv_v4);
    if (g_callout_udp_recv_v6) FwpsCalloutUnregisterById(g_callout_udp_recv_v6);
    if (g_callout_udp_assign_v4) FwpsCalloutUnregisterById(g_callout_udp_assign_v4);
    if (g_callout_udp_assign_v6) FwpsCalloutUnregisterById(g_callout_udp_assign_v6);
    if (g_callout_udp_close_v4) FwpsCalloutUnregisterById(g_callout_udp_close_v4);
    if (g_callout_udp_close_v6) FwpsCalloutUnregisterById(g_callout_udp_close_v6);
    if (g_callout_tcp_v4) FwpsCalloutUnregisterById(g_callout_tcp_v4);
    if (g_callout_tcp_v6) FwpsCalloutUnregisterById(g_callout_tcp_v6);
}

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_WFPNETLOG_READ) {
        ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
        ULONG maxCount = outLen / sizeof(WFPNETLOG_EVENT);

        if (maxCount == 0) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            WFPNETLOG_EVENT* outBuf = (WFPNETLOG_EVENT*)MmGetSystemAddressForMdlSafe(
                Irp->MdlAddress, NormalPagePriority);
            if (!outBuf) {
                status = STATUS_INSUFFICIENT_RESOURCES;
            } else {
                ULONG count = RingPopBatch(&g_ring, outBuf, maxCount);
                info = count * sizeof(WFPNETLOG_EVENT);
                status = (count > 0) ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES;
            }
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

void DriverUnload(PDRIVER_OBJECT DriverObject) {
    UnregisterWfp();
    RingFree(&g_ring);
    PidMapFree();

    UNICODE_STRING symName;
    RtlInitUnicodeString(&symName, WFPNETLOG_SYMBOLIC_NAME);
    IoDeleteSymbolicLink(&symName);

    if (g_device) {
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING devName;
    UNICODE_STRING symName;
    RtlInitUnicodeString(&devName, WFPNETLOG_DEVICE_NAME);
    RtlInitUnicodeString(&symName, WFPNETLOG_SYMBOLIC_NAME);

    NTSTATUS status = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_NETWORK,
                                     0, FALSE, &g_device);
    if (!NT_SUCCESS(status)) return status;

    status = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(status)) return status;

    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;

    RingInit(&g_ring);
    status = PidMapInit();
    if (!NT_SUCCESS(status)) {
        DriverUnload(DriverObject);
        return status;
    }

    status = RegisterWfp();
    if (!NT_SUCCESS(status)) {
        DriverUnload(DriverObject);
        return status;
    }

    return STATUS_SUCCESS;
}
