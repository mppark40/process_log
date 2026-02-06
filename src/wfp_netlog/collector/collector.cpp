#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>
#include <chrono>
#include <iostream>
#include "../include/wfp_netlog_shared.h"

#pragma comment(lib, "Ws2_32.lib")

struct ProcInfo {
    std::string name;
    uint32_t ppid;
    uint64_t last_update_ms;
};

static std::unordered_map<uint32_t, ProcInfo> g_proc_cache;
static const uint64_t PROC_CACHE_TTL_MS = 30000;

static uint64_t NowMs() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return (uli.QuadPart - 116444736000000000ULL) / 10000ULL;
}

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    if (needed <= 0) return std::string();
    std::string out(needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], needed, NULL, NULL);
    return out;
}

static std::string BaseNameFromPath(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return WideToUtf8(path);
    return WideToUtf8(path.substr(pos + 1));
}

typedef LONG NTSTATUS;
typedef struct _PROCESS_BASIC_INFORMATION {
    PVOID Reserved1;
    PVOID PebBaseAddress;
    PVOID Reserved2[2];
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

typedef NTSTATUS (WINAPI* NtQueryInformationProcessFn)(HANDLE, UINT, PVOID, ULONG, PULONG);

static uint32_t QueryParentPid(HANDLE hProcess) {
    static NtQueryInformationProcessFn NtQueryInformationProcess =
        (NtQueryInformationProcessFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");

    if (!NtQueryInformationProcess) return 0;
    PROCESS_BASIC_INFORMATION pbi = {0};
    NTSTATUS status = NtQueryInformationProcess(hProcess, 0, &pbi, sizeof(pbi), NULL);
    if (status != 0) return 0;
    return (uint32_t)(ULONG_PTR)pbi.InheritedFromUniqueProcessId;
}

static ProcInfo GetProcInfo(uint32_t pid) {
    uint64_t now = NowMs();
    auto it = g_proc_cache.find(pid);
    if (it != g_proc_cache.end() && (now - it->second.last_update_ms) < PROC_CACHE_TTL_MS) {
        return it->second;
    }

    ProcInfo info;
    info.ppid = 0;
    info.last_update_ms = now;

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProcess) {
        wchar_t buf[MAX_PATH];
        DWORD size = (DWORD)(sizeof(buf) / sizeof(buf[0]));
        if (QueryFullProcessImageNameW(hProcess, 0, buf, &size)) {
            info.name = BaseNameFromPath(buf);
        }
        info.ppid = QueryParentPid(hProcess);
        CloseHandle(hProcess);
    }

    if (info.name.empty()) {
        info.name = "unknown";
    }

    g_proc_cache[pid] = info;
    return info;
}

static std::string CsvEscape(const std::string& s) {
    if (s.find_first_of(",\"") == std::string::npos) {
        return s;
    }
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (char c : s) {
        if (c == '"') out.push_back('"');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

static std::string IpToString(const WFPNETLOG_EVENT& ev, bool src) {
    char buf[INET6_ADDRSTRLEN] = {0};
    if (ev.ip_version == 4) {
        IN_ADDR addr = {0};
        const uint8_t* ip = src ? ev.src_ip : ev.dst_ip;
        memcpy(&addr.S_un.S_addr, ip + 12, 4);
        InetNtopA(AF_INET, &addr, buf, sizeof(buf));
    } else {
        IN6_ADDR addr6 = {0};
        const uint8_t* ip = src ? ev.src_ip : ev.dst_ip;
        memcpy(&addr6, ip, 16);
        InetNtopA(AF_INET6, &addr6, buf, sizeof(buf));
    }
    return std::string(buf);
}

static uint64_t EventUnixMs(uint64_t ts_100ns) {
    if (ts_100ns < 116444736000000000ULL) return 0;
    return (ts_100ns - 116444736000000000ULL) / 10000ULL;
}

static bool g_running = true;

static BOOL WINAPI CtrlHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        g_running = false;
        return TRUE;
    }
    return FALSE;
}

static bool FileHasContent(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    return f.tellg() > 0;
}

static void WriteCsvLine(std::ostream& out,
                         const ProcInfo& info,
                         const WFPNETLOG_EVENT& ev,
                         const std::string& srcIp,
                         const std::string& dstIp,
                         const char* proto,
                         uint64_t start_ms,
                         bool has_end,
                         uint64_t end_ms,
                         uint32_t duration_ms) {
    out << CsvEscape(info.name) << ','
        << ev.pid << ','
        << info.ppid << ','
        << srcIp << ','
        << ev.src_port << ','
        << proto << ','
        << dstIp << ','
        << ev.dst_port << ','
        << start_ms << ',';
    if (has_end) {
        out << end_ms;
    }
    out << ',';
    if (has_end) {
        out << duration_ms;
    }
    out << '\n';
}

int main(int argc, char** argv) {
    bool emitHeader = true;
    std::string unknownPath;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--no-header") {
            emitHeader = false;
        } else if (arg == "--unknown" && i + 1 < argc) {
            unknownPath = argv[++i];
        }
    }

    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    HANDLE hDevice = CreateFileW(WFPNETLOG_WIN32_NAME, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) {
        std::cerr << "failed to open device" << std::endl;
        return 1;
    }

    std::ios::sync_with_stdio(false);

    const char* header = "process,pid,ppid,src_ip,src_port,protocol,dst_ip,dst_port,start_ts_ms,end_ts_ms,duration_ms\n";
    std::ofstream unknownFile;
    bool unknownEnabled = !unknownPath.empty();
    if (unknownEnabled) {
        bool hasContent = FileHasContent(unknownPath);
        unknownFile.open(unknownPath, std::ios::app);
        if (!hasContent && unknownFile) {
            unknownFile << header;
            unknownFile.flush();
        }
        if (!unknownFile) {
            std::cerr << "failed to open unknown pid file" << std::endl;
            unknownEnabled = false;
        }
    }

    if (emitHeader) {
        std::cout << header;
        std::cout.flush();
    }

    const size_t kBatch = 256;
    std::vector<WFPNETLOG_EVENT> buffer(kBatch);

    while (g_running) {
        DWORD bytes = 0;
        BOOL ok = DeviceIoControl(hDevice, IOCTL_WFPNETLOG_READ, NULL, 0,
                                  buffer.data(), (DWORD)(buffer.size() * sizeof(WFPNETLOG_EVENT)),
                                  &bytes, NULL);
        if (!ok) {
            DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_ITEMS || err == ERROR_HANDLE_EOF) {
                Sleep(1);
                continue;
            }
            std::cerr << "device io failed: " << err << std::endl;
            Sleep(50);
            continue;
        }

        size_t count = bytes / sizeof(WFPNETLOG_EVENT);
        for (size_t i = 0; i < count; ++i) {
            const WFPNETLOG_EVENT& ev = buffer[i];
            ProcInfo info = GetProcInfo(ev.pid);

            std::string srcIp = IpToString(ev, true);
            std::string dstIp = IpToString(ev, false);
            const char* proto = (ev.protocol == IPPROTO_TCP) ? "tcp" : "udp";
            uint64_t end_ms = EventUnixMs(ev.ts_100ns);
            uint64_t start_ms = end_ms;
            uint32_t duration_ms = 0;
            bool has_end = (ev.protocol == IPPROTO_TCP && ev.event_type == WFPNETLOG_EVENT_TCP_END);
            if (has_end) {
                duration_ms = ev.duration_ms;
                if (end_ms >= duration_ms) {
                    start_ms = end_ms - duration_ms;
                } else {
                    start_ms = 0;
                }
            }

            WriteCsvLine(std::cout, info, ev, srcIp, dstIp, proto, start_ms, has_end, end_ms, duration_ms);
            if (unknownEnabled && ev.pid == 0) {
                WriteCsvLine(unknownFile, info, ev, srcIp, dstIp, proto, start_ms, has_end, end_ms, duration_ms);
            }
        }
        std::cout.flush();
    }

    CloseHandle(hDevice);
    return 0;
}
