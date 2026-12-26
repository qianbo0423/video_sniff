// wdcli - WinDivert packet capture / impairment tool.
//
// Standalone companion to sniff_qt6. Uses the WinDivert driver (officially
// signed WinDivert.dll/WinDivert64.sys are deployed next to the exe) to:
//   - capture raw IP packets (loopback included, no adapter needed) and write
//     a standard pcapng file with LINKTYPE_ETHERNET, prepending a synthetic
//     Ethernet header so sniff_qt6 / Wireshark / sniffcli can open it
//   - annotate each packet with the owning process (PID + name), tracked via
//     a parallel FLOW-layer handle, stored as a pcapng per-packet comment
//   - impair matching traffic (drop / delay / duplicate) to test streaming
//     robustness
//
// WinDivert is loaded dynamically (LoadLibrary) so no import library is
// needed with MinGW. Requires administrator privileges.
//
// Usage:
//   wdcli capture --out file.pcapng [--filter "<WinDivert filter>"]
//                 [--seconds N] [--max-packets N] [--no-process]
//   wdcli impair  --filter "<WinDivert filter>" [--drop-prob P]
//                 [--delay-ms N] [--duplicate-prob P] [--seconds N]
//
// WinDivert filters use the WinDivert filter language, e.g.
//   "tcp.DstPort == 554", "ip.DstAddr == 192.168.1.50", "udp", "loopback"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <string>
#include <thread>
#include <vector>

// Minimal WinDivert API surface (mirrors windivert.h), loaded dynamically.
typedef struct {
    INT64 Timestamp;
    UINT32 Layer : 8;
    UINT32 Event : 8;
    UINT32 Sniffed : 1;
    UINT32 Outbound : 1;
    UINT32 Loopback : 1;
    UINT32 Impostor : 1;
    UINT32 IPv6 : 1;
    UINT32 IPChecksum : 1;
    UINT32 TCPChecksum : 1;
    UINT32 UDPChecksum : 1;
    UINT32 Reserved1 : 8;
    UINT32 Reserved2;
    union {
        struct { UINT32 IfIdx; UINT32 SubIfIdx; } Network;
        struct {
            UINT64 EndpointId;
            UINT64 ParentEndpointId;
            UINT32 ProcessId;
            UINT32 LocalAddr[4];
            UINT32 RemoteAddr[4];
            UINT16 LocalPort;
            UINT16 RemotePort;
            UINT8 Protocol;
        } Flow;
        UINT8 Reserved3[64];
    };
} WD_ADDRESS, *PWD_ADDRESS;

typedef enum { WD_LAYER_NETWORK = 0, WD_LAYER_FLOW = 2 } WD_LAYER;
#define WD_FLAG_SNIFF 0x0001

typedef HANDLE (*WD_OPEN)(const char *, WD_LAYER, INT16, UINT64);
typedef BOOL (*WD_RECV)(HANDLE, PWD_ADDRESS, PVOID, UINT, UINT *);
typedef BOOL (*WD_SEND)(HANDLE, PWD_ADDRESS, PVOID, UINT, UINT *);
typedef BOOL (*WD_CLOSE)(HANDLE);

static WD_OPEN pOpen;
static WD_RECV pRecv;
static WD_SEND pSend;
static WD_CLOSE pClose;

static bool loadWinDivert()
{
    HMODULE mod = LoadLibraryA("WinDivert.dll");
    if (!mod) {
        fprintf(stderr, "cannot load WinDivert.dll (error %lu); "
                        "run from the wdcli/bin directory\n", GetLastError());
        return false;
    }
    pOpen = (WD_OPEN)(void *)GetProcAddress(mod, "WinDivertOpen");
    pRecv = (WD_RECV)(void *)GetProcAddress(mod, "WinDivertRecv");
    pSend = (WD_SEND)(void *)GetProcAddress(mod, "WinDivertSend");
    pClose = (WD_CLOSE)(void *)GetProcAddress(mod, "WinDivertClose");
    return pOpen && pRecv && pSend && pClose;
}

// ---------------------------------------------------------------- flow PID map

struct FlowKey {
    UINT8 proto;
    UINT32 a[4];
    UINT32 b[4];
    UINT16 pa;
    UINT16 pb;
    bool operator<(const FlowKey &o) const
    {
        if (proto != o.proto) return proto < o.proto;
        int c = memcmp(a, o.a, sizeof(a));
        if (c) return c < 0;
        c = memcmp(b, o.b, sizeof(b));
        if (c) return c < 0;
        if (pa != o.pa) return pa < o.pa;
        return pa == o.pa ? pb < o.pb : pb < o.pb;
    }
};

struct FlowInfo {
    DWORD pid;
    std::string name;
};

static std::map<FlowKey, FlowInfo> g_flows;
static SRWLOCK g_flowLock = SRWLOCK_INIT;

// FLOW-layer reader thread: tracks flow establishment/deletion -> process.
static void flowThread()
{
    WD_ADDRESS addr;
    UINT8 packet[16];
    UINT len;
    // Note: WinDivert ports are in network byte order at the FLOW layer.
    HANDLE h = pOpen("tcp || udp", WD_LAYER_FLOW, 0, 0);
    if (h == INVALID_HANDLE_VALUE)
        return;
    while (pRecv(h, &addr, packet, sizeof(packet), &len)) {
        FlowKey k;
        k.proto = addr.Flow.Protocol;
        memcpy(k.a, addr.Flow.LocalAddr, sizeof(k.a));
        memcpy(k.b, addr.Flow.RemoteAddr, sizeof(k.b));
        k.pa = addr.Flow.LocalPort;
        k.pb = addr.Flow.RemotePort;
        AcquireSRWLockExclusive(&g_flowLock);
        if (addr.Event == 1) { // FLOW_ESTABLISHED
            FlowInfo info;
            info.pid = addr.Flow.ProcessId;
            char name[MAX_PATH] = {0};
            HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, info.pid);
            if (ph) {
                DWORD sz = sizeof(name);
                QueryFullProcessImageNameA(ph, 0, name, &sz);
                CloseHandle(ph);
                const char *base = strrchr(name, '\\');
                info.name = base ? base + 1 : name;
            } else {
                info.name = "?";
            }
            g_flows[k] = info;
            FlowKey rk = k;
            std::swap(rk.a, rk.b);
            std::swap(rk.pa, rk.pb);
            g_flows[rk] = info;
        } else if (addr.Event == 2) { // FLOW_DELETED
            g_flows.erase(k);
            FlowKey rk = k;
            std::swap(rk.a, rk.b);
            std::swap(rk.pa, rk.pb);
            g_flows.erase(rk);
        }
        ReleaseSRWLockExclusive(&g_flowLock);
    }
    pClose(h);
}

// --------------------------------------------------------------- pcapng writer

static FILE *g_pcap = nullptr;

static void put32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back(x & 0xff); v.push_back((x >> 8) & 0xff);
    v.push_back((x >> 16) & 0xff); v.push_back((x >> 24) & 0xff);
}
static void put16(std::vector<uint8_t> &v, uint16_t x)
{
    v.push_back(x & 0xff); v.push_back((x >> 8) & 0xff);
}

static void writeBlock(uint32_t type, const std::vector<uint8_t> &body)
{
    std::vector<uint8_t> blk;
    put32(blk, type);
    put32(blk, uint32_t(body.size() + 12));
    blk.insert(blk.end(), body.begin(), body.end());
    put32(blk, uint32_t(body.size() + 12)); // trailing length repeats body len
    fwrite(blk.data(), 1, blk.size(), g_pcap);
}

static void writeShb()
{
    std::vector<uint8_t> body;
    put32(body, 0x1A2B3C4D); // byte-order magic
    put16(body, 1);          // major
    put16(body, 0);          // minor
    body.push_back(0xff); body.push_back(0xff); body.push_back(0xff); // section
    body.push_back(0xff); body.push_back(0xff); body.push_back(0xff); // length
    body.push_back(0xff); body.push_back(0xff);                      // = -1
    writeBlock(0x0A0D0D0A, body);
}

static void writeIdb()
{
    std::vector<uint8_t> body; // block type slot is written by writeBlock
    put16(body, 1);            // LINKTYPE_ETHERNET
    put16(body, 0);            // reserved
    put32(body, 0x10000);      // snaplen 65536
    writeBlock(0x00000001, body);
}

// Prepend a synthetic Ethernet header (zero MACs) so the file is LINKTYPE_ETHERNET.
static void writePacket(uint64_t tsMicros, const uint8_t *ip, uint32_t ipLen,
                        const char *comment)
{
    std::vector<uint8_t> body; // block type slot is written by writeBlock
    put32(body, 0); // interface id
    put32(body, uint32_t(tsMicros >> 32));
    put32(body, uint32_t(tsMicros & 0xffffffff));
    uint8_t eth[14] = {0};
    eth[12] = 0x86;
    eth[13] = ip[0] == 0x60 ? 0xDD : 0x00; // ethertype from IP version
    uint32_t caplen = ipLen + sizeof(eth);
    uint32_t padded = (caplen + 3) & ~3u;
    put32(body, caplen);
    put32(body, caplen);
    body.insert(body.end(), eth, eth + sizeof(eth));
    body.insert(body.end(), ip, ip + ipLen);
    body.resize(20 + padded); // 5 uint32 EPB fields + padded packet data
    if (comment && *comment) {
        put16(body, 1); // opt_comment
        size_t clen = strlen(comment);
        put16(body, uint16_t(clen));
        body.insert(body.end(), comment, comment + clen);
        while (body.size() % 4)
            body.push_back(0);
        put32(body, 0); // opt_endofopt
    }
    writeBlock(0x00000006, body);
}

// WinDivert timestamps are 100ns units since 1601-01-01 (UTC).
static uint64_t wdTimestampToMicros(INT64 t)
{
    const INT64 WIN32_EPOCH_UNIX_MICROS = INT64(11644473600) * 1000000;
    return uint64_t(t / 10 + WIN32_EPOCH_UNIX_MICROS);
}

// ------------------------------------------------------------------ helpers

// Extract proto + endpoints from an IPv4/IPv6 packet (ports in network order,
// matching the FLOW-layer representation).
static bool parseFlowKey(const uint8_t *ip, uint32_t len, FlowKey &k)
{
    if (len < 20)
        return false;
    UINT8 proto;
    UINT32 payloadOff;
    if ((ip[0] >> 4) == 4) {
        if ((ip[0] & 0x0f) < 5)
            return false;
        proto = ip[9];
        payloadOff = UINT32(ip[0] & 0x0f) * 4;
        memset(k.a, 0, sizeof(k.a));
        memcpy(k.a, ip + 12, 4);
        memset(k.b, 0, sizeof(k.b));
        memcpy(k.b, ip + 16, 4);
    } else if ((ip[0] >> 4) == 6) {
        if (len < 48)
            return false;
        proto = ip[6];
        payloadOff = 40;
        memcpy(k.a, ip + 8, 16);
        memcpy(k.b, ip + 24, 16);
    } else {
        return false;
    }
    if (proto != 6 && proto != 17)
        return false;
    if (len < payloadOff + 4)
        return false;
    k.proto = proto;
    k.pa = UINT16(ip[payloadOff] << 8) | ip[payloadOff + 1];
    k.pb = UINT16(ip[payloadOff + 2] << 8) | ip[payloadOff + 3];
    return true;
}

// ------------------------------------------------------------------ CLI

// Write a small synthetic pcapng (two fake TCP packets) without touching the
// driver; lets the pcapng writer be verified without administrator rights.
static int selftest(const char *out)
{
    g_pcap = fopen(out, "wb");
    if (!g_pcap) {
        fprintf(stderr, "cannot open output file: %s\n", out);
        return 1;
    }
    writeShb();
    writeIdb();
    uint8_t tcp[54] = {0};
    tcp[14] = 0x45;                       // IPv4, IHL 5
    tcp[15] = 0;                          // DSCP
    tcp[16] = 0; tcp[17] = 54;            // total length 54
    tcp[19] = 64;                         // TTL
    tcp[23] = 6;                          // protocol TCP
    uint8_t src[4] = {127, 0, 0, 1}, dst[4] = {127, 0, 0, 1};
    memcpy(tcp + 26, src, 4);
    memcpy(tcp + 30, dst, 4);
    tcp[36] = 0x15; tcp[37] = 0xb3;       // sport 5555
    tcp[38] = 0x02; tcp[39] = 0x2a;       // dport 554 (RTSP)
    for (int i = 0; i < 2; i++)
        writePacket(1700000000000000ull + i * 1000000ull, tcp, 40,
                    "pid=1234 proc=selftest.exe dir=out loopback");
    fclose(g_pcap);
    g_pcap = nullptr;
    printf("{\"file\": \"%s\", \"packets\": 2}\n", out);
    return 0;
}

static double takeD(char **args, int &n, const char *name, double def)
{
    for (int i = 0; i < n - 1; i++) {
        if (!strcmp(args[i], name)) {
            double v = atof(args[i + 1]);
            memmove(args + i, args + i + 2, (n - i - 2) * sizeof(char *));
            n -= 2;
            return v;
        }
    }
    return def;
}
static long takeL(char **args, int &n, const char *name, long def)
{
    for (int i = 0; i < n - 1; i++) {
        if (!strcmp(args[i], name)) {
            long v = atol(args[i + 1]);
            memmove(args + i, args + i + 2, (n - i - 2) * sizeof(char *));
            n -= 2;
            return v;
        }
    }
    return def;
}
static const char *takeS(char **args, int &n, const char *name)
{
    for (int i = 0; i < n - 1; i++) {
        if (!strcmp(args[i], name)) {
            const char *v = args[i + 1];
            memmove(args + i, args + i + 2, (n - i - 2) * sizeof(char *));
            n -= 2;
            return v;
        }
    }
    return nullptr;
}

int main(int argc, char *argv[])
{
    if (argc < 2) {
        fprintf(stderr,
                "usage:\n"
                "  wdcli capture --out file.pcapng [--filter \"<WinDivert filter>\"]\n"
                "                [--seconds N] [--max-packets N] [--no-process]\n"
                "  wdcli impair --filter \"<WinDivert filter>\" [--drop-prob P]\n"
                "               [--delay-ms N] [--duplicate-prob P] [--seconds N]\n"
                "requires administrator privileges\n");
        return 1;
    }
    const std::string cmd = argv[1];
    char **args = argv + 2;
    int n = argc - 2;
    if (cmd == "selftest") {
        const char *stOut = takeS(args, n, "--out");
        return selftest(stOut ? stOut : "selftest.pcapng");
    }
    const bool isCapture = cmd == "capture";
    const bool isImpair = cmd == "impair";
    if (!isCapture && !isImpair) {
        fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
        return 1;
    }
    if (!loadWinDivert())
        return 1;

    const char *filter = takeS(args, n, "--filter");
    long seconds = takeL(args, n, "--seconds", isCapture ? 10 : 30);
    long maxPackets = takeL(args, n, "--max-packets", 0);
    const char *out = isCapture ? takeS(args, n, "--out") : nullptr;
    bool noProcess = false;
    for (int i = 0; i < n; i++)
        if (!strcmp(args[i], "--no-process")) noProcess = true;
    double dropProb = isImpair ? takeD(args, n, "--drop-prob", 0.0) : 0.0;
    double dupProb = isImpair ? takeD(args, n, "--duplicate-prob", 0.0) : 0.0;
    long delayMs = isImpair ? takeL(args, n, "--delay-ms", 0) : 0;
    if (isImpair && dropProb <= 0 && dupProb <= 0 && delayMs <= 0) {
        fprintf(stderr, "impair needs at least one of --drop-prob/--delay-ms/--duplicate-prob\n");
        return 1;
    }

    // Capture handle. Capture mode sniffs (traffic unaffected); impair mode
    // intercepts (must re-inject or the packet is lost).
    HANDLE hNet = pOpen(filter ? filter : "true", WD_LAYER_NETWORK, 0,
                        isCapture ? WD_FLAG_SNIFF : 0);
    if (hNet == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "WinDivertOpen failed (error %lu). Are you running as "
                        "administrator? Is the filter valid?\n", GetLastError());
        return 1;
    }

    std::thread flowT;
    if (!noProcess)
        flowT = std::thread(flowThread);

    if (isCapture && out) {
        g_pcap = fopen(out, "wb");
        if (!g_pcap) {
            fprintf(stderr, "cannot open output file: %s\n", out);
            return 1;
        }
        writeShb();
        writeIdb();
        fprintf(stderr, "writing %s\n", out);
    }

    fprintf(stderr, "%s %s%ld s%s%ld\n",
            isCapture ? "capturing" : "impairing",
            filter ? (std::string("filter=\"") + filter + "\" ").c_str() : "",
            seconds, maxPackets ? " max=" : "", maxPackets);

    WD_ADDRESS addr;
    UINT8 packet[65536];
    UINT len;
    ULONG64 count = 0, dropped = 0, delayed = 0, duplicated = 0;
    ULONGLONG deadline = GetTickCount64() + ULONGLONG(seconds) * 1000;
    srand(GetTickCount());

    while (maxPackets > 0 ? count < ULONG64(maxPackets)
                          : GetTickCount64() < deadline) {
        if (!pRecv(hNet, &addr, packet, sizeof(packet), &len))
            break;
        count++;

        // Resolve owning process from the flow table.
        FlowKey k;
        char comment[256] = {0};
        if (!noProcess && parseFlowKey(packet, len, k)) {
            AcquireSRWLockShared(&g_flowLock);
            auto it = g_flows.find(k);
            if (it != g_flows.end()) {
                const char *dir = addr.Outbound ? "out" : "in";
                snprintf(comment, sizeof(comment), "pid=%lu proc=%s dir=%s%s",
                         it->second.pid, it->second.name.c_str(), dir,
                         addr.Loopback ? " loopback" : "");
            }
            ReleaseSRWLockShared(&g_flowLock);
        }

        if (isCapture) {
            if (g_pcap)
                writePacket(wdTimestampToMicros(addr.Timestamp), packet, len,
                            comment[0] ? comment : nullptr);
            continue;
        }

        // Impair mode.
        const double r = double(rand()) / RAND_MAX;
        if (r < dropProb) {
            dropped++;
            continue; // not re-injected = dropped
        }
        if (delayMs > 0) {
            Sleep(DWORD(delayMs)); // blocks the loop; adds latency to all matched traffic
            delayed++;
        }
        if (double(rand()) / RAND_MAX < dupProb) {
            pSend(hNet, &addr, packet, len, nullptr);
            duplicated++;
        }
        pSend(hNet, &addr, packet, len, nullptr);
    }

    pClose(hNet);
    if (g_pcap) {
        fclose(g_pcap);
        g_pcap = nullptr;
    }

    if (isCapture) {
        printf("{\"packets\": %llu, \"seconds\": %ld, \"file\": \"%s\", "
               "\"process_tracking\": %s}\n",
               (unsigned long long)count, seconds, out ? out : "",
               !noProcess ? "true" : "false");
    } else {
        printf("{\"matched\": %llu, \"dropped\": %llu, \"delayed\": %llu, "
               "\"duplicated\": %llu, \"seconds\": %ld}\n",
               (unsigned long long)count, (unsigned long long)dropped,
               (unsigned long long)delayed, (unsigned long long)duplicated, seconds);
    }
    if (flowT.joinable())
        flowT.detach(); // FLOW recv blocks; process exits anyway
    return 0;
}
