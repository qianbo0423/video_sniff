#include "pcapdyn.h"

#ifdef Q_OS_WIN

#include <windows.h>

#include <QCoreApplication>
#include <QDir>

namespace dynpcap {

pcap_t *(*p_open_live)(const char *, int, int, int, char *) = nullptr;
pcap_t *(*p_open_dead)(int, int) = nullptr;
pcap_t *(*p_open_offline)(const char *, char *) = nullptr;
int (*p_next_ex)(pcap_t *, struct pcap_pkthdr **, const u_char **) = nullptr;
int (*p_setnonblock)(pcap_t *, int, char *) = nullptr;
int (*p_stats)(pcap_t *, struct pcap_stat *) = nullptr;
int (*p_compile)(pcap_t *, struct bpf_program *, const char *, int,
                 bpf_u_int32) = nullptr;
int (*p_setfilter)(pcap_t *, struct bpf_program *) = nullptr;
void (*p_freecode)(struct bpf_program *) = nullptr;
int (*p_datalink)(pcap_t *) = nullptr;
const char *(*p_datalink_val_to_name)(int) = nullptr;
int (*p_findalldevs)(pcap_if_t **, char *) = nullptr;
void (*p_freealldevs)(pcap_if_t *) = nullptr;
char *(*p_geterr)(pcap_t *) = nullptr;
void (*p_close)(pcap_t *) = nullptr;
pcap_dumper_t *(*p_dump_open)(pcap_t *, const char *) = nullptr;
void (*p_dump)(u_char *, const struct pcap_pkthdr *, const u_char *) = nullptr;
void (*p_dump_close)(pcap_dumper_t *) = nullptr;
int (*p_offline_filter)(const struct bpf_program *, const struct pcap_pkthdr *,
                        const u_char *) = nullptr;

namespace {

struct Entry {
    const char *name;
    void **target;
};

Entry kEntries[] = {
    {"pcap_open_live", reinterpret_cast<void **>(&p_open_live)},
    {"pcap_open_dead", reinterpret_cast<void **>(&p_open_dead)},
    {"pcap_open_offline", reinterpret_cast<void **>(&p_open_offline)},
    {"pcap_next_ex", reinterpret_cast<void **>(&p_next_ex)},
    {"pcap_setnonblock", reinterpret_cast<void **>(&p_setnonblock)},
    {"pcap_stats", reinterpret_cast<void **>(&p_stats)},
    {"pcap_compile", reinterpret_cast<void **>(&p_compile)},
    {"pcap_setfilter", reinterpret_cast<void **>(&p_setfilter)},
    {"pcap_freecode", reinterpret_cast<void **>(&p_freecode)},
    {"pcap_datalink", reinterpret_cast<void **>(&p_datalink)},
    {"pcap_datalink_val_to_name", reinterpret_cast<void **>(&p_datalink_val_to_name)},
    {"pcap_findalldevs", reinterpret_cast<void **>(&p_findalldevs)},
    {"pcap_freealldevs", reinterpret_cast<void **>(&p_freealldevs)},
    {"pcap_geterr", reinterpret_cast<void **>(&p_geterr)},
    {"pcap_close", reinterpret_cast<void **>(&p_close)},
    {"pcap_dump_open", reinterpret_cast<void **>(&p_dump_open)},
    {"pcap_dump", reinterpret_cast<void **>(&p_dump)},
    {"pcap_dump_close", reinterpret_cast<void **>(&p_dump_close)},
    {"pcap_offline_filter", reinterpret_cast<void **>(&p_offline_filter)},
};

HMODULE g_module = nullptr;
bool g_failed = false;
QString g_error;

bool tryLoad(const QString &path)
{
    HMODULE mod = LoadLibraryW(reinterpret_cast<LPCWSTR>(path.utf16()));
    if (!mod)
        return false;
    for (const Entry &e : kEntries) {
        void *fn = reinterpret_cast<void *>(GetProcAddress(mod, e.name));
        if (!fn) {
            g_error = QStringLiteral("wpcap.dll 缺少导出函数 %1，"
                                     "请升级到 Npcap 1.x").arg(e.name);
            FreeLibrary(mod);
            return false;
        }
        *e.target = fn;
    }
    g_module = mod;
    return true;
}

} // namespace

bool ensureLoaded(QString *error)
{
    if (g_module)
        return true;
    if (g_failed) {
        if (error)
            *error = g_error;
        return false;
    }
    // Prefer the Npcap install (system locations), then a bundled copy next
    // to the executable. Loading by bare name also searches the application
    // directory first, which covers portable deployments.
    if (tryLoad(QStringLiteral("wpcap.dll")) ||
        tryLoad(QDir(QCoreApplication::applicationDirPath())
                    .filePath(QStringLiteral("wpcap.dll")))) {
        return true;
    }
    g_failed = true;
    if (g_error.isEmpty()) {
        g_error = QStringLiteral("无法加载 wpcap.dll：本机似乎未安装 Npcap。"
                                 "请安装 Npcap，或将 wpcap.dll / Packet.dll 复制到程序目录。");
    }
    if (error)
        *error = g_error;
    return false;
}

} // namespace dynpcap

#endif // Q_OS_WIN
