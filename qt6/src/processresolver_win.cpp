#include "processresolver.h"
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <QDir>

namespace {
template<class T, class Query, class Visit>
void readTable(Query query, Visit visit)
{
    DWORD size = 0;
    if (query(nullptr, &size) != ERROR_INSUFFICIENT_BUFFER)
        return;
    for (int attempt = 0; attempt < 3; ++attempt) {
        QByteArray bytes(size, Qt::Uninitialized);
        DWORD status = query(bytes.data(), &size);
        if (status == ERROR_INSUFFICIENT_BUFFER)
            continue;
        if (status == NO_ERROR) {
            const T *table = reinterpret_cast<const T *>(bytes.constData());
            for (DWORD i = 0; i < table->dwNumEntries; ++i)
                visit(table->table[i]);
        }
        return;
    }
}
}

void SocketSnapshot::load()
{
    QHash<DWORD, Owner> cache;
    auto owner = [&](DWORD pid) {
        if (!cache.contains(pid)) {
            QString path;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (h) {
                wchar_t buf[32768];
                DWORD n = 32768;
                if (QueryFullProcessImageNameW(h, 0, buf, &n))
                    path = QDir::fromNativeSeparators(QString::fromWCharArray(buf, n));
                CloseHandle(h);
            }
            cache.insert(pid, {quint32(pid), path});
        }
        return cache.value(pid);
    };
    auto tcp = [](ULONG family) {
        return [family](void *p, DWORD *n) {
            return GetExtendedTcpTable(p, n, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        };
    };
    auto udp = [](ULONG family) {
        return [family](void *p, DWORD *n) {
            return GetExtendedUdpTable(p, n, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        };
    };
    readTable<MIB_TCPTABLE_OWNER_PID>(tcp(AF_INET), [&](const auto &r) {
        ports[ntohs(r.dwLocalPort)].append(Entry{true, QHostAddress(ntohl(r.dwLocalAddr)),
            QHostAddress(ntohl(r.dwRemoteAddr)), ntohs(r.dwRemotePort), owner(r.dwOwningPid)});
    });
    readTable<MIB_TCP6TABLE_OWNER_PID>(tcp(AF_INET6), [&](const auto &r) {
        ports[ntohs(r.dwLocalPort)].append(Entry{true, QHostAddress(r.ucLocalAddr),
            QHostAddress(r.ucRemoteAddr), ntohs(r.dwRemotePort), owner(r.dwOwningPid)});
    });
    readTable<MIB_UDPTABLE_OWNER_PID>(udp(AF_INET), [&](const auto &r) {
        ports[ntohs(r.dwLocalPort)].append(Entry{false, QHostAddress(ntohl(r.dwLocalAddr)),
            {}, 0, owner(r.dwOwningPid)});
    });
    readTable<MIB_UDP6TABLE_OWNER_PID>(udp(AF_INET6), [&](const auto &r) {
        ports[ntohs(r.dwLocalPort)].append(Entry{false, QHostAddress(r.ucLocalAddr),
            {}, 0, owner(r.dwOwningPid)});
    });
}
