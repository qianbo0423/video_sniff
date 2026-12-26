#include "processresolver.h"
#include <QDir>
#include <QFile>
#include <cstring>
#include <QtEndian>
#include <unistd.h>

namespace {
QHostAddress decodeAddress(QByteArray hex)
{
    if (hex.size() == 8)
        return QHostAddress(qFromBigEndian(hex.toUInt(nullptr, 16)));
    Q_IPV6ADDR bytes{};
    for (int i = 0; i < 4; ++i) {
        quint32 word = hex.mid(i * 8, 8).toUInt(nullptr, 16);
        memcpy(bytes.c + 4 * i, &word, 4);
    }
    QHostAddress address(bytes);
    bool mapped = false;
    quint32 v4 = address.toIPv4Address(&mapped);
    return mapped ? QHostAddress(v4) : address;
}
}

void SocketSnapshot::load()
{
    struct Row { quint16 port; Entry entry; QByteArray inode; };
    QVector<Row> rows;
    QHash<QByteArray, Owner> owners;
    QSet<QByteArray> shared;
    for (QString name : {"tcp", "tcp6", "udp", "udp6"}) {
        QFile file("/proc/net/" + name);
        if (!file.open(QIODevice::ReadOnly))
            continue;
        file.readLine();
        while (true) {
            auto line = file.readLine();
            if (line.isEmpty())
                break;
            auto fields = line.simplified().split(' ');
            if (fields.size() < 10)
                continue;
            const auto here = fields[1].split(':');
            const auto remote = fields[2].split(':');
            if (here.size() != 2 || remote.size() != 2)
                continue;
            bool tcp = name.startsWith("tcp");
            quint16 peerPort = remote[1].toUShort(nullptr, 16);
            if (tcp && !peerPort)
                continue;
            owners.insert(fields[9], {});
            rows.append(Row{here[1].toUShort(nullptr, 16),
                {tcp, decodeAddress(here[0]), decodeAddress(remote[0]), peerPort, {}}, fields[9]});
        }
    }
    for (const QString &id : QDir("/proc").entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        quint32 pid = id.toUInt();
        if (!pid)
            continue;
        QString base = "/proc/" + id;
        QDir descriptors(base + "/fd");
        QString path;
        for (const auto &fd : descriptors.entryList(QDir::AllEntries | QDir::System | QDir::NoDotAndDotDot)) {
            char target[64];
            ssize_t n = readlink(QFile::encodeName(descriptors.filePath(fd)).constData(), target, sizeof(target));
            if (n < 10 || n >= ssize_t(sizeof(target)) || memcmp(target, "socket:[", 8))
                continue;
            QByteArray inode(target + 8, n - 9);
            auto it = owners.find(inode);
            if (it == owners.end())
                continue;
            if (it->pid && it->pid != pid)
                shared.insert(inode);
            if (path.isNull())
                path = QFile::symLinkTarget(base + "/exe");
            *it = {pid, path};
        }
    }
    for (auto &row : rows) {
        if (!shared.contains(row.inode))
            row.entry.owner = owners.value(row.inode);
        ports[row.port].append(row.entry);
    }
}
