#pragma once
#include "packetcore.h"
#include <QHostAddress>
#include <QSet>
#include <QElapsedTimer>
#include <future>

struct SocketSnapshot {
    struct Owner {
        quint32 pid = 0;
        QString path;
    };
    QSet<QHostAddress> local;
    struct Entry {
        bool tcp;
        QHostAddress address, peer;
        quint16 peerPort;
        Owner owner;
    };
    QHash<quint16, QVector<Entry>> ports;
    void load();
};

class ProcessResolver {
public:
    ProcessResolver();
    void resolve(PacketRecord &packet);
private:
    SocketSnapshot snapshot;
    QElapsedTimer timer;
    std::future<SocketSnapshot> pending;
    static SocketSnapshot collect();
};
