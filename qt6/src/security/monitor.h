#pragma once
#include "packetcore.h"
#include <QMap>

namespace security {
struct Asset {
    quint64 sent = 0, received = 0;
    QStringList protocols;
    int lastRow = -1;
    qint64 second = 0;
    int icmp = 0;
};

enum Rule { Http, Icmp };
struct Event {
    QString ip;
    Rule rule;
    int count = 0, row = -1;
    qint64 first = 0, last = 0;
};

struct Monitor {
    static constexpr int threshold = 100;
    static constexpr int seconds = 60;
    quint64 bytes = 0;
    int processed = 0;
    QHash<QString, Asset> assets;
    QMap<qint64, quint64> traffic;
    QMap<QPair<QString, Rule>, Event> events;
    void append(const PacketRecord &packet);
};
}
