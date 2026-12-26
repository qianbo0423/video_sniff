#pragma once
#include "packetcore.h"

enum class RtspScope { None, Session, Signaling, Video, Audio };

// One tracker per capture. Media bindings are scoped to a control connection.
class RtspSession {
    struct Track {
        QString kind, session;
        QHash<int,QString> codecs;
        int client = -1, server = -1, channel = -1;
        int clientControl = -1, serverControl = -1, controlChannel = -1;
    };
    struct Connection {
        QString client, server;
        QHash<QString,Track> descriptions;
        QHash<QString,Track> pending;
        QVector<Track> tracks;
        bool wfd = false;
        qint64 last = 0;
        int remaining[2]{};
        QString fragmentKind[2];
    };
    QHash<QString,Connection> connections;
    qint64 lastSweep = 0;
public:
    bool matches(const PacketRecord &packet, const QByteArray &payload, RtspScope scope, QString *codec = nullptr, bool *wfd = nullptr);
};
