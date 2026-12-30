#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QString>
#include <QVector>

#include "packetcore.h"

namespace follow {

struct L4Info {
    bool ok = false;
    bool isTcp = false;
    quint16 sport = 0;
    quint16 dport = 0;
    quint32 seq = 0;
    quint32 ackNumber = 0;
    quint16 window = 0;
    bool fin = false;
    bool rst = false;
    bool syn = false;
    bool ack = false;
    QByteArray payload;
};

bool extractL4(const QByteArray &f, int linkType, L4Info &out);

// One piece of application payload in capture order. TCP pieces are already
// deduplicated by sequence number; UDP pieces are individual datagrams.
struct Segment {
    int order = 0;
    quint64 packetIndex = 0;
    QDateTime timestamp;
    bool fromClient = false; // A (initiator) -> B
    QByteArray payload;
};

struct Stream {
    QString transport; // TCP / UDP
    QString protocol;  // HTTP / HTTPS (TLS) / TLS / RTSP / DLNA / SIP / ONVIF / RTP ...
    QString clientIp;
    quint16 clientPort = 0;
    QString serverIp;
    quint16 serverPort = 0;
    int packetCount = 0;
    qint64 clientBytes = 0;
    qint64 serverBytes = 0;
    qint64 duplicateBytes = 0; // TCP retransmitted / overlapping bytes skipped
    qint64 gapBytes = 0;       // TCP bytes missing from the capture
    bool tcpReassembled = false;
    bool tcpOrderByCapture = false; // conflicting seq numbers: kept capture order instead
    QByteArray clientData; // TCP: sequence-ordered payload; UDP: concatenated datagrams
    QByteArray serverData;
    QVector<Segment> segments; // capture-order payload pieces
    QString tlsSummary;        // handshake summary for TLS/HTTPS streams
};

struct RenderBlock {
    bool fromClient = false;
    bool notice = false; // truncation / gap notice, not stream data
    QString text;
};

// Build the bidirectional stream that contains `selected` from all records.
Stream buildStream(const QVector<PacketRecord> &records, const PacketRecord &selected);

// direction: 0 = both, 1 = A -> B (initiator), 2 = B -> A
// hex: false = text view, true = hex dump view
// Text mode renders TLS/HTTPS streams as a readable TLS record outline; hex
// mode always shows the raw payload bytes.
QVector<RenderBlock> renderBlocks(const Stream &s, int direction, bool hex);

// Convenience wrapper used by copy/save and tests.
QString render(const Stream &s, int direction, bool hex);

QString endpointLabel(const QString &ip, quint16 port);
QString protocolTitle(const Stream &s);

} // namespace follow
