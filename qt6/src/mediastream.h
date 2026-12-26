#pragma once

#include <QString>
#include <QVector>

#include "packetcore.h"


namespace media {
QString normalizedCodec(const QString &token);

struct StreamInfo {
    QString key;
    QString transport;
    QString srcIp;
    QString dstIp;
    quint16 srcPort = 0;
    quint16 dstPort = 0;
    quint32 ssrc = 0;
    quint8 pt = 0;
    QString codec; // PS / H264 / H265 / AAC / "" (unknown)
    QString basis; // SDP / RTP负载 / SDP+负载
    int packets = 0;
    qint64 bytes = 0;
};

QVector<StreamInfo> analyze(const QVector<PacketRecord> &records);

// Export one stream into dir. Returns an empty string on success, otherwise an error message.
QString exportStream(const QVector<PacketRecord> &records, const StreamInfo &info, const QString &dir,
                     QString *outPath = nullptr);

// One decodable video access unit (Annex-B, 4-byte start codes) with its
// presentation timestamp relative to the first playable access unit.
struct VideoAccessUnit {
    QByteArray data;
    qint64 ptsMs = 0;
    bool keyframe = false;
};

// Depacketize an RTP H.264 / H.265 stream from the first keyframe. Fills the
// SPS/PPS (sequence header), visible resolution and frame duration when they
// can be derived, and returns an empty vector with `error` set on failure.
QVector<VideoAccessUnit> buildVideoAccessUnits(const QVector<PacketRecord> &records,
                                               const StreamInfo &info,
                                               QByteArray *sequenceHeader = nullptr,
                                               int *width = nullptr,
                                               int *height = nullptr,
                                               int *frameDurationMs = nullptr,
                                               QString *error = nullptr);

} // namespace media
