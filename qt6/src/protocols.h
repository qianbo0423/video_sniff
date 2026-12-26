#pragma once

#include "packetcore.h"

// Internal helpers shared by the protocol parsers. Not part of the public API.
namespace proto {
bool parseSoap(const QByteArray &raw, PacketRecord &r, PktCount &stats);

inline quint16 be16(const unsigned char *p)
{
    return quint16((quint16(p[0]) << 8) | quint16(p[1]));
}

inline quint32 be32(const unsigned char *p)
{
    return (quint32(p[0]) << 24) | (quint32(p[1]) << 16) | (quint32(p[2]) << 8) | quint32(p[3]);
}

inline QString hex32(quint32 v)
{
    return QString("%1").arg(v, 8, 16, QChar('0')).toUpper();
}

inline QString hex16(quint16 v)
{
    return QString("%1").arg(v, 4, 16, QChar('0')).toUpper();
}

QString safeText(const QByteArray &raw, int maxBytes = 65536);
QString truncateForInfo(const QString &s, int maxLen = 160);

// A parsed text-based request/response message (HTTP, RTSP, SIP).
struct TextMessage {
    bool valid = false;
    QString startLine;
    QVector<QPair<QString, QString>> headers;
    QString body;
};

TextMessage parseTextMessage(const QByteArray &raw, int maxBytes = 65536);
QString headerValue(const TextMessage &msg, const QString &name);
QStringList headerValues(const TextMessage &msg, const QString &name);

// ---- SDP / signaling (signaling.cpp) ----
QString appendSdpGroups(const QString &body, QVector<DetailGroup> &out);
bool looksLikeSdp(const QByteArray &raw);
bool looksLikeSip(const QByteArray &raw, quint16 sport, quint16 dport);
bool looksLikeRtsp(const QByteArray &raw);
bool looksLikeHttp(const QByteArray &raw);
bool looksLikeTlsRecord(const unsigned char *d, int len);
void parseSip(const QByteArray &raw, PacketRecord &rec, PktCount &stats);
void parseRtsp(const QByteArray &raw, PacketRecord &rec, PktCount &stats);
void parseHttp(const QByteArray &raw, PacketRecord &rec, PktCount &stats);
void parseTextContinuation(const QString &protoName, const QByteArray &raw,
                           quint64 *counter, PacketRecord &rec);

// ---- RTP / RTCP (rtpproto.cpp) ----
bool rtcpChainValid(const unsigned char *d, int len);
bool rtpHeaderValid(const unsigned char *d, int len, bool strict,
                    int *hdrOut = nullptr, int *payloadOut = nullptr, int *padOut = nullptr);
// Strong payload signature (H.264/H.265 NAL, MPEG-PS pack, AAC framing).
// Used only as extra evidence for the very first packet of an unconfirmed flow.
bool rtpPayloadStrongEvidence(const unsigned char *payload, int len);
bool rtpExcludedPort(quint16 port);
bool tryParseRtcp(const unsigned char *d, int len, PacketRecord &rec, PktCount &stats,
                  const QString &infoPrefix = QString());
bool tryParseRtp(const unsigned char *d, int len, quint16 sport, quint16 dport, bool relaxed,
                 PacketRecord &rec, PktCount &stats, const QString &infoPrefix = QString());

// ---- ONVIF / WS-Discovery (onvif.cpp) ----
bool looksLikeOnvifTcp(const QByteArray &raw);
bool looksLikeOnvifUdp(const QByteArray &raw, quint16 sport, quint16 dport);
void parseOnvif(const QByteArray &raw, quint16 sport, quint16 dport, bool continuation,
                PacketRecord &rec, PktCount &stats);

// ---- DLNA / UPnP / SSDP (dlna.cpp) ----
bool looksLikeSsdp(const QByteArray &raw);
bool looksLikeDlnaHttp(const QByteArray &raw);
void parseDlna(const QByteArray &raw, quint16 sport, quint16 dport, bool ssdp,
               PacketRecord &rec, PktCount &stats);

// ---- TLS / HTTPS (tlsproto.cpp) ----
bool isHttpsPort(quint16 port);
bool looksLikeTlsData(const QByteArray &raw);
bool looksLikeTlsHandshake(const QByteArray &raw);
void parseTls(const QByteArray &raw, quint16 sport, quint16 dport, bool continuation,
              PacketRecord &rec, PktCount &stats);

// ---- SNMP v1 / v2c / v3 (snmp.cpp) ----
bool looksLikeSnmp(const QByteArray &raw);
void parseSnmp(const QByteArray &raw, quint16 sport, quint16 dport,
               PacketRecord &rec, PktCount &stats);

} // namespace proto
