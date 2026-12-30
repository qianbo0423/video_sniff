#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QMetaType>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

struct PktCount {
    quint64 n_sum = 0;
    quint64 n_ip = 0;
    quint64 n_ip6 = 0;
    quint64 n_arp = 0;
    quint64 n_tcp = 0;
    quint64 n_udp = 0;
    quint64 n_icmp = 0;
    quint64 n_icmp6 = 0;
    quint64 n_http = 0;
    quint64 n_other = 0;

    // Application protocols this tool focuses on (counted in addition to the transport totals).
    quint64 n_rtp = 0;
    quint64 n_rtcp = 0;
    quint64 n_rtsp = 0;
    quint64 n_sip = 0;
    quint64 n_onvif = 0;
    quint64 n_soap = 0, n_miracast = 0;
    quint64 n_dlna = 0;
    quint64 n_snmp = 0;
    quint64 n_https = 0;
};
Q_DECLARE_METATYPE(PktCount)

struct RtpPacketData {
    QString codec;
    bool valid = false;
    quint8 pt = 0;
    bool marker = false;
    quint16 seq = 0;
    quint32 timestamp = 0;
    quint32 ssrc = 0;
    QByteArray payload;
};

struct DetailGroup {
    QString title;
    QStringList lines;
    QString protocol{};
    QVector<DetailGroup> children{};
};

struct PacketRecord {
    QString service;
    bool parsedHttp = false;
    bool soap = false, discovery = false, ssdp = false, upnp = false;
    bool serviceMatch = true;
    quint64 index = 0;
    QDateTime timestamp;
    int len = 0;      // wire length
    int capLen = 0;   // captured length
    QString srcMac;
    QString dstMac;
    QString proto;    // highest recognized protocol: RTP/RTCP/RTSP/SIP/ONVIF/HTTP/TCP/UDP/...
    QString srcIp;
    QString dstIp;
    QString transport; // TCP/UDP/ICMP/ICMPv6/ARP (for statistics card filtering)
    quint8 ipVersion = 0; // 4 or 6
    int linkType = 1;     // libpcap DLT: 1=Ethernet, 0=NULL (loopback), 108=LOOP
    quint16 srcPort = 0;
    quint16 dstPort = 0;
    enum Direction { Unknown, Incoming, Outgoing, Local } direction = Unknown;
    quint32 processId = 0;
    QString processName, processPath;
    RtpPacketData rtp;
    QString info;     // one-line summary for the packet list
    QByteArray raw;
    QVector<DetailGroup> details;
};
Q_DECLARE_METATYPE(PacketRecord)
Q_DECLARE_METATYPE(QVector<PacketRecord>)

// Candidate state used to confirm that an unknown UDP flow really carries RTP
// before treating every following packet on that flow as RTP.
struct RtpCandidate {
    bool valid = false;
    quint32 ssrc = 0;
    quint8 pt = 0;
    quint16 lastSeq = 0;
    quint32 lastTs = 0;
    int hits = 0;
};

// Per-stream memory. Used to recognise TCP continuation segments of RTSP/SIP/ONVIF
// messages and UDP flows that were already identified as RTP/RTCP/SIP/ONVIF.
// A single instance must only be used by one thread at a time.
struct ParseState {
    QByteArray sipPayload;
    QByteArray tcpPayload; // Last frame only, for session-aware capture.
    QHash<QByteArray, QString> flows; // "srcIp:port>dstIp:port" -> protocol
    QHash<QByteArray, RtpCandidate> rtpCandidates; // unconfirmed UDP RTP candidates
    QSet<quint16> mediaPorts; // UDP ports announced in SDP m= / RTSP Transport headers
    QSet<quint8> mediaPayloadTypes; // RTP payload types announced via SDP a=rtpmap
    void reset()
    {
        sipPayload.clear();
        tcpPayload.clear();
        flows.clear();
        rtpCandidates.clear();
        mediaPorts.clear();
        mediaPayloadTypes.clear();
    }
};
Q_DECLARE_METATYPE(ParseState)

// Link-layer types accepted by parseLinkFrame (libpcap DLT values).
const int LinkNull = 0;       // DLT_NULL: 4-byte host-order address family (Windows loopback)
const int LinkEthernet = 1;   // DLT_EN10MB
const int LinkLoop = 108;     // DLT_LOOP: 4-byte big-endian address family

bool isSupportedLinkType(int linkType);

// Parse one Ethernet frame into a display record and update statistics.
// `state` is optional; when supplied, TCP/UDP flow stickiness is kept across packets.
// Always returns true; unsupported/malformed frames are still listed as OTHER/IPv4/IPv6.
bool parseFrame(const unsigned char *data, int wireLen, int caplen, quint64 index,
                const QDateTime &ts, PacketRecord &rec, PktCount &stats,
                ParseState *state = nullptr);

// Parse a frame with the given libpcap link-layer type (Ethernet / NULL / LOOP).
bool parseLinkFrame(const unsigned char *data, int wireLen, int caplen, int linkType,
                    quint64 index, const QDateTime &ts, PacketRecord &rec,
                    PktCount &stats, ParseState *state = nullptr);

// Classic offset / hex bytes / ASCII dump.
QString hexDump(const QByteArray &data);
