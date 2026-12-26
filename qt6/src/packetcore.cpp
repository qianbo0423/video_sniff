#include "packetcore.h"
#include "protocols.h"

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace {

inline quint16 be16(const unsigned char *p)
{
    return quint16((quint16(p[0]) << 8) | quint16(p[1]));
}

inline quint32 be32(const unsigned char *p)
{
    return (quint32(p[0]) << 24) | (quint32(p[1]) << 16) | (quint32(p[2]) << 8) | quint32(p[3]);
}

QString macStr(const unsigned char *p)
{
    return QString("%1:%2:%3:%4:%5:%6")
        .arg(p[0], 2, 16, QChar('0'))
        .arg(p[1], 2, 16, QChar('0'))
        .arg(p[2], 2, 16, QChar('0'))
        .arg(p[3], 2, 16, QChar('0'))
        .arg(p[4], 2, 16, QChar('0'))
        .arg(p[5], 2, 16, QChar('0'))
        .toUpper();
}

QString ipv4Str(const unsigned char *p)
{
    char buf[INET_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return QString();
    return QString::fromLatin1(buf);
}

QString ipv6Str(const unsigned char *p)
{
    char buf[INET6_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET6, p, buf, sizeof(buf)))
        return QString();
    return QString::fromLatin1(buf);
}

QString hexBytes(const unsigned char *p, int len)
{
    QString s;
    for (int i = 0; i < len; ++i)
        s += QString("%1").arg(p[i], 2, 16, QChar('0')).toUpper();
    return s;
}

QString ipv4ProtoName(quint8 proto)
{
    switch (proto) {
    case 1: return "ICMP";
    case 2: return "IGMP";
    case 6: return "TCP";
    case 17: return "UDP";
    case 41: return "IPv6";
    case 47: return "GRE";
    case 50: return "ESP";
    case 51: return "AH";
    case 58: return "ICMPv6";
    case 89: return "OSPF";
    case 132: return "SCTP";
    default: return QString("协议 %1").arg(proto);
    }
}

QString tcpFlagsStr(quint16 flags)
{
    QStringList f;
    if (flags & 0x100) f << "NS";
    if (flags & 0x080) f << "CWR";
    if (flags & 0x040) f << "ECE";
    if (flags & 0x020) f << "URG";
    if (flags & 0x010) f << "ACK";
    if (flags & 0x008) f << "PSH";
    if (flags & 0x004) f << "RST";
    if (flags & 0x002) f << "SYN";
    if (flags & 0x001) f << "FIN";
    return f.isEmpty() ? QString("无") : f.join(", ");
}

const int kMaxFlows = 50000;

QByteArray flowKey(const QString &transport, const QString &src, quint16 sp,
                   const QString &dst, quint16 dp)
{
    return transport.toUtf8() + '|' + src.toUtf8() + ':' + QByteArray::number(sp)
           + '>' + dst.toUtf8() + ':' + QByteArray::number(dp);
}

void rememberTcpFlow(ParseState *state, const QString &protoName,
                     const QString &src, quint16 sp, const QString &dst, quint16 dp)
{
    if (!state)
        return;
    if (state->flows.size() > kMaxFlows)
        state->flows.clear();
    state->flows.insert(flowKey(QStringLiteral("TCP"), src, sp, dst, dp), protoName);
    state->flows.insert(flowKey(QStringLiteral("TCP"), dst, dp, src, sp), protoName);
}

void rememberUdpFlow(ParseState *state, const QString &protoName,
                     const QString &src, quint16 sp, const QString &dst, quint16 dp)
{
    if (!state)
        return;
    if (state->flows.size() > kMaxFlows)
        state->flows.clear();
    state->flows.insert(flowKey(QStringLiteral("UDP"), src, sp, dst, dp), protoName);
}

void collectSignalingHints(ParseState *state, const QByteArray &raw)
{
    if (!state || raw.size() < 4)
        return;
    if (state->mediaPorts.size() > 4096)
        state->mediaPorts.clear();
    if (state->mediaPayloadTypes.size() > 256)
        state->mediaPayloadTypes.clear();

    const QList<QByteArray> lines = raw.split('\n');
    for (QByteArray line : lines) {
        if (line.endsWith('\r'))
            line.chop(1);
        while (!line.isEmpty() && (line.at(0) == ' ' || line.at(0) == '\t'))
            line.remove(0, 1);

        if (line.startsWith("m=")) {
            // m=<media> <port>[/<count>] <proto> <fmt> ...
            const QByteArray rest = line.mid(2).trimmed();
            const int sp = rest.indexOf(' ');
            if (sp > 0) {
                const QByteArray tail = rest.mid(sp + 1).trimmed();
                const int sp2 = tail.indexOf(' ');
                QByteArray portTok = sp2 >= 0 ? tail.left(sp2) : tail;
                const int slash = portTok.indexOf('/');
                if (slash >= 0)
                    portTok = portTok.left(slash);
                bool ok = false;
                const int port = portTok.toInt(&ok);
                if (ok && port > 0 && port <= 65535)
                    state->mediaPorts.insert(quint16(port));
            }
        } else if (line.startsWith("a=rtpmap:")) {
            const QByteArray rest = line.mid(9).trimmed();
            const int sp = rest.indexOf(' ');
            const QByteArray tok = sp >= 0 ? rest.left(sp) : rest;
            bool ok = false;
            const int pt = tok.toInt(&ok);
            if (ok && pt >= 0 && pt <= 127)
                state->mediaPayloadTypes.insert(quint8(pt));
        }

        // RTSP Transport: client_port=8000-8001 / server_port=...
        static const char *const kPortKeys[] = {"client_port=", "server_port="};
        for (const char *key : kPortKeys) {
            const QByteArray k(key);
            int pos = 0;
            while ((pos = line.indexOf(k, pos)) >= 0) {
                pos += k.size();
                const int ds = pos;
                while (pos < line.size() && line.at(pos) >= '0' && line.at(pos) <= '9')
                    ++pos;
                if (pos > ds) {
                    bool ok = false;
                    const int port = line.mid(ds, pos - ds).toInt(&ok);
                    if (ok && port > 0 && port <= 65535)
                        state->mediaPorts.insert(quint16(port));
                }
            }
        }
    }
}

void resetRtpCandidate(RtpCandidate &c, quint32 ssrc, quint8 pt, quint16 seq, quint32 ts)
{
    c.valid = true;
    c.ssrc = ssrc;
    c.pt = pt;
    c.lastSeq = seq;
    c.lastTs = ts;
    c.hits = 1;
}

void parseTcp(const unsigned char *p, int len, PacketRecord &rec, PktCount &stats,
              DetailGroup &group, ParseState *state)
{
    group.title = "TCP";
    rec.transport = "TCP";
    if (len < 20) {
        rec.proto = "TCP";
        stats.n_tcp++;
        group.lines << "TCP 头被截断（长度不足 20 字节）";
        return;
    }
    quint16 sport = be16(p);
    quint16 dport = be16(p + 2);
    rec.srcPort = sport;
    rec.dstPort = dport;
    quint32 seq = be32(p + 4);
    quint32 ack = be32(p + 8);
    quint16 offFlags = be16(p + 12);
    int doff = int((offFlags >> 12) & 0x0F) * 4;
    quint16 flags = offFlags & 0x01FF;
    quint16 window = be16(p + 14);
    quint16 csum = be16(p + 16);
    quint16 urg = be16(p + 18);
    stats.n_tcp++;

    if (doff < 20 || doff > len)
        doff = 20;

    group.lines << QString("源端口: %1").arg(sport)
                << QString("目的端口: %1").arg(dport)
                << QString("序号: %1").arg(seq)
                << QString("确认号: %1").arg(ack)
                << QString("首部长度: %1 字节").arg(doff)
                << QString("标志位: %1 (0x%2)").arg(tcpFlagsStr(flags)).arg(flags, 3, 16, QChar('0'))
                << QString("窗口大小: %1").arg(window)
                << QString("校验和: 0x%1").arg(csum, 4, 16, QChar('0'))
                << QString("紧急指针: %1").arg(urg);
    if (doff > 20)
        group.lines << QString("选项: %1").arg(hexBytes(p + 20, doff - 20));

    const int payloadLen = len - doff;
    if (payloadLen > 0)
        group.lines << QString("负载长度: %1 字节").arg(payloadLen);

    if (payloadLen <= 0) {
        // Preserve the historical behavior: TCP/80 with no payload is shown as HTTP.
        if (sport == 80 || dport == 80) {
            rec.proto = "HTTP";
            stats.n_http++;
        } else {
            rec.proto = "TCP";
        }
        return;
    }

    const unsigned char *payload = p + doff;
    const QByteArray raw(reinterpret_cast<const char *>(payload), payloadLen);
    if (state) state->tcpPayload = raw;
    const QByteArray key = flowKey(QStringLiteral("TCP"), rec.srcIp, sport, rec.dstIp, dport);
    const QString known = state ? state->flows.value(key) : QString();
    const bool portRtsp = (sport == 554 || dport == 554 || sport == 8554 || dport == 8554);
    const bool portSip = (sport == 5060 || dport == 5060 || sport == 5061 || dport == 5061);

    // ---- DLNA / UPnP HTTP/SOAP over arbitrary ports ----
    if (proto::looksLikeDlnaHttp(raw)) {
        proto::parseDlna(raw, sport, dport, false, rec, stats);
        proto::parseSoap(raw, rec, stats);
        rememberTcpFlow(state, rec.proto, rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (known == QLatin1String("DLNA") && !proto::looksLikeHttp(raw) && !proto::looksLikeOnvifTcp(raw)) {
        proto::parseTextContinuation(QStringLiteral("DLNA"), raw, &stats.n_dlna, rec);
        proto::parseSoap(raw, rec, stats);
        return;
    }

    // RTSP interleaved binary data: '$' <channel:1> <length:2> <RTP/RTCP packet>
    if (payload[0] == '$' && payloadLen >= 4 && (portRtsp || known == QLatin1String("RTSP"))) {
        const int channel = payload[1];
        const int innerLen = (int(payload[2]) << 8) | int(payload[3]);
        if (innerLen >= 8 && 4 + innerLen <= payloadLen) {
            const unsigned char *inner = payload + 4;
            const QString prefix = QStringLiteral("RTSP 交错通道 %1: ").arg(channel);
            if (proto::tryParseRtp(inner, innerLen, sport, dport, false, rec, stats, prefix)) {
                rememberTcpFlow(state, QStringLiteral("RTSP"), rec.srcIp, sport, rec.dstIp, dport);
                return;
            }
            if (proto::tryParseRtcp(inner, innerLen, rec, stats, prefix)) {
                rememberTcpFlow(state, QStringLiteral("RTSP"), rec.srcIp, sport, rec.dstIp, dport);
                return;
            }
        }
    }

    if (proto::looksLikeRtsp(raw)) {
        proto::parseRtsp(raw, rec, stats);
        collectSignalingHints(state, raw);
        rememberTcpFlow(state, QStringLiteral("RTSP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (proto::looksLikeSip(raw, sport, dport)) {
        proto::parseSip(raw, rec, stats);
        collectSignalingHints(state, raw);
        rememberTcpFlow(state, QStringLiteral("SIP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (proto::looksLikeOnvifTcp(raw)) {
        proto::parseOnvif(raw, sport, dport, false, rec, stats);
        proto::parseSoap(raw, rec, stats);
        collectSignalingHints(state, raw);
        rememberTcpFlow(state, QStringLiteral("ONVIF"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (proto::parseSoap(raw, rec, stats)) {
        rememberTcpFlow(state, QStringLiteral("SOAP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (known == QLatin1String("ONVIF") && !proto::looksLikeHttp(raw)) {
        proto::parseOnvif(raw, sport, dport, true, rec, stats);
        proto::parseSoap(raw, rec, stats);
        return;
    }
    if (proto::looksLikeHttp(raw)) {
        proto::parseHttp(raw, rec, stats);
        rememberTcpFlow(state, QStringLiteral("HTTP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    // ---- HTTPS / TLS over TCP ----
    const bool httpsPort = proto::isHttpsPort(sport) || proto::isHttpsPort(dport);
    if (known == QLatin1String("HTTPS") || known == QLatin1String("TLS")) {
        proto::parseTls(raw, sport, dport, true, rec, stats);
        return;
    }
    if ((httpsPort && proto::looksLikeTlsData(raw)) || proto::looksLikeTlsHandshake(raw)) {
        proto::parseTls(raw, sport, dport, false, rec, stats);
        rememberTcpFlow(state, rec.proto, rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    // ---- SNMP over TCP (rare, normally UDP) ----
    if (proto::looksLikeSnmp(raw)) {
        proto::parseSnmp(raw, sport, dport, rec, stats);
        rememberTcpFlow(state, QStringLiteral("SNMP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    if (known == QLatin1String("RTSP")) {
        proto::parseTextContinuation(QStringLiteral("RTSP"), raw, &stats.n_rtsp, rec);
        return;
    }
    if (known == QLatin1String("SIP")) {
        proto::parseTextContinuation(QStringLiteral("SIP"), raw, &stats.n_sip, rec);
        return;
    }
    if (known == QLatin1String("HTTP")) {
        proto::parseTextContinuation(QStringLiteral("HTTP"), raw, &stats.n_http, rec);
        return;
    }
    if (portRtsp) {
        proto::parseTextContinuation(QStringLiteral("RTSP"), raw, &stats.n_rtsp, rec);
        rememberTcpFlow(state, QStringLiteral("RTSP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (portSip) {
        proto::parseSip(raw, rec, stats);
        rememberTcpFlow(state, QStringLiteral("SIP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    rec.proto = "TCP";
}

void parseUdp(const unsigned char *p, int len, PacketRecord &rec, PktCount &stats,
              DetailGroup &group, ParseState *state)
{
    rec.proto = "UDP";
    rec.transport = "UDP";
    stats.n_udp++;
    group.title = "UDP";
    if (len < 8) {
        group.lines << "UDP 头被截断（长度不足 8 字节）";
        return;
    }
    quint16 sport = be16(p);
    quint16 dport = be16(p + 2);
    rec.srcPort = sport;
    rec.dstPort = dport;
    quint16 ulen = be16(p + 4);
    quint16 csum = be16(p + 6);
    group.lines << QString("源端口: %1").arg(sport)
                << QString("目的端口: %1").arg(dport)
                << QString("长度: %1").arg(ulen)
                << QString("校验和: 0x%1").arg(csum, 4, 16, QChar('0'));

    int payloadLen = len - 8;
    if (ulen >= 8)
        payloadLen = qMin(payloadLen, int(ulen) - 8);
    if (payloadLen > 0)
        group.lines << QString("负载长度: %1 字节").arg(payloadLen);
    if (payloadLen <= 0)
        return;

    const unsigned char *pl = p + 8;
    const QByteArray raw(reinterpret_cast<const char *>(pl), payloadLen);
    const QByteArray key = flowKey(QStringLiteral("UDP"), rec.srcIp, sport, rec.dstIp, dport);
    const QString known = state ? state->flows.value(key) : QString();

    // ---- SIP over UDP ----
    if (proto::looksLikeSip(raw, sport, dport)) {
        if (state) state->sipPayload = raw;
        proto::parseSip(raw, rec, stats);
        collectSignalingHints(state, raw);
        rememberUdpFlow(state, QStringLiteral("SIP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    // ---- DLNA / UPnP SSDP over UDP (normally multicast 1900) ----
    if (proto::looksLikeSsdp(raw)) {
        proto::parseDlna(raw, sport, dport, true, rec, stats);
        rememberUdpFlow(state, QStringLiteral("DLNA"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    // ---- ONVIF / WS-Discovery over UDP (normally multicast 3702) ----
    if (proto::looksLikeOnvifUdp(raw, sport, dport)) {
        proto::parseOnvif(raw, sport, dport, false, rec, stats);
        proto::parseSoap(raw, rec, stats);
        rememberUdpFlow(state, QStringLiteral("ONVIF"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }
    if (proto::parseSoap(raw, rec, stats)) return;
    if (known == QLatin1String("SIP") && raw.contains("SIP/")) {
        proto::parseSip(raw, rec, stats);
        return;
    }


    // ---- SNMP v1 / v2c / v3 over UDP (normally 161/162) ----
    if (proto::looksLikeSnmp(raw)) {
        proto::parseSnmp(raw, sport, dport, rec, stats);
        rememberUdpFlow(state, QStringLiteral("SNMP"), rec.srcIp, sport, rec.dstIp, dport);
        return;
    }

    // ---- RTCP ----
    if (!proto::rtpExcludedPort(sport) && !proto::rtpExcludedPort(dport)
        && (known.isEmpty() || known == QLatin1String("RTCP") || known == QLatin1String("RTP"))
        && proto::rtcpChainValid(pl, payloadLen)) {
        if (proto::tryParseRtcp(pl, payloadLen, rec, stats)) {
            rememberUdpFlow(state, QStringLiteral("RTCP"), rec.srcIp, sport, rec.dstIp, dport);
            return;
        }
    }

    // ---- RTP ----
    if (known == QLatin1String("RTP")) {
        // Sticky flow: already proven to carry RTP, relax payload-type checks.
        if (proto::tryParseRtp(pl, payloadLen, sport, dport, true, rec, stats))
            return;
    }
    if (known.isEmpty() || known == QLatin1String("RTP") || known == QLatin1String("RTCP")) {
        bool acceptRtp = false;
        bool stickyFlow = false;
        bool strictHeaderOk = false;
        int rtpHdr = 0;
        int rtpPayloadLen = 0;
        int rtpPadLen = 0;
        if (!proto::rtpExcludedPort(sport) && !proto::rtpExcludedPort(dport))
            strictHeaderOk = proto::rtpHeaderValid(pl, payloadLen, true, &rtpHdr,
                                                   &rtpPayloadLen, &rtpPadLen);
        if (strictHeaderOk) {
            if (!state) {
                acceptRtp = true;
            } else {
                const quint8 b0 = pl[0];
                const quint8 b1 = pl[1];
                const quint8 pt = b1 & 0x7F;
                const quint16 seq = be16(pl + 2);
                const quint32 ts = be32(pl + 4);
                const quint32 ssrc = be32(pl + 8);
                const bool canonical = (b0 == 0x80);
                const bool hintedPort = state->mediaPorts.contains(sport)
                                        || state->mediaPorts.contains(dport);
                const bool hintedPt = state->mediaPayloadTypes.contains(pt);
                const bool strongPayload = rtpPayloadLen > 0
                    && proto::rtpPayloadStrongEvidence(pl + rtpHdr, rtpPayloadLen);

                // Unknown UDP flows are only promoted after several packets with
                // a consistent SSRC/PT and advancing sequence numbers. A random
                // burst that merely happens to start with a valid RTP header
                // must not turn the rest of the flow into "RTP".
                if (state->rtpCandidates.size() > kMaxFlows)
                    state->rtpCandidates.clear();
                RtpCandidate &c = state->rtpCandidates[key];
                bool consistent = false;
                if (!c.valid || c.ssrc != ssrc || c.pt != pt) {
                    resetRtpCandidate(c, ssrc, pt, seq, ts);
                } else {
                    const quint16 dseq = quint16(seq - c.lastSeq);
                    const quint32 dts = ts - c.lastTs;
                    if (dseq == 0 || dseq > 64 || dts >= 0x80000000u) {
                        resetRtpCandidate(c, ssrc, pt, seq, ts);
                    } else {
                        c.lastSeq = seq;
                        c.lastTs = ts;
                        if (c.hits < 1000000)
                            ++c.hits;
                        consistent = true;
                    }
                }

                const bool hinted = hintedPort || (canonical && hintedPt);
                const bool strong = canonical && strongPayload;
                acceptRtp = hinted || strong || consistent;
                // Only negotiated flows or confirmed sequences become sticky.
                stickyFlow = hinted || c.hits >= 3;
                if (stickyFlow)
                    state->rtpCandidates.remove(key);
            }
        } else if (state && (known.isEmpty() || known == QLatin1String("RTCP"))) {
            state->rtpCandidates.remove(key);
        }
        if (acceptRtp && proto::tryParseRtp(pl, payloadLen, sport, dport, false, rec, stats)) {
            if (stickyFlow)
                rememberUdpFlow(state, QStringLiteral("RTP"), rec.srcIp, sport, rec.dstIp, dport);
            return;
        }
    }

    rec.proto = "UDP";
}

void parseIpv4(const unsigned char *p, int len, PacketRecord &rec, PktCount &stats, ParseState *state)
{
    rec.proto = "IPv4";
    rec.ipVersion = 4;
    stats.n_ip++;
    DetailGroup g{"IPv4", {}};

    if (len < 20) {
        g.lines << "IPv4 头被截断（长度不足 20 字节）";
        rec.details.append(g);
        return;
    }
    quint8 ver = p[0] >> 4;
    int ihl = int(p[0] & 0x0F) * 4;
    if (ver != 4 || ihl < 20 || ihl > len) {
        g.lines << QString("无效的 IPv4 首部（版本=%1，首部长度=%2）").arg(ver).arg(ihl);
        rec.details.append(g);
        return;
    }
    quint8 tos = p[1];
    quint16 tot = be16(p + 2);
    quint16 id = be16(p + 4);
    quint16 ff = be16(p + 6);
    quint8 ttl = p[8];
    quint8 proto = p[9];
    quint16 csum = be16(p + 10);
    rec.srcIp = ipv4Str(p + 12);
    rec.dstIp = ipv4Str(p + 16);

    g.lines << QString("版本: %1").arg(ver)
            << QString("首部长度: %1 字节").arg(ihl)
            << QString("服务类型 (TOS): 0x%1").arg(tos, 2, 16, QChar('0'))
            << QString("总长度: %1").arg(tot)
            << QString("标识: 0x%1").arg(id, 4, 16, QChar('0'))
            << QString("标志/片偏移: 0x%1").arg(ff, 4, 16, QChar('0'))
            << QString("生存时间 (TTL): %1").arg(ttl)
            << QString("上层协议: %1 (%2)").arg(ipv4ProtoName(proto)).arg(proto)
            << QString("首部校验和: 0x%1").arg(csum, 4, 16, QChar('0'))
            << QString("源 IP: %1").arg(rec.srcIp)
            << QString("目的 IP: %1").arg(rec.dstIp);
    rec.details.append(g);

    const unsigned char *l4 = p + ihl;
    int l4len = len - ihl;
    if (tot >= ihl)
        l4len = qMin(l4len, int(tot) - ihl);
    if (l4len < 0) l4len = 0;

    if (proto == 1) { // ICMP
        rec.proto = "ICMP";
        rec.transport = "ICMP";
        stats.n_icmp++;
        DetailGroup ic{"ICMP", {}};
        if (l4len >= 4) {
            ic.lines << QString("类型: %1").arg(l4[0])
                     << QString("代码: %1").arg(l4[1])
                     << QString("校验和: 0x%1").arg(be16(l4 + 2), 4, 16, QChar('0'));
            if (l4len >= 8) {
                ic.lines << QString("标识符: 0x%1").arg(be16(l4 + 4), 4, 16, QChar('0'))
                         << QString("序列号: %1").arg(be16(l4 + 6));
            }
        } else {
            ic.lines << "ICMP 头被截断";
        }
        rec.details.append(ic);
    } else if (proto == 6) { // TCP
        DetailGroup tcp;
        parseTcp(l4, l4len, rec, stats, tcp, state);
        rec.details.append(tcp);
    } else if (proto == 17) { // UDP
        DetailGroup udp{"UDP", {}};
        parseUdp(l4, l4len, rec, stats, udp, state);
        rec.details.append(udp);
    }
}

void parseIpv6(const unsigned char *p, int len, PacketRecord &rec, PktCount &stats, ParseState *state)
{
    rec.proto = "IPv6";
    rec.ipVersion = 6;
    stats.n_ip6++;
    DetailGroup g{"IPv6", {}};
    if (len < 40) {
        g.lines << "IPv6 头被截断（长度不足 40 字节）";
        rec.details.append(g);
        return;
    }
    quint8 ver = p[0] >> 4;
    quint8 tc = quint8(((p[0] & 0x0F) << 4) | (p[1] >> 4));
    quint32 flow = ((quint32(p[1] & 0x0F) << 16) | (quint32(p[2]) << 8) | quint32(p[3]));
    quint16 plen = be16(p + 4);
    quint8 nh = p[6];
    quint8 hlim = p[7];
    rec.srcIp = ipv6Str(p + 8);
    rec.dstIp = ipv6Str(p + 24);

    g.lines << QString("版本: %1").arg(ver)
            << QString("流量类别: 0x%1").arg(tc, 2, 16, QChar('0'))
            << QString("流标签: 0x%1").arg(flow, 5, 16, QChar('0'))
            << QString("有效载荷长度: %1").arg(plen)
            << QString("下一首部: %1 (%2)").arg(ipv4ProtoName(nh)).arg(nh)
            << QString("跳数限制: %1").arg(hlim)
            << QString("源地址: %1").arg(rec.srcIp)
            << QString("目的地址: %1").arg(rec.dstIp);
    rec.details.append(g);

    int pos = 40;
    int next = nh;
    for (int depth = 0; depth < 4 && pos + 8 <= len; ++depth) {
        if (next == 0 || next == 43 || next == 60) { // hop-by-hop, routing, destination options
            int hlen = (int(p[pos + 1]) + 1) * 8;
            if (pos + hlen > len) break;
            int newNext = p[pos];
            rec.details.append({"IPv6 扩展首部",
                                {QString("类型: %1").arg(next == 0 ? "Hop-by-Hop" : (next == 43 ? "Routing" : "Destination Options")),
                                 QString("下一首部: %1").arg(newNext),
                                 QString("长度: %1 字节").arg(hlen)}});
            next = newNext;
            pos += hlen;
        } else if (next == 44) { // fragment
            int newNext = p[pos];
            quint16 fo = be16(p + pos + 2);
            rec.details.append({"IPv6 分片首部",
                                {QString("下一首部: %1").arg(newNext),
                                 QString("片偏移: %1").arg(fo >> 3),
                                 QString("M 标志: %1").arg(fo & 1),
                                 QString("标识: 0x%1").arg(be32(p + pos + 4), 8, 16, QChar('0'))}});
            next = newNext;
            pos += 8;
        } else {
            break;
        }
    }

    const unsigned char *l4 = p + pos;
    int l4len = len - pos;
    if (plen > 0 && pos >= 40) {
        int payloadRemaining = int(plen) - (pos - 40);
        if (payloadRemaining >= 0)
            l4len = qMin(l4len, payloadRemaining);
    }
    if (l4len < 0) l4len = 0;

    if (next == 58) { // ICMPv6
        rec.proto = "ICMPv6";
        rec.transport = "ICMPv6";
        stats.n_icmp6++;
        DetailGroup ic{"ICMPv6", {}};
        if (l4len >= 4) {
            ic.lines << QString("类型: %1").arg(l4[0])
                     << QString("代码: %1").arg(l4[1])
                     << QString("校验和: 0x%1").arg(be16(l4 + 2), 4, 16, QChar('0'));
            if (l4len >= 8) {
                ic.lines << QString("标识符: 0x%1").arg(be16(l4 + 4), 4, 16, QChar('0'))
                         << QString("序列号: %1").arg(be16(l4 + 6));
            }
        } else {
            ic.lines << "ICMPv6 头被截断";
        }
        rec.details.append(ic);
    } else if (next == 6) { // TCP
        DetailGroup tcp;
        parseTcp(l4, l4len, rec, stats, tcp, state);
        rec.details.append(tcp);
    } else if (next == 17) { // UDP
        DetailGroup udp{"UDP", {}};
        parseUdp(l4, l4len, rec, stats, udp, state);
        rec.details.append(udp);
    }
}

void parseArp(const unsigned char *p, int len, PacketRecord &rec, PktCount &stats)
{
    rec.proto = "ARP";
    rec.transport = "ARP";
    stats.n_arp++;
    DetailGroup g{"ARP", {}};
    if (len < 8) {
        g.lines << "ARP 头被截断";
        rec.details.append(g);
        return;
    }
    quint16 htype = be16(p);
    quint16 ptype = be16(p + 2);
    quint8 hlen = p[4];
    quint8 plen = p[5];
    quint16 op = be16(p + 6);

    QString opText = op == 1 ? "请求 (Request)" : (op == 2 ? "应答 (Reply)" : QString("操作码 %1").arg(op));
    g.lines << QString("硬件类型: %1").arg(htype)
            << QString("协议类型: 0x%1").arg(ptype, 4, 16, QChar('0'))
            << QString("硬件地址长度: %1").arg(hlen)
            << QString("协议地址长度: %1").arg(plen)
            << QString("操作码: %1").arg(opText);
    if (len >= 28 && hlen == 6 && plen == 4) {
        QString sha = macStr(p + 8);
        QString spa = ipv4Str(p + 14);
        QString tha = macStr(p + 20);
        QString tpa = ipv4Str(p + 26);
        rec.srcIp = spa;
        rec.dstIp = tpa;
        g.lines << QString("发送方 MAC: %1").arg(sha)
                << QString("发送方 IP: %1").arg(spa)
                << QString("目标 MAC: %1").arg(tha)
                << QString("目标 IP: %1").arg(tpa);
    } else {
        g.lines << "ARP 地址字段不完整或格式不受支持";
    }
    rec.details.append(g);
}

bool linkFamilyIsIpv4(quint32 family)
{
    return family == 2; // AF_INET
}

bool linkFamilyIsIpv6(quint32 family)
{
#ifdef AF_INET6
    if (family == quint32(AF_INET6))
        return true;
#endif
    // AF_INET6 value differs between platforms (10 Linux/BSD, 23 Windows,
    // 24 OpenBSD, 28 FreeBSD, 30 macOS).
    return family == 10 || family == 23 || family == 24 || family == 28 || family == 30;
}

QString linkFamilyName(quint32 family, bool ipv6)
{
    if (linkFamilyIsIpv4(family))
        return QString("AF_INET (%1)").arg(family);
    if (ipv6)
        return QString("AF_INET6 (%1)").arg(family);
    return QString("0x%1").arg(family, 8, 16, QChar('0'));
}

void parseNullLink(const unsigned char *data, int wireLen, int caplen, int linkType,
                   PacketRecord &rec, PktCount &stats, ParseState *state)
{
    rec.srcMac = "-";
    rec.dstMac = "-";
    DetailGroup g{linkType == LinkLoop ? "回环帧 (DLT_LOOP)" : "回环帧 (DLT_NULL)", {}};
    if (caplen < 4) {
        rec.proto = "OTHER";
        stats.n_other++;
        g.lines << QString("回环帧头被截断：仅捕获 %1 字节").arg(caplen);
        rec.details.append(g);
        return;
    }

    const quint32 le = quint32(data[0]) | (quint32(data[1]) << 8)
                       | (quint32(data[2]) << 16) | (quint32(data[3]) << 24);
    const quint32 be = (quint32(data[0]) << 24) | (quint32(data[1]) << 16)
                       | (quint32(data[2]) << 8) | quint32(data[3]);
    quint32 family = 0;
    bool isIpv6 = false;
    bool matched = false;
    auto accept = [&](quint32 candidate) {
        if (linkFamilyIsIpv4(candidate)) {
            family = candidate;
            isIpv6 = false;
            matched = true;
        } else if (linkFamilyIsIpv6(candidate)) {
            family = candidate;
            isIpv6 = true;
            matched = true;
        }
    };
    const quint32 first = linkType == LinkLoop ? be : le;
    const quint32 second = linkType == LinkLoop ? le : be;
    accept(first);
    if (!matched)
        accept(second);

    g.lines << QString("链路类型: %1")
                   .arg(linkType == LinkLoop ? "DLT_LOOP (108，大端地址族)"
                                             : "DLT_NULL (0，回环/NULL 封装)")
            << QString("地址族: %1").arg(matched ? linkFamilyName(family, isIpv6)
                                                : QString("0x%1").arg(first, 8, 16, QChar('0')))
            << QString("帧长度: %1 字节（捕获 %2 字节）").arg(wireLen).arg(caplen);
    rec.details.append(g);

    if (!matched) {
        rec.proto = "OTHER";
        stats.n_other++;
        rec.details.last().lines << "不支持的地址族，无法解析上层协议";
        return;
    }

    const unsigned char *payload = data + 4;
    const int rem = caplen - 4;
    if (isIpv6)
        parseIpv6(payload, rem, rec, stats, state);
    else
        parseIpv4(payload, rem, rec, stats, state);
}

} // namespace

bool isSupportedLinkType(int linkType)
{
    return linkType == LinkNull || linkType == LinkEthernet || linkType == LinkLoop;
}

bool parseFrame(const unsigned char *data, int wireLen, int caplen, quint64 index,
                const QDateTime &ts, PacketRecord &rec, PktCount &stats,
                ParseState *state)
{
    return parseLinkFrame(data, wireLen, caplen, LinkEthernet, index, ts, rec, stats, state);
}

bool parseLinkFrame(const unsigned char *data, int wireLen, int caplen, int linkType,
                    quint64 index, const QDateTime &ts, PacketRecord &rec,
                    PktCount &stats, ParseState *state)
{
    if (state) { state->tcpPayload.clear(); state->sipPayload.clear(); }
    rec = PacketRecord{};
    rec.index = index;
    rec.timestamp = ts;
    rec.len = wireLen;
    rec.capLen = caplen;
    rec.linkType = linkType;
    if (caplen < 0) caplen = 0;
    rec.raw = QByteArray(reinterpret_cast<const char *>(data), caplen);
    stats.n_sum++;

    if (linkType == LinkNull || linkType == LinkLoop) {
        parseNullLink(data, wireLen, caplen, linkType, rec, stats, state);
        return true;
    }

    if (linkType != LinkEthernet) {
        rec.proto = "OTHER";
        rec.srcMac = "-";
        rec.dstMac = "-";
        stats.n_other++;
        rec.details.append({"链路层", {QString("不支持的链路类型 DLT=%1").arg(linkType)}});
        return true;
    }

    if (caplen < 14) {
        rec.proto = "OTHER";
        rec.srcMac = "-";
        rec.dstMac = "-";
        stats.n_other++;
        rec.details.append({"以太网帧", {QString("帧被截断：仅捕获 %1 字节").arg(caplen)}});
        return true;
    }

    rec.dstMac = macStr(data);
    rec.srcMac = macStr(data + 6);
    quint16 ethType = be16(data + 12);
    int off = 14;
    while ((ethType == 0x8100 || ethType == 0x88A8) && caplen >= off + 4) {
        ethType = be16(data + off + 2);
        off += 4;
    }

    DetailGroup eth{"以太网帧", {}};
    eth.lines << QString("目的 MAC: %1").arg(rec.dstMac)
              << QString("源 MAC: %1").arg(rec.srcMac)
              << QString("类型: 0x%1").arg(ethType, 4, 16, QChar('0'))
              << QString("帧长度: %1 字节（捕获 %2 字节）").arg(wireLen).arg(caplen);
    rec.details.append(eth);

    const unsigned char *p = data + off;
    int rem = caplen - off;

    switch (ethType) {
    case 0x0806:
        parseArp(p, rem, rec, stats);
        break;
    case 0x0800:
        parseIpv4(p, rem, rec, stats, state);
        break;
    case 0x86DD:
        parseIpv6(p, rem, rec, stats, state);
        break;
    default:
        rec.proto = "OTHER";
        stats.n_other++;
        break;
    }
    return true;
}

QString hexDump(const QByteArray &data)
{
    const int n = data.size();
    QString out;
    out.reserve((n / 16 + 1) * 80);
    for (int off = 0; off < n; off += 16) {
        out += QString("%1  ").arg(off, 4, 16, QChar('0'));
        int row = qMin(16, n - off);
        for (int i = 0; i < 16; ++i) {
            if (i < row)
                out += QString("%1 ").arg(quint8(data.at(off + i)), 2, 16, QChar('0'));
            else
                out += "   ";
            if (i == 7)
                out += ' ';
        }
        out += " |";
        for (int i = 0; i < row; ++i) {
            unsigned char c = static_cast<unsigned char>(data.at(off + i));
            out += (c >= 32 && c < 127) ? QChar(c) : QChar('.');
        }
        out += "|\n";
    }
    return out;
}
