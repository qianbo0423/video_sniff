#include "followstream.h"

#include <QHash>
#include <QSet>
#include <QStringList>
#include <QtGlobal>

#include <algorithm>
#include <limits>

namespace {

inline int u8(const QByteArray &b, int off)
{
    return static_cast<unsigned char>(b.at(off));
}

inline quint16 b16(const QByteArray &b, int off)
{
    return quint16((u8(b, off) << 8) | u8(b, off + 1));
}

inline quint32 b32(const QByteArray &b, int off)
{
    const char *p = b.constData() + off;
    return (quint32(static_cast<unsigned char>(p[0])) << 24)
           | (quint32(static_cast<unsigned char>(p[1])) << 16)
           | (quint32(static_cast<unsigned char>(p[2])) << 8)
           | quint32(static_cast<unsigned char>(p[3]));
}

} // namespace

namespace follow {
// Extract the transport payload (TCP/UDP) from a captured frame.
// Supports Ethernet, DLT_NULL and DLT_LOOP link layers.
// IPv4 fragments other than the first one are ignored.
bool extractL4(const QByteArray &f, int linkType, L4Info &out)
{
    out = {};
    const int n = f.size();
    int off = 0;
    int ethType = 0;

    if (linkType == 0 || linkType == 108) { // DLT_NULL / DLT_LOOP
        if (n < 4)
            return false;
        const quint32 le = quint32(u8(f, 0)) | (quint32(u8(f, 1)) << 8)
                           | (quint32(u8(f, 2)) << 16) | (quint32(u8(f, 3)) << 24);
        const quint32 be = (quint32(u8(f, 0)) << 24) | (quint32(u8(f, 1)) << 16)
                           | (quint32(u8(f, 2)) << 8) | quint32(u8(f, 3));
        auto familyType = [](quint32 fam) -> int {
            if (fam == 2)
                return 0x0800;
            if (fam == 10 || fam == 23 || fam == 24 || fam == 28 || fam == 30)
                return 0x86dd;
            return 0;
        };
        const quint32 first = linkType == 108 ? be : le;
        const quint32 second = linkType == 108 ? le : be;
        ethType = familyType(first);
        if (!ethType)
            ethType = familyType(second);
        if (!ethType)
            return false;
        off = 4;
    } else {
        if (linkType != 1 || n < 14)
            return false;
        off = 14;
        ethType = b16(f, 12);
        int guard = 0;
        while ((ethType == 0x8100 || ethType == 0x88a8 || ethType == 0x9100) && guard++ < 4) {
            if (off + 4 > n)
                return false;
            ethType = b16(f, off + 2);
            off += 4;
        }
        if (ethType != 0x0800 && ethType != 0x86dd)
            return false;
    }

    int l4off = 0;
    int end = n;
    int proto = 0;

    if (ethType == 0x0800) {
        if (off + 20 > n || (u8(f, off) >> 4) != 4)
            return false;
        const int ihl = (u8(f, off) & 0x0f) * 4;
        if (ihl < 20 || off + ihl > n)
            return false;
        const int totalLen = b16(f, off + 2);
        end = (totalLen >= ihl) ? qMin(n, off + totalLen) : n;
        if (b16(f, off + 6) & 0x1fff)
            return false; // non-first IP fragment
        proto = u8(f, off + 9);
        l4off = off + ihl;
    } else {
        if (off + 40 > n || (u8(f, off) >> 4) != 6)
            return false;
        const int payLen = b16(f, off + 4);
        end = (payLen > 0) ? qMin(n, off + 40 + payLen) : n;
        int nh = u8(f, off + 6);
        l4off = off + 40;
        bool finalProto = false;
        for (int g = 0; g < 8; ++g) {
            if (nh == 6 || nh == 17) {
                finalProto = true;
                break;
            }
            if (nh == 0 || nh == 43 || nh == 60) {
                if (l4off + 2 > end)
                    return false;
                const int next = u8(f, l4off);
                const int hlen = (u8(f, l4off + 1) + 1) * 8;
                if (hlen < 8 || l4off + hlen > end)
                    return false;
                nh = next;
                l4off += hlen;
            } else if (nh == 44) {
                if (l4off + 8 > end)
                    return false;
                if (b16(f, l4off + 2) & 0xfff8)
                    return false; // non-first fragment
                nh = u8(f, l4off);
                l4off += 8;
            } else if (nh == 51) {
                if (l4off + 2 > end)
                    return false;
                const int next = u8(f, l4off);
                const int hlen = (u8(f, l4off + 1) + 2) * 4;
                if (l4off + hlen > end)
                    return false;
                nh = next;
                l4off += hlen;
            } else {
                return false;
            }
        }
        if (!finalProto)
            return false;
        proto = nh;
    }

    if (l4off > end)
        return false;

    if (proto == 6) {
        if (l4off + 20 > end)
            return false;
        out.isTcp = true;
        out.sport = b16(f, l4off);
        out.dport = b16(f, l4off + 2);
        out.seq = b32(f, l4off + 4);
        out.ackNumber = b32(f, l4off + 8);
        out.window = b16(f, l4off + 14);
        out.fin = (u8(f, l4off + 13) & 1) != 0;
        out.rst = (u8(f, l4off + 13) & 4) != 0;
        out.syn = (u8(f, l4off + 13) & 0x02) != 0;
        out.ack = (u8(f, l4off + 13) & 0x10) != 0;
        const int doff = (u8(f, l4off + 12) >> 4) * 4;
        if (doff < 20 || l4off + doff > end)
            return false;
        out.payload = f.mid(l4off + doff, end - l4off - doff);
        out.ok = true;
        return true;
    }
    if (proto == 17) {
        if (l4off + 8 > end)
            return false;
        out.isTcp = false;
        out.sport = b16(f, l4off);
        out.dport = b16(f, l4off + 2);
        const int ulen = b16(f, l4off + 4);
        int plen = end - (l4off + 8);
        if (ulen >= 8)
            plen = qMin(plen, ulen - 8);
        if (plen < 0)
            plen = 0;
        out.payload = f.mid(l4off + 8, plen);
        out.ok = true;
        return true;
    }
    return false;
}
} // namespace follow

namespace {


bool isDiscoveryPort(quint16 p)
{
    return p == 1900 || p == 3702; // SSDP / WS-Discovery
}

// SSDP M-SEARCH goes to a multicast group while the response comes from the
// device's unicast address, so the two directions do not share a 5-tuple.
// Pair them by the local client socket (IP + port) and the service port.
bool isDiscoveryConversation(const PacketRecord &a, const PacketRecord &b)
{
    const QString ta = a.transport.isEmpty() ? a.proto : a.transport;
    const QString tb = b.transport.isEmpty() ? b.proto : b.transport;
    if (ta != QLatin1String("UDP") || tb != QLatin1String("UDP"))
        return false;
    if (!isDiscoveryPort(a.dstPort) && !isDiscoveryPort(a.srcPort))
        return false;
    if (!isDiscoveryPort(b.dstPort) && !isDiscoveryPort(b.srcPort))
        return false;

    QString localIp;
    quint16 localPort = 0;
    quint16 svcPort = 0;
    if (isDiscoveryPort(a.dstPort) && !isDiscoveryPort(a.srcPort)) {
        localIp = a.srcIp;
        localPort = a.srcPort;
        svcPort = a.dstPort;
    } else if (isDiscoveryPort(a.srcPort) && !isDiscoveryPort(a.dstPort)) {
        localIp = a.dstIp;
        localPort = a.dstPort;
        svcPort = a.srcPort;
    } else {
        return false;
    }
    if (b.srcIp == localIp && b.srcPort == localPort && b.dstPort == svcPort)
        return true;
    if (b.dstIp == localIp && b.dstPort == localPort && b.srcPort == svcPort)
        return true;
    return false;
}

bool sameConversation(const PacketRecord &a, const PacketRecord &b)
{
    if (a.srcIp == b.srcIp && a.srcPort == b.srcPort
        && a.dstIp == b.dstIp && a.dstPort == b.dstPort)
        return true;
    if (a.srcIp == b.dstIp && a.srcPort == b.dstPort
        && a.dstIp == b.srcIp && a.dstPort == b.srcPort)
        return true;
    return isDiscoveryConversation(a, b);
}

bool isHttpsPort(quint16 port)
{
    return port == 443 || port == 8443 || port == 9443;
}

bool looksLikeTlsData(const QByteArray &d)
{
    if (d.size() < 5)
        return false;
    const int type = u8(d, 0);
    if (type < 20 || type > 24)
        return false;
    if (u8(d, 1) != 3)
        return false;
    const int len = b16(d, 3);
    if (len <= 0 || len > 18432)
        return false;
    if (type == 22) {
        if (d.size() < 9 || len < 4)
            return false;
        const int hs = u8(d, 5);
        if (hs > 20)
            return false;
    }
    return true;
}

bool looksLikeHttpText(const QByteArray &d)
{
    if (d.startsWith("HTTP/1."))
        return true;
    static const char *methods[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                                    "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "};
    for (const char *m : methods) {
        if (d.startsWith(m))
            return true;
    }
    return false;
}

bool isTlsProtocol(const QString &protocol)
{
    return protocol == QLatin1String("TLS") || protocol.startsWith(QLatin1String("HTTPS"));
}

QString tlsVersionName(quint16 v)
{
    switch (v) {
    case 0x0300: return QStringLiteral("SSL 3.0");
    case 0x0301: return QStringLiteral("TLS 1.0");
    case 0x0302: return QStringLiteral("TLS 1.1");
    case 0x0303: return QStringLiteral("TLS 1.2");
    case 0x0304: return QStringLiteral("TLS 1.3");
    default: return QStringLiteral("0x%1").arg(v, 4, 16, QChar('0'));
    }
}

struct TlsHelloInfo {
    bool haveClientHello = false;
    bool haveServerHello = false;
    QString sni;
    QStringList clientAlpn;
    QString clientVersion;
    QString serverVersion;
    QString serverCipher;
    QString serverAlpn;
};

void parseClientHello(const QByteArray &b, TlsHelloInfo &info)
{
    if (info.haveClientHello || b.size() < 38)
        return;
    const quint16 legacy = b16(b, 0);
    int p = 2 + 32;
    const int sidLen = u8(b, p);
    p += 1 + sidLen;
    if (p + 2 > b.size())
        return;
    const int csLen = b16(b, p);
    p += 2 + csLen;
    if (p >= b.size())
        return;
    const int compLen = u8(b, p);
    p += 1 + compLen;

    quint16 bestVersion = legacy;
    if (p + 2 <= b.size()) {
        const int extTotal = b16(b, p);
        p += 2;
        const int extEnd = qMin(int(b.size()), p + extTotal);
        while (p + 4 <= extEnd) {
            const quint16 et = b16(b, p);
            const int el = b16(b, p + 2);
            p += 4;
            if (p + el > extEnd)
                break;
            const QByteArray ed = b.mid(p, el);
            if (et == 0) { // server_name
                if (ed.size() >= 5) {
                    int q = 2;
                    const int listEnd = qMin(int(ed.size()), 2 + b16(ed, 0));
                    while (q + 3 <= listEnd) {
                        const int nameType = u8(ed, q);
                        const int nl = b16(ed, q + 1);
                        q += 3;
                        if (q + nl > listEnd)
                            break;
                        if (nameType == 0 && info.sni.isEmpty())
                            info.sni = QString::fromUtf8(ed.constData() + q, nl);
                        q += nl;
                    }
                }
            } else if (et == 16) { // application_layer_protocol_negotiation
                if (ed.size() >= 2) {
                    int q = 2;
                    const int listEnd = qMin(int(ed.size()), 2 + b16(ed, 0));
                    while (q < listEnd) {
                        const int pl = u8(ed, q);
                        ++q;
                        if (pl <= 0 || q + pl > listEnd)
                            break;
                        const QString proto = QString::fromLatin1(ed.constData() + q, pl);
                        if (!info.clientAlpn.contains(proto))
                            info.clientAlpn.append(proto);
                        q += pl;
                    }
                }
            } else if (et == 43) { // supported_versions
                if (ed.size() >= 1) {
                    const int count = qMin(int(ed.size()) - 1, u8(ed, 0));
                    for (int q = 1; q + 1 <= count; q += 2) {
                        const quint16 v = b16(ed, q);
                        if (v == 0x0304 || v > bestVersion)
                            bestVersion = v;
                    }
                }
            }
            p += el;
        }
    }
    info.haveClientHello = true;
    info.clientVersion = tlsVersionName(bestVersion);
}

void parseServerHello(const QByteArray &b, TlsHelloInfo &info)
{
    if (info.haveServerHello || b.size() < 38)
        return;
    quint16 selected = b16(b, 0);
    int p = 2 + 32;
    const int sidLen = u8(b, p);
    p += 1 + sidLen;
    if (p + 3 > b.size())
        return;
    const quint16 cipher = b16(b, p);
    p += 2;
    ++p; // compression_method (single byte)

    QString selectedAlpn;
    if (p + 2 <= b.size()) {
        const int extTotal = b16(b, p);
        p += 2;
        const int extEnd = qMin(int(b.size()), p + extTotal);
        while (p + 4 <= extEnd) {
            const quint16 et = b16(b, p);
            const int el = b16(b, p + 2);
            p += 4;
            if (p + el > extEnd)
                break;
            const QByteArray ed = b.mid(p, el);
            if (et == 43 && ed.size() >= 2) {
                selected = b16(ed, 0);
            } else if (et == 16 && ed.size() >= 3) {
                int q = 2;
                const int pl = u8(ed, q);
                ++q;
                if (pl > 0 && q + pl <= ed.size())
                    selectedAlpn = QString::fromLatin1(ed.constData() + q, pl);
            }
            p += el;
        }
    }

    info.haveServerHello = true;
    info.serverVersion = tlsVersionName(selected);
    if (cipher == 0x1301)
        info.serverCipher = QStringLiteral("TLS_AES_128_GCM_SHA256 (0x1301)");
    else if (cipher == 0x1302)
        info.serverCipher = QStringLiteral("TLS_AES_256_GCM_SHA384 (0x1302)");
    else if (cipher == 0x1303)
        info.serverCipher = QStringLiteral("TLS_CHACHA20_POLY1305_SHA256 (0x1303)");
    else
        info.serverCipher = QStringLiteral("0x%1").arg(cipher, 4, 16, QChar('0'));
    info.serverAlpn = selectedAlpn;
}

void parseTlsHelloMessages(const QByteArray &data, bool fromClient, TlsHelloInfo &info)
{
    int off = 0;
    QByteArray hs;
    while (off + 5 <= data.size()) {
        const int type = u8(data, off);
        const int maj = u8(data, off + 1);
        const int len = b16(data, off + 3);
        if (maj != 3 || type < 20 || type > 24 || len <= 0 || off + 5 + len > data.size())
            break;
        const QByteArray body = data.mid(off + 5, len);
        if (type == 22) {
            hs += body;
            int p = 0;
            while (p + 4 <= hs.size()) {
                const int htype = u8(hs, p);
                const int hlen = (u8(hs, p + 1) << 16) | (u8(hs, p + 2) << 8) | u8(hs, p + 3);
                if (hlen < 0 || p + 4 + hlen > hs.size())
                    break;
                const QByteArray hbody = hs.mid(p + 4, hlen);
                if (htype == 1 && fromClient)
                    parseClientHello(hbody, info);
                else if (htype == 2 && !fromClient)
                    parseServerHello(hbody, info);
                p += 4 + hlen;
            }
            if (p > 0)
                hs.remove(0, p);
            if (info.haveClientHello || info.haveServerHello)
                break;
        } else if (type == 20) {
            hs.clear(); // ChangeCipherSpec: following records are encrypted
        }
        off += 5 + len;
    }
}

QString buildTlsSummary(const follow::Stream &s)
{
    TlsHelloInfo info;
    parseTlsHelloMessages(s.clientData, true, info);
    parseTlsHelloMessages(s.serverData, false, info);
    if (!info.haveClientHello && !info.haveServerHello) {
        return QStringLiteral(
            "TLS 加密流：未检测到完整的 ClientHello / ServerHello；可切换到“十六进制”查看原始字节。");
    }
    QStringList parts;
    const QString ver = !info.serverVersion.isEmpty() ? info.serverVersion : info.clientVersion;
    if (!ver.isEmpty())
        parts << QStringLiteral("版本 %1").arg(ver);
    if (!info.sni.isEmpty())
        parts << QStringLiteral("SNI=%1").arg(info.sni);
    if (!info.clientAlpn.isEmpty())
        parts << QStringLiteral("ALPN=%1").arg(info.clientAlpn.join(QStringLiteral(", ")));
    if (!info.serverCipher.isEmpty())
        parts << QStringLiteral("Cipher=%1").arg(info.serverCipher);
    if (!info.serverAlpn.isEmpty())
        parts << QStringLiteral("服务器 ALPN=%1").arg(info.serverAlpn);
    return QStringLiteral("TLS 握手摘要：%1\n"
                          "未配置会话密钥，握手后的应用数据为密文；可切换到“十六进制”查看原始记录。")
        .arg(parts.join(QStringLiteral(" · ")));
}

QString handshakeTypeName(int t)
{
    switch (t) {
    case 0: return QStringLiteral("HelloRequest");
    case 1: return QStringLiteral("ClientHello");
    case 2: return QStringLiteral("ServerHello");
    case 4: return QStringLiteral("NewSessionTicket");
    case 8: return QStringLiteral("EncryptedExtensions");
    case 11: return QStringLiteral("Certificate");
    case 12: return QStringLiteral("ServerKeyExchange");
    case 13: return QStringLiteral("CertificateRequest");
    case 14: return QStringLiteral("ServerHelloDone");
    case 15: return QStringLiteral("CertificateVerify");
    case 16: return QStringLiteral("ClientKeyExchange");
    case 20: return QStringLiteral("Finished");
    default: return QStringLiteral("Handshake(%1)").arg(t);
    }
}

QStringList handshakeNamesIn(const QByteArray &body)
{
    QStringList names;
    int p = 0;
    while (p + 4 <= body.size() && names.size() < 4) {
        const int htype = u8(body, p);
        const int hlen = (u8(body, p + 1) << 16) | (u8(body, p + 2) << 8) | u8(body, p + 3);
        const QString name = handshakeTypeName(htype);
        if (!names.contains(name))
            names << name;
        if (hlen < 0 || p + 4 + hlen > body.size())
            break;
        p += 4 + hlen;
    }
    return names;
}

struct TlsOutlineRecord {
    int order = 0;
    bool fromClient = false;
    QString text;
};

int orderAtByteOffset(const follow::Stream &s, bool fromClient, int byteOffset)
{
    int acc = 0;
    int order = 0;
    for (const follow::Segment &seg : s.segments) {
        if (seg.fromClient != fromClient || seg.payload.isEmpty())
            continue;
        if (byteOffset < acc + seg.payload.size())
            return seg.order;
        order = seg.order;
        acc += seg.payload.size();
    }
    return order;
}

QVector<TlsOutlineRecord> tlsOutline(const follow::Stream &s, bool fromClient,
                                     const TlsHelloInfo &info)
{
    QVector<TlsOutlineRecord> out;
    const QByteArray &data = fromClient ? s.clientData : s.serverData;
    const QString dir = fromClient ? QStringLiteral("A → B") : QStringLiteral("B → A");
    int off = 0;
    while (off + 5 <= data.size()) {
        const int type = u8(data, off);
        const int ver = b16(data, off + 1);
        const int len = b16(data, off + 3);
        if ((data.at(off + 1) != 3) || type < 20 || type > 24 || len <= 0
            || off + 5 + len > data.size())
            break;

        const QByteArray body = data.mid(off + 5, len);
        QString kind;
        QStringList details;
        if (type == 20) {
            kind = QStringLiteral("ChangeCipherSpec");
        } else if (type == 21) {
            kind = QStringLiteral("Alert");
        } else if (type == 22) {
            const QStringList hs = handshakeNamesIn(body);
            kind = hs.isEmpty() ? QStringLiteral("Handshake") : hs.join(QStringLiteral(" / "));
            if (hs.contains(QLatin1String("ClientHello")) && info.haveClientHello) {
                if (!info.sni.isEmpty())
                    details << QStringLiteral("SNI=%1").arg(info.sni);
                if (!info.clientAlpn.isEmpty())
                    details << QStringLiteral("ALPN=%1").arg(info.clientAlpn.join(QStringLiteral(", ")));
                if (!info.clientVersion.isEmpty())
                    details << QStringLiteral("支持 %1").arg(info.clientVersion);
            } else if (hs.contains(QLatin1String("ServerHello")) && info.haveServerHello) {
                if (!info.serverVersion.isEmpty())
                    details << QStringLiteral("选择 %1").arg(info.serverVersion);
                if (!info.serverCipher.isEmpty())
                    details << QStringLiteral("Cipher=%1").arg(info.serverCipher);
                if (!info.serverAlpn.isEmpty())
                    details << QStringLiteral("ALPN=%1").arg(info.serverAlpn);
            }
        } else if (type == 23) {
            kind = QStringLiteral("Application Data（密文）");
        } else if (type == 24) {
            kind = QStringLiteral("Heartbeat");
        } else {
            kind = QStringLiteral("Record %1").arg(type);
        }

        TlsOutlineRecord r;
        r.order = orderAtByteOffset(s, fromClient, off);
        r.fromClient = fromClient;
        r.text = QStringLiteral("[%1] %2 %3  %4 字节")
                     .arg(dir, tlsVersionName(quint16(ver)), kind)
                     .arg(len);
        if (!details.isEmpty())
            r.text += QStringLiteral(" · ") + details.join(QStringLiteral(" · "));
        out.append(r);
        off += 5 + len;
    }
    return out;
}

QString displayText(const QByteArray &payload)
{
    const QString decoded = QString::fromUtf8(payload);
    QString out;
    if (!decoded.contains(QChar(QChar::ReplacementCharacter))) {
        out.reserve(decoded.size());
        for (const QChar ch : decoded) {
            const ushort u = ch.unicode();
            if (u == '\r' || u == '\n' || u == '\t' || (u >= 0x20 && u != 0x7f))
                out += ch;
            else
                out += QChar('.');
        }
        return out;
    }
    out.reserve(payload.size());
    for (const char c : payload) {
        const unsigned char b = static_cast<unsigned char>(c);
        if ((b >= 0x20 && b < 0x7f) || b == '\r' || b == '\n' || b == '\t')
            out += QChar(b);
        else
            out += QChar('.');
    }
    return out;
}

QString hexChunk(const QByteArray &data, qint64 startOffset)
{
    QString out;
    out.reserve((data.size() / 16 + 1) * 82);
    for (int off = 0; off < data.size(); off += 16) {
        out += QStringLiteral("%1  ").arg(startOffset + off, 4, 16, QChar('0'));
        const int row = qMin(16, int(data.size()) - off);
        for (int i = 0; i < 16; ++i) {
            if (i < row)
                out += QStringLiteral("%1 ").arg(u8(data, off + i), 2, 16, QChar('0'));
            else
                out += QStringLiteral("   ");
            if (i == 7)
                out += QLatin1Char(' ');
        }
        out += QStringLiteral(" |");
        for (int i = 0; i < row; ++i) {
            const int c = u8(data, off + i);
            out += (c >= 32 && c < 127) ? QChar(c) : QChar('.');
        }
        out += QStringLiteral("|\n");
    }
    return out;
}

} // namespace

namespace follow {

Stream buildStream(const QVector<PacketRecord> &records, const PacketRecord &selected)
{
    Stream s;
    const QString transport = selected.transport.isEmpty() ? selected.proto : selected.transport;
    s.transport = transport;
    s.protocol = transport;
    if ((transport != QLatin1String("TCP") && transport != QLatin1String("UDP"))
        || selected.srcIp.isEmpty() || selected.dstIp.isEmpty()) {
        return s;
    }
    s.tcpReassembled = (transport == QLatin1String("TCP"));

    struct Entry {
        int order = 0;
        L4Info l4;
        bool fromClient = false;
        const PacketRecord *rec = nullptr;
    };
    QVector<Entry> entries;
    QHash<QString, int> protoCounts;
    int order = 0;
    for (const PacketRecord &r : records) {
        const QString rt = r.transport.isEmpty() ? r.proto : r.transport;
        if (rt != transport || !sameConversation(selected, r))
            continue;
        L4Info l4;
        extractL4(r.raw, r.linkType, l4);
        Entry e;
        e.order = order++;
        e.l4 = l4;
        e.rec = &r;
        entries.append(e);
        const QString rp = r.proto;
        if (!rp.isEmpty() && rp != QLatin1String("TCP") && rp != QLatin1String("UDP"))
            protoCounts[rp]++;
    }
    s.packetCount = entries.size();
    if (entries.isEmpty())
        return s;

    // Determine which endpoint initiated the conversation.
    bool haveOrientation = false;
    if (transport == QLatin1String("TCP")) {
        for (const Entry &e : entries) {
            if (!e.l4.ok || !e.l4.isTcp || !e.l4.syn)
                continue;
            if (!e.l4.ack) {
                s.clientIp = e.rec->srcIp;
                s.clientPort = e.rec->srcPort;
                s.serverIp = e.rec->dstIp;
                s.serverPort = e.rec->dstPort;
            } else {
                s.clientIp = e.rec->dstIp;
                s.clientPort = e.rec->dstPort;
                s.serverIp = e.rec->srcIp;
                s.serverPort = e.rec->srcPort;
            }
            haveOrientation = true;
            break;
        }
    }
    if (!haveOrientation) {
        for (const Entry &e : entries) {
            if (e.l4.ok && !e.l4.payload.isEmpty()) {
                s.clientIp = e.rec->srcIp;
                s.clientPort = e.rec->srcPort;
                s.serverIp = e.rec->dstIp;
                s.serverPort = e.rec->dstPort;
                haveOrientation = true;
                break;
            }
        }
    }
    if (!haveOrientation) {
        s.clientIp = entries.first().rec->srcIp;
        s.clientPort = entries.first().rec->srcPort;
        s.serverIp = entries.first().rec->dstIp;
        s.serverPort = entries.first().rec->dstPort;
    }
    for (Entry &e : entries) {
        e.fromClient = (e.rec->srcIp == s.clientIp && e.rec->srcPort == s.clientPort
                        && e.rec->dstIp == s.serverIp && e.rec->dstPort == s.serverPort);
    }

    if (transport == QLatin1String("UDP")) {
        for (const Entry &e : entries) {
            if (!e.l4.ok || e.l4.payload.isEmpty())
                continue;
            Segment seg;
            seg.order = e.order;
            seg.packetIndex = e.rec->index;
            seg.timestamp = e.rec->timestamp;
            seg.fromClient = e.fromClient;
            seg.payload = e.l4.payload;
            s.segments.append(seg);
            if (e.fromClient) {
                s.clientData += seg.payload;
                s.clientBytes += seg.payload.size();
            } else {
                s.serverData += seg.payload;
                s.serverBytes += seg.payload.size();
            }
        }
    } else {
        struct Chunk {
            int order = 0;
            quint64 packetIndex = 0;
            QDateTime timestamp;
            quint32 seq = 0;
            QByteArray data;
        };
        QVector<Chunk> dirs[2];
        for (const Entry &e : entries) {
            if (!e.l4.ok || e.l4.payload.isEmpty())
                continue;
            Chunk c;
            c.order = e.order;
            c.packetIndex = e.rec->index;
            c.timestamp = e.rec->timestamp;
            c.seq = e.l4.seq;
            c.data = e.l4.payload;
            dirs[e.fromClient ? 0 : 1].append(c);
        }

        QVector<Segment> perDir[2];
        for (int d = 0; d < 2; ++d) {
            const QVector<Chunk> &captureOrder = dirs[d];
            if (captureOrder.isEmpty())
                continue;
            QVector<Chunk> chunks = captureOrder;
            const quint32 base = chunks.first().seq;
            std::stable_sort(chunks.begin(), chunks.end(),
                             [base](const Chunk &a, const Chunk &b) {
                                 const qint32 da = qint32(a.seq - base);
                                 const qint32 db = qint32(b.seq - base);
                                 return da < db;
                             });

            // Overlapping segments should carry identical retransmitted bytes.
            // If they conflict, sequence numbers may be synthetic or reset (new
            // connection on the same 5-tuple); keep capture order rather than
            // dropping valid application messages.
            struct Placed {
                qint64 start = 0;
                qint64 end = 0;
                const QByteArray *data = nullptr;
            };
            QVector<Placed> active;
            bool conflict = false;
            for (const Chunk &c : chunks) {
                const qint64 start = qint64(qint32(c.seq - base));
                const qint64 end = start + c.data.size();
                for (int i = active.size() - 1; i >= 0; --i) {
                    if (active.at(i).end <= start)
                        active.remove(i);
                }
                for (const Placed &p : active) {
                    const qint64 ovStart = qMax(start, p.start);
                    const qint64 ovEnd = qMin(end, p.end);
                    for (qint64 k = ovStart; k < ovEnd; ++k) {
                        if (c.data.at(int(k - start)) != p.data->at(int(k - p.start))) {
                            conflict = true;
                            break;
                        }
                    }
                    if (conflict)
                        break;
                }
                if (conflict)
                    break;
                for (int i = active.size() - 1; i >= 0; --i) {
                    if (active.at(i).start >= start && active.at(i).end <= end)
                        active.remove(i);
                }
                active.append(Placed{start, end, &c.data});
            }

            qint64 dup = 0;
            qint64 gap = 0;
            QByteArray data;
            QVector<Segment> segs;
            if (!conflict) {
                bool haveCursor = false;
                qint64 cursor = 0;
                for (const Chunk &c : chunks) {
                    const qint64 start = qint64(qint32(c.seq - base));
                    const qint64 end = start + c.data.size();
                    if (haveCursor && end <= cursor) {
                        dup += c.data.size();
                        continue;
                    }
                    QByteArray piece = c.data;
                    if (haveCursor && start < cursor) {
                        const qint64 skip = cursor - start;
                        dup += skip;
                        piece = piece.mid(int(skip));
                    } else if (haveCursor && start > cursor) {
                        gap += start - cursor;
                    }
                    cursor = end;
                    haveCursor = true;
                    if (piece.isEmpty())
                        continue;

                    Segment seg;
                    seg.order = c.order;
                    seg.packetIndex = c.packetIndex;
                    seg.timestamp = c.timestamp;
                    seg.fromClient = (d == 0);
                    seg.payload = piece;
                    segs.append(seg);
                    data += piece;
                }
            } else {
                s.tcpOrderByCapture = true;
                QSet<QByteArray> seen;
                for (const Chunk &c : captureOrder) {
                    QByteArray key;
                    key.reserve(c.data.size() + 4);
                    key += char((c.seq >> 24) & 0xff);
                    key += char((c.seq >> 16) & 0xff);
                    key += char((c.seq >> 8) & 0xff);
                    key += char(c.seq & 0xff);
                    key += c.data;
                    if (seen.contains(key)) {
                        dup += c.data.size();
                        continue;
                    }
                    seen.insert(key);

                    Segment seg;
                    seg.order = c.order;
                    seg.packetIndex = c.packetIndex;
                    seg.timestamp = c.timestamp;
                    seg.fromClient = (d == 0);
                    seg.payload = c.data;
                    segs.append(seg);
                    data += c.data;
                }
            }

            s.duplicateBytes += dup;
            s.gapBytes += gap;
            if (d == 0) {
                s.clientData += data;
                s.clientBytes += data.size();
            } else {
                s.serverData += data;
                s.serverBytes += data.size();
            }
            perDir[d] = segs;
        }
        s.segments = perDir[0] + perDir[1];
        std::stable_sort(s.segments.begin(), s.segments.end(),
                         [](const Segment &a, const Segment &b) { return a.order < b.order; });
    }

    QString detected;
    static const char *const prio[] = {"HTTP", "RTSP", "SIP", "ONVIF", "DLNA", "SNMP", "RTP", "RTCP"};
    for (const char *p : prio) {
        if (protoCounts.value(QString::fromLatin1(p)) > 0) {
            detected = QString::fromLatin1(p);
            break;
        }
    }
    if (detected.isEmpty()) {
        if (protoCounts.value(QStringLiteral("HTTPS")) > 0)
            detected = QStringLiteral("HTTPS (TLS)");
        else if (protoCounts.value(QStringLiteral("TLS")) > 0)
            detected = QStringLiteral("TLS");
    }

    if (detected.isEmpty() || detected == QLatin1String("TCP") || detected == QLatin1String("UDP")) {
        if (looksLikeTlsData(s.clientData) || looksLikeTlsData(s.serverData)) {
            detected = (isHttpsPort(s.clientPort) || isHttpsPort(s.serverPort))
                           ? QStringLiteral("HTTPS (TLS)")
                           : QStringLiteral("TLS");
        } else {
            const QByteArray &first = s.clientData.isEmpty() ? s.serverData : s.clientData;
            if (looksLikeHttpText(first))
                detected = QStringLiteral("HTTP");
        }
    }
    if (detected.isEmpty())
        detected = transport;
    s.protocol = detected;
    if (isTlsProtocol(s.protocol))
        s.tlsSummary = buildTlsSummary(s);
    return s;
}

QVector<RenderBlock> renderBlocks(const Stream &s, int direction, bool hex)
{
    QVector<RenderBlock> blocks;

    if (!hex && isTlsProtocol(s.protocol)) {
        TlsHelloInfo info;
        parseTlsHelloMessages(s.clientData, true, info);
        parseTlsHelloMessages(s.serverData, false, info);
        QVector<TlsOutlineRecord> lines = tlsOutline(s, true, info) + tlsOutline(s, false, info);
        std::stable_sort(lines.begin(), lines.end(),
                         [](const TlsOutlineRecord &a, const TlsOutlineRecord &b) {
                             return a.order < b.order;
                         });
        for (const TlsOutlineRecord &line : lines) {
            if ((direction == 1 && !line.fromClient) || (direction == 2 && line.fromClient))
                continue;
            RenderBlock b;
            b.fromClient = line.fromClient;
            b.text = line.text + QLatin1Char('\n');
            blocks.append(b);
        }
        if (blocks.isEmpty()) {
            RenderBlock n;
            n.notice = true;
            n.text = QStringLiteral("该方向上没有可显示的 TLS 记录。\n");
            blocks.append(n);
        }
        return blocks;
    }

    const qint64 byteLimit = hex ? (4LL * 1024 * 1024) : (16LL * 1024 * 1024);
    qint64 shown = 0;
    bool truncated = false;
    qint64 offsets[2] = {0, 0};

    for (const Segment &seg : s.segments) {
        if ((direction == 1 && !seg.fromClient) || (direction == 2 && seg.fromClient))
            continue;
        if (seg.payload.isEmpty())
            continue;
        if (shown >= byteLimit) {
            truncated = true;
            break;
        }
        QByteArray payload = seg.payload;
        if (shown + payload.size() > byteLimit) {
            payload.truncate(int(byteLimit - shown));
            truncated = true;
        }
        shown += payload.size();

        RenderBlock b;
        b.fromClient = seg.fromClient;
        if (hex) {
            const int slot = seg.fromClient ? 0 : 1;
            b.text = hexChunk(payload, offsets[slot]);
            offsets[slot] += payload.size();
        } else {
            b.text = displayText(payload);
        }
        blocks.append(b);
        if (truncated)
            break;
    }

    if (truncated) {
        RenderBlock n;
        n.notice = true;
        n.text = QStringLiteral("\n··· 内容超过显示上限（%1 MB），仅显示前 %2 MB ···\n")
                     .arg(hex ? 4 : 16)
                     .arg(hex ? 4 : 16);
        blocks.append(n);
    } else if (blocks.isEmpty()) {
        RenderBlock n;
        n.notice = true;
        n.text = QStringLiteral("该方向上没有应用层负载。\n");
        blocks.append(n);
    }
    return blocks;
}

QString render(const Stream &s, int direction, bool hex)
{
    QString out;
    const QVector<RenderBlock> blocks = renderBlocks(s, direction, hex);
    for (const RenderBlock &b : blocks)
        out += b.text;
    return out;
}

QString endpointLabel(const QString &ip, quint16 port)
{
    if (ip.isEmpty() && port == 0)
        return QStringLiteral("-");
    const QString host = ip.contains(QLatin1Char(':'))
                             ? QLatin1Char('[') + ip + QLatin1Char(']')
                             : ip;
    if (port == 0)
        return host;
    return QStringLiteral("%1:%2").arg(host).arg(port);
}

QString protocolTitle(const Stream &s)
{
    const QString proto = s.protocol.isEmpty() ? s.transport : s.protocol;
    if (proto.startsWith(QLatin1String("HTTPS")) || proto == QLatin1String("TLS"))
        return proto;
    return QStringLiteral("%1 (%2)").arg(proto, s.transport);
}

} // namespace follow
