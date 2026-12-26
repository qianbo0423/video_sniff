#include "protocols.h"

#include <QStringList>

namespace proto {

namespace {

inline int u8(const QByteArray &b, int off)
{
    return static_cast<unsigned char>(b.at(off));
}

inline int u16(const QByteArray &b, int off)
{
    return (u8(b, off) << 8) | u8(b, off + 1);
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

QString cipherSuiteName(quint16 c)
{
    switch (c) {
    case 0x1301: return QStringLiteral("TLS_AES_128_GCM_SHA256 (0x1301)");
    case 0x1302: return QStringLiteral("TLS_AES_256_GCM_SHA384 (0x1302)");
    case 0x1303: return QStringLiteral("TLS_CHACHA20_POLY1305_SHA256 (0x1303)");
    case 0x1304: return QStringLiteral("TLS_AES_128_CCM_SHA256 (0x1304)");
    case 0x1305: return QStringLiteral("TLS_AES_128_CCM_8_SHA256 (0x1305)");
    case 0xC02B: return QStringLiteral("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B)");
    case 0xC02C: return QStringLiteral("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xC02C)");
    case 0xC02F: return QStringLiteral("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F)");
    case 0xC030: return QStringLiteral("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xC030)");
    case 0xCCA8: return QStringLiteral("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCA8)");
    case 0xCCA9: return QStringLiteral("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCA9)");
    case 0x009C: return QStringLiteral("TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009C)");
    case 0x009D: return QStringLiteral("TLS_RSA_WITH_AES_256_GCM_SHA384 (0x009D)");
    case 0x002F: return QStringLiteral("TLS_RSA_WITH_AES_128_CBC_SHA (0x002F)");
    case 0x0035: return QStringLiteral("TLS_RSA_WITH_AES_256_CBC_SHA (0x0035)");
    default: return QStringLiteral("0x%1").arg(c, 4, 16, QChar('0'));
    }
}

QString handshakeName(int t)
{
    switch (t) {
    case 0: return QStringLiteral("HelloRequest");
    case 1: return QStringLiteral("ClientHello");
    case 2: return QStringLiteral("ServerHello");
    case 4: return QStringLiteral("NewSessionTicket");
    case 5: return QStringLiteral("EndOfEarlyData");
    case 8: return QStringLiteral("EncryptedExtensions");
    case 11: return QStringLiteral("Certificate");
    case 12: return QStringLiteral("ServerKeyExchange");
    case 13: return QStringLiteral("CertificateRequest");
    case 14: return QStringLiteral("ServerHelloDone");
    case 15: return QStringLiteral("CertificateVerify");
    case 16: return QStringLiteral("ClientKeyExchange");
    case 20: return QStringLiteral("Finished");
    case 24: return QStringLiteral("KeyUpdate");
    default: return QStringLiteral("Handshake(%1)").arg(t);
    }
}

QString alertLevelName(int v)
{
    switch (v) {
    case 1: return QStringLiteral("Warning");
    case 2: return QStringLiteral("Fatal");
    default: return QStringLiteral("Level %1").arg(v);
    }
}

QString alertDescName(int v)
{
    switch (v) {
    case 0: return QStringLiteral("close_notify");
    case 10: return QStringLiteral("unexpected_message");
    case 20: return QStringLiteral("bad_record_mac");
    case 21: return QStringLiteral("decryption_failed");
    case 22: return QStringLiteral("record_overflow");
    case 40: return QStringLiteral("handshake_failure");
    case 42: return QStringLiteral("bad_certificate");
    case 43: return QStringLiteral("unsupported_certificate");
    case 44: return QStringLiteral("certificate_revoked");
    case 45: return QStringLiteral("certificate_expired");
    case 47: return QStringLiteral("illegal_parameter");
    case 48: return QStringLiteral("unknown_ca");
    case 49: return QStringLiteral("access_denied");
    case 50: return QStringLiteral("decode_error");
    case 51: return QStringLiteral("decrypt_error");
    case 70: return QStringLiteral("protocol_version");
    case 71: return QStringLiteral("insufficient_security");
    case 80: return QStringLiteral("internal_error");
    case 86: return QStringLiteral("inappropriate_fallback");
    case 90: return QStringLiteral("user_canceled");
    case 109: return QStringLiteral("missing_extension");
    case 110: return QStringLiteral("unsupported_extension");
    case 112: return QStringLiteral("unrecognized_name");
    case 116: return QStringLiteral("certificate_required");
    case 120: return QStringLiteral("no_application_protocol");
    default: return QStringLiteral("Alert %1").arg(v);
    }
}

QString contentTypeName(int t)
{
    switch (t) {
    case 20: return QStringLiteral("ChangeCipherSpec");
    case 21: return QStringLiteral("Alert");
    case 22: return QStringLiteral("Handshake");
    case 23: return QStringLiteral("Application Data");
    case 24: return QStringLiteral("Heartbeat");
    default: return QStringLiteral("Record %1").arg(t);
    }
}

struct HelloInfo {
    bool haveClientHello = false;
    bool haveServerHello = false;
    QString sni;
    QStringList clientAlpn;
    QString clientVersion;
    QStringList clientVersions;
    int clientCipherCount = 0;
    QString serverVersion;
    QString serverCipher;
    QString serverAlpn;
};

void parseSniExtension(const QByteArray &ed, HelloInfo &info)
{
    if (info.sni.isEmpty() && ed.size() >= 5) {
        int q = 2;
        const int listEnd = qMin(int(ed.size()), 2 + u16(ed, 0));
        while (q + 3 <= listEnd) {
            const int nameType = u8(ed, q);
            const int nl = u16(ed, q + 1);
            q += 3;
            if (q + nl > listEnd)
                break;
            if (nameType == 0 && nl > 0 && info.sni.isEmpty())
                info.sni = QString::fromUtf8(ed.constData() + q, nl);
            q += nl;
        }
    }
}

void parseAlpnExtension(const QByteArray &ed, QStringList &out)
{
    if (ed.size() >= 2) {
        int q = 2;
        const int listEnd = qMin(int(ed.size()), 2 + u16(ed, 0));
        while (q < listEnd) {
            const int pl = u8(ed, q);
            ++q;
            if (pl <= 0 || q + pl > listEnd)
                break;
            const QString name = QString::fromLatin1(ed.constData() + q, pl);
            if (!name.isEmpty() && !out.contains(name))
                out.append(name);
            q += pl;
        }
    }
}

void parseClientHelloBody(const QByteArray &b, HelloInfo &info)
{
    if (info.haveClientHello || b.size() < 38)
        return;
    const quint16 legacy = quint16(u16(b, 0));
    int p = 2 + 32;
    const int sidLen = u8(b, p);
    p += 1 + sidLen;
    if (p + 2 > b.size())
        return;
    const int csLen = u16(b, p);
    info.clientCipherCount = csLen / 2;
    p += 2 + csLen;
    if (p >= b.size())
        return;
    const int compLen = u8(b, p);
    p += 1 + compLen;

    quint16 bestVersion = legacy;
    if (p + 2 <= b.size()) {
        const int extTotal = u16(b, p);
        p += 2;
        const int extEnd = qMin(int(b.size()), p + extTotal);
        while (p + 4 <= extEnd) {
            const int et = u16(b, p);
            const int el = u16(b, p + 2);
            p += 4;
            if (p + el > extEnd)
                break;
            const QByteArray ed = b.mid(p, el);
            if (et == 0) { // server_name
                parseSniExtension(ed, info);
            } else if (et == 16) { // application_layer_protocol_negotiation
                parseAlpnExtension(ed, info.clientAlpn);
            } else if (et == 43 && ed.size() >= 3) { // supported_versions
                const int count = qMin(int(ed.size()) - 1, u8(ed, 0));
                for (int q = 1; q + 1 <= count; q += 2) {
                    const quint16 v = quint16(u16(ed, q));
                    if (v >= 0x0300 && v <= 0x0304) {
                        const QString name = tlsVersionName(v);
                        if (!info.clientVersions.contains(name))
                            info.clientVersions.append(name);
                        if (v > bestVersion)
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

void parseServerHelloBody(const QByteArray &b, HelloInfo &info)
{
    if (info.haveServerHello || b.size() < 38)
        return;
    quint16 selected = quint16(u16(b, 0));
    int p = 2 + 32;
    const int sidLen = u8(b, p);
    p += 1 + sidLen;
    if (p + 3 > b.size())
        return;
    const quint16 cipher = quint16(u16(b, p));
    p += 2;
    ++p; // compression_method
    if (p + 2 <= b.size()) {
        const int extTotal = u16(b, p);
        p += 2;
        const int extEnd = qMin(int(b.size()), p + extTotal);
        while (p + 4 <= extEnd) {
            const int et = u16(b, p);
            const int el = u16(b, p + 2);
            p += 4;
            if (p + el > extEnd)
                break;
            const QByteArray ed = b.mid(p, el);
            if (et == 43 && ed.size() >= 2) {
                selected = quint16(u16(ed, 0));
            } else if (et == 16) {
                QStringList alpns;
                parseAlpnExtension(ed, alpns);
                if (!alpns.isEmpty())
                    info.serverAlpn = alpns.first();
            }
            p += el;
        }
    }
    info.haveServerHello = true;
    info.serverVersion = tlsVersionName(selected);
    info.serverCipher = cipherSuiteName(cipher);
}

bool recordHeaderFields(const QByteArray &d, int *typeOut, int *verOut, int *lenOut)
{
    if (d.size() < 5)
        return false;
    const int type = u8(d, 0);
    if (type < 20 || type > 24)
        return false;
    const int ver = u16(d, 1);
    if ((ver >> 8) != 3 || (ver & 0xff) > 4)
        return false;
    const int len = u16(d, 3);
    if (len < 0 || len > 18432)
        return false;
    if (typeOut) *typeOut = type;
    if (verOut) *verOut = ver;
    if (lenOut) *lenOut = len;
    return true;
}

QString clientHelloInfo(const HelloInfo &info)
{
    QStringList parts;
    if (!info.clientVersion.isEmpty())
        parts << info.clientVersion;
    if (!info.sni.isEmpty())
        parts << QStringLiteral("SNI=%1").arg(info.sni);
    if (!info.clientAlpn.isEmpty())
        parts << QStringLiteral("ALPN=%1").arg(info.clientAlpn.join(QStringLiteral(", ")));
    if (parts.isEmpty())
        return QStringLiteral("ClientHello");
    return QStringLiteral("ClientHello · ") + parts.join(QStringLiteral(" · "));
}

QString serverHelloInfo(const HelloInfo &info)
{
    QStringList parts;
    if (!info.serverVersion.isEmpty())
        parts << info.serverVersion;
    if (!info.serverCipher.isEmpty())
        parts << info.serverCipher;
    if (!info.serverAlpn.isEmpty())
        parts << QStringLiteral("ALPN=%1").arg(info.serverAlpn);
    if (parts.isEmpty())
        return QStringLiteral("ServerHello");
    return QStringLiteral("ServerHello · ") + parts.join(QStringLiteral(" · "));
}

} // namespace

bool isHttpsPort(quint16 port)
{
    return port == 443 || port == 8443 || port == 9443;
}

bool looksLikeTlsData(const QByteArray &d)
{
    int type = 0, ver = 0, len = 0;
    if (!recordHeaderFields(d, &type, &ver, &len))
        return false;
    if (type == 22) {
        if (d.size() < 9)
            return false;
        const int hs = u8(d, 5);
        if (!(hs == 1 || hs == 2 || hs == 11 || hs == 12 || hs == 13 || hs == 14
              || hs == 15 || hs == 16 || hs == 20))
            return false;
        const int hlen = (u8(d, 6) << 16) | (u8(d, 7) << 8) | u8(d, 8);
        if (hlen < 0 || hlen > (1 << 20))
            return false;
        if (d.size() >= 5 + len && hlen > len - 4)
            return false;
        if ((hs == 1 || hs == 2) && d.size() >= 11) {
            const int legacy = u16(d, 9);
            if (legacy < 0x0300 || legacy > 0x0304)
                return false;
        }
    }
    return true;
}

bool looksLikeTlsHandshake(const QByteArray &d)
{
    int type = 0, ver = 0, len = 0;
    if (!recordHeaderFields(d, &type, &ver, &len) || type != 22)
        return false;
    return looksLikeTlsData(d);
}

void parseTls(const QByteArray &raw, quint16 sport, quint16 dport, bool continuation,
              PacketRecord &rec, PktCount &stats)
{
    const int n = raw.size();
    HelloInfo info;
    QStringList lines;
    QByteArray hsAccum;
    QString mainInfo;
    int recordCount = 0;
    int appDataBytes = 0;
    int appDataRecords = 0;
    int otherRecords = 0;
    QString lastOtherInfo;
    bool sawHelloInfo = false;

    int off = 0;
    while (off + 5 <= n) {
        int type = 0, ver = 0, len = 0;
        if (!recordHeaderFields(raw.mid(off, qMin(5, n - off)), &type, &ver, &len)) {
            // The payload may begin in the middle of a TLS record after TCP
            // segmentation. Record header detection cannot continue.
            break;
        }
        const bool complete = (off + 5 + len <= n);
        const int avail = complete ? len : n - off - 5;
        ++recordCount;
        lines << QStringLiteral("记录 #%1: %2 · %3 · %4 字节%5")
                     .arg(recordCount)
                     .arg(contentTypeName(type), tlsVersionName(quint16(ver)))
                     .arg(len)
                     .arg(complete ? QString()
                                   : QStringLiteral("（仅捕获 %1 字节）").arg(avail));

        if (!complete) {
            hsAccum.clear();
            if (type == 23)
                lastOtherInfo = QStringLiteral("TLS 加密数据（分段） · 声明 %1 字节").arg(len);
            else if (type == 22)
                lastOtherInfo = QStringLiteral("TLS Handshake（分段） · 声明 %1 字节").arg(len);
            else
                lastOtherInfo = QStringLiteral("TLS %1（分段） · 声明 %2 字节")
                                    .arg(contentTypeName(type)).arg(len);
            break;
        }

        if (type == 22) {
            hsAccum.append(raw.constData() + off + 5, len);
            int p = 0;
            while (p + 4 <= hsAccum.size()) {
                const int htype = static_cast<unsigned char>(hsAccum.at(p));
                const int hlen = (static_cast<unsigned char>(hsAccum.at(p + 1)) << 16)
                                 | (static_cast<unsigned char>(hsAccum.at(p + 2)) << 8)
                                 | static_cast<unsigned char>(hsAccum.at(p + 3));
                if (hlen < 0 || p + 4 + hlen > hsAccum.size())
                    break;
                const QByteArray hbody = hsAccum.mid(p + 4, hlen);
                if (htype == 1) {
                    parseClientHelloBody(hbody, info);
                    lines << QStringLiteral("  ClientHello: %1 · %2 字节")
                                 .arg(info.clientVersion.isEmpty() ? QStringLiteral("TLS")
                                                                   : info.clientVersion)
                                 .arg(hlen);
                    if (!info.clientVersions.isEmpty())
                        lines << QStringLiteral("    支持版本: %1")
                                     .arg(info.clientVersions.join(QStringLiteral(", ")));
                    if (!info.sni.isEmpty())
                        lines << QStringLiteral("    SNI: %1").arg(info.sni);
                    if (!info.clientAlpn.isEmpty())
                        lines << QStringLiteral("    ALPN: %1")
                                     .arg(info.clientAlpn.join(QStringLiteral(", ")));
                    if (info.clientCipherCount > 0)
                        lines << QStringLiteral("    密码套件数量: %1").arg(info.clientCipherCount);
                    mainInfo = clientHelloInfo(info);
                    sawHelloInfo = true;
                } else if (htype == 2) {
                    parseServerHelloBody(hbody, info);
                    lines << QStringLiteral("  ServerHello: %1 · %2 字节")
                                 .arg(info.serverVersion.isEmpty() ? QStringLiteral("TLS")
                                                                   : info.serverVersion)
                                 .arg(hlen);
                    if (!info.serverCipher.isEmpty())
                        lines << QStringLiteral("    Cipher: %1").arg(info.serverCipher);
                    if (!info.serverAlpn.isEmpty())
                        lines << QStringLiteral("    ALPN: %1").arg(info.serverAlpn);
                    mainInfo = serverHelloInfo(info);
                    sawHelloInfo = true;
                } else {
                    lines << QStringLiteral("  %1 · %2 字节").arg(handshakeName(htype)).arg(hlen);
                    if (!sawHelloInfo && mainInfo.isEmpty())
                        mainInfo = QStringLiteral("%1 · %2 字节")
                                       .arg(handshakeName(htype)).arg(hlen);
                }
                p += 4 + hlen;
            }
            if (p > 0)
                hsAccum.remove(0, p);
            if (hsAccum.size() > (1 << 20))
                hsAccum.clear();
        } else {
            hsAccum.clear();
            if (type == 20) {
                lastOtherInfo = QStringLiteral("ChangeCipherSpec");
            } else if (type == 21) {
                if (len >= 2) {
                    const int level = static_cast<unsigned char>(raw.at(off + 5));
                    const int desc = static_cast<unsigned char>(raw.at(off + 6));
                    lines << QStringLiteral("  Alert: %1 - %2")
                                 .arg(alertLevelName(level), alertDescName(desc));
                    lastOtherInfo = QStringLiteral("TLS Alert · %1 - %2")
                                        .arg(alertLevelName(level), alertDescName(desc));
                } else {
                    lastOtherInfo = QStringLiteral("TLS Alert");
                }
            } else if (type == 23) {
                appDataBytes += len;
                ++appDataRecords;
                lines << QStringLiteral("  Application Data（加密，未配置密钥无法解密）");
                lastOtherInfo = QStringLiteral("TLS Application Data（密文） · %1 字节").arg(len);
            } else if (type == 24) {
                lastOtherInfo = QStringLiteral("TLS Heartbeat");
            }
            ++otherRecords;
        }
        off += 5 + len;
    }

    if (recordCount == 0) {
        lines << (continuation
                      ? QStringLiteral("TLS 记录续传：%1 字节（从记录中间开始，内容为密文或握手片段）").arg(n)
                      : QStringLiteral("无法解析为完整 TLS 记录（%1 字节）").arg(n));
        mainInfo = continuation
            ? QStringLiteral("TLS 加密记录续传 · %1 字节").arg(n)
            : QStringLiteral("TLS 负载 · %1 字节").arg(n);
    } else if (off > 0 && off < n) {
        lines << QStringLiteral("尾部 %1 字节不构成完整 TLS 记录头").arg(n - off);
    }

    bool https = isHttpsPort(sport) || isHttpsPort(dport);
    auto hasHttpAlpn = [](const QStringList &alpns) {
        for (const QString &a : alpns) {
            if (a.compare(QLatin1String("h2"), Qt::CaseInsensitive) == 0
                || a.compare(QLatin1String("http/1.1"), Qt::CaseInsensitive) == 0
                || a.compare(QLatin1String("http/1.0"), Qt::CaseInsensitive) == 0)
                return true;
        }
        return false;
    };
    if (hasHttpAlpn(info.clientAlpn) || hasHttpAlpn(QStringList{info.serverAlpn}))
        https = true;

    rec.proto = https ? QStringLiteral("HTTPS") : QStringLiteral("TLS");
    if (https)
        ++stats.n_https;

    QString summary = mainInfo;
    const bool helloSummary = summary.startsWith(QLatin1String("ClientHello"))
                              || summary.startsWith(QLatin1String("ServerHello"));
    if (appDataRecords > 0 && !helloSummary) {
        if (appDataRecords == 1)
            summary = QStringLiteral("TLS Application Data（密文） · %1 字节").arg(appDataBytes);
        else
            summary = QStringLiteral("TLS 加密数据 · %1 字节 / %2 条记录")
                          .arg(appDataBytes).arg(appDataRecords);
    }
    if (summary.isEmpty())
        summary = lastOtherInfo;
    if (summary.isEmpty())
        summary = QStringLiteral("TLS 记录 %1 条 · %2 字节").arg(recordCount).arg(n);
    rec.info = truncateForInfo(summary, 160);

    DetailGroup group{"TLS", lines};
    if (!info.clientAlpn.isEmpty())
        group.lines << QStringLiteral("客户端 ALPN: %1").arg(info.clientAlpn.join(QStringLiteral(", ")));
    if (!info.sni.isEmpty())
        group.lines << QStringLiteral("SNI: %1").arg(info.sni);
    if (!info.serverCipher.isEmpty())
        group.lines << QStringLiteral("协商密码套件: %1").arg(info.serverCipher);
    if (otherRecords > 0)
        group.lines << QStringLiteral("提示: TLS 应用数据已加密，未配置会话密钥时仅显示握手信息与记录摘要");
    rec.details.append(group);
}

} // namespace proto
