#include "services/protocolcatalog.h"
#include "protocols.h"

namespace proto {

namespace {

bool firstLineStartsWithAny(const QByteArray &first, const char *const *methods, int n,
                            const char *mustContain)
{
    for (int i = 0; i < n; ++i) {
        const QByteArray tok(methods[i]);
        if (first.startsWith(tok) && first.size() > tok.size() && first.at(tok.size()) == ' '
            && first.contains(mustContain))
            return true;
    }
    return false;
}

QByteArray trimmedFirstLine(const QByteArray &raw)
{
    QByteArray first = raw.left(600);
    const int eol = first.indexOf('\n');
    if (eol >= 0)
        first.truncate(eol);
    return first.trimmed();
}

QString mediaDisplayName(const QString &media)
{
    if (media == QLatin1String("audio")) return QStringLiteral("audio（音频）");
    if (media == QLatin1String("video")) return QStringLiteral("video（视频）");
    if (media == QLatin1String("application")) return QStringLiteral("application（数据）");
    if (media == QLatin1String("text")) return QStringLiteral("text（文本）");
    if (media == QLatin1String("message")) return QStringLiteral("message（消息）");
    return media;
}

void appendHeaders(DetailGroup &g, const TextMessage &msg, const QStringList &names)
{
    for (const QString &name : names) {
        const QStringList vals = headerValues(msg, name);
        for (const QString &v : vals) {
            if (!v.isEmpty())
                g.lines << QStringLiteral("%1: %2").arg(name, v);
        }
    }
}

bool sdpBodyPresent(const TextMessage &msg)
{
    if (msg.body.trimmed().isEmpty())
        return false;
    const QString ct = headerValue(msg, QStringLiteral("Content-Type"));
    return ct.contains(QStringLiteral("sdp"), Qt::CaseInsensitive)
           || looksLikeSdp(msg.body.toUtf8());
}

QString httpStartLineStatus(const QString &startLine, QString *codeOut = nullptr)
{
    // "HTTP/1.1 401 Unauthorized" -> "401 Unauthorized"
    const int sp = startLine.indexOf(' ');
    if (sp < 0)
        return startLine;
    const QString rest = startLine.mid(sp + 1).trimmed();
    if (codeOut) {
        const int sp2 = rest.indexOf(' ');
        *codeOut = sp2 > 0 ? rest.left(sp2) : rest;
    }
    return rest;
}

} // namespace

bool looksLikeSdp(const QByteArray &raw)
{
    const QByteArray t = raw.left(32).trimmed();
    return t.startsWith("v=0");
}

bool looksLikeTlsRecord(const unsigned char *d, int len)
{
    return d && len >= 5 && d[0] == 0x16 && d[1] == 0x03 && d[2] <= 0x04;
}

bool looksLikeSip(const QByteArray &raw, quint16 sport, quint16 dport)
{
    if (raw.size() < 10)
        return false;
    const QByteArray first = trimmedFirstLine(raw);
    if (first.startsWith("SIP/2.0"))
        return true;

    static const char *const kMethods[] = {
        "INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "SUBSCRIBE",
        "NOTIFY", "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE"
    };
    if (firstLineStartsWithAny(first, kMethods, int(sizeof(kMethods) / sizeof(kMethods[0])), "SIP/2.0"))
        return true;

    return (sport == 5060 || dport == 5060) && first.contains("SIP/2.0");
}

bool looksLikeRtsp(const QByteArray &raw)
{
    if (raw.size() < 10)
        return false;
    const QByteArray first = trimmedFirstLine(raw);
    if (first.startsWith("RTSP/"))
        return true;

    static const char *const kMethods[] = {
        "OPTIONS", "DESCRIBE", "ANNOUNCE", "SETUP", "PLAY", "PAUSE", "TEARDOWN",
        "GET_PARAMETER", "SET_PARAMETER", "REDIRECT", "RECORD"
    };
    return firstLineStartsWithAny(first, kMethods, int(sizeof(kMethods) / sizeof(kMethods[0])), "RTSP/");
}

bool looksLikeHttp(const QByteArray &raw)
{
    if (raw.size() < 9)
        return false;
    const QByteArray first = trimmedFirstLine(raw);
    if (first.startsWith("HTTP/1.") || first.startsWith("HTTP/2"))
        return true;

    static const char *const kMethods[] = {
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"
    };
    return firstLineStartsWithAny(first, kMethods, int(sizeof(kMethods) / sizeof(kMethods[0])), "HTTP/");
}

QString appendSdpGroups(const QString &body, QVector<DetailGroup> &out)
{
    QString text = body;
    text.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    text.replace(QLatin1Char('\r'), QLatin1Char('\n'));
    const QStringList lines = text.split(QLatin1Char('\n'));

    struct Media {
        QString media, port, proto, formats;
        QString conn;
        QStringList attrs;
    };

    QStringList sessionLines;
    QStringList sessionAttrs;
    QVector<Media> medias;
    Media cur;
    bool inMedia = false;
    auto flush = [&]() {
        if (inMedia) {
            medias.append(cur);
            cur = Media{};
        }
    };

    int guard = 0;
    for (const QString &rawLine : lines) {
        const QString ln = rawLine.trimmed();
        if (ln.isEmpty())
            continue;
        if (++guard > 500)
            break;
        if (ln.startsWith(QLatin1String("m="))) {
            flush();
            const QStringList p = ln.mid(2).split(QLatin1Char(' '), Qt::SkipEmptyParts);
            cur.media = p.value(0);
            cur.port = p.value(1);
            cur.proto = p.value(2);
            cur.formats = p.mid(3).join(QLatin1Char(' '));
            inMedia = true;
        } else if (!inMedia) {
            if (ln.startsWith(QLatin1String("a=")))
                sessionAttrs << ln.mid(2);
            else
                sessionLines << ln;
        } else {
            if (ln.startsWith(QLatin1String("a=")))
                cur.attrs << ln.mid(2);
            else if (ln.startsWith(QLatin1String("c="))) {
                if (cur.conn.isEmpty())
                    cur.conn = ln;
            } else if (ln.startsWith(QLatin1String("b="))) {
                cur.attrs << ln;
            }
        }
    }
    flush();

    if (sessionLines.isEmpty() && sessionAttrs.isEmpty() && medias.isEmpty())
        return QString();

    DetailGroup g;
    g.title = QStringLiteral("SDP");
    g.protocol = g.title;
    for (const QString &ln : sessionLines) {
        if (ln.startsWith(QLatin1String("s="))) g.lines << QStringLiteral("会话名: ") + ln.mid(2);
        else if (ln.startsWith(QLatin1String("c="))) g.lines << QStringLiteral("连接信息: ") + ln.mid(2);
        else if (ln.startsWith(QLatin1String("o="))) g.lines << QStringLiteral("来源: ") + ln.mid(2);
        else if (ln.startsWith(QLatin1String("t="))) g.lines << QStringLiteral("时间: ") + ln.mid(2);
        else if (ln.startsWith(QLatin1String("v="))) g.lines << QStringLiteral("SDP 版本: ") + ln.mid(2);
        else if (ln.startsWith(QLatin1String("i="))) g.lines << QStringLiteral("会话信息: ") + ln.mid(2);
        else if (ln.startsWith(QLatin1String("u="))) g.lines << QStringLiteral("URI: ") + ln.mid(2);
    }
    int shownSession = 0;
    for (const QString &a : sessionAttrs) {
        if (a.startsWith(QLatin1String("rtpmap:")) || a.startsWith(QLatin1String("control:"))
            || a.startsWith(QLatin1String("ice-")) || a.startsWith(QLatin1String("rtcp"))
            || a.startsWith(QLatin1String("send")) || a.startsWith(QLatin1String("recv"))
            || a.startsWith(QLatin1String("tool:")) || a.startsWith(QLatin1String("type:"))) {
            g.lines << QStringLiteral("会话属性: a=") + truncateForInfo(a, 160);
            if (++shownSession >= 8)
                break;
        }
    }

    QStringList summary;
    for (int i = 0; i < medias.size(); ++i) {
        const Media &m = medias.at(i);
        DetailGroup track;
        track.protocol = m.media;
        track.title = QStringLiteral("媒体 %1: %2 端口 %3 协议 %4 格式 %5")
                       .arg(i + 1).arg(mediaDisplayName(m.media), m.port, m.proto, m.formats);
        if (!m.conn.isEmpty())
            track.lines << QStringLiteral("  连接: ") + m.conn;
        int shown = 0;
        for (const QString &a : m.attrs) {
            if (a.startsWith(QLatin1String("rtpmap:"))) {
                const QString val = a.mid(7).trimmed();
                if (shown < 20) {
                    const QString format = val.section(' ',1).trimmed();
                    track.lines << QStringLiteral("负载类型: ") + val.section(' ',0,0)
                                << QStringLiteral("编码: ") + format.section('/',0,0)
                                << QStringLiteral("时钟频率: ") + format.section('/',1,1);
                    if (format.count('/') >= 2)
                        track.lines << QStringLiteral("声道数: ") + format.section('/',2,2);
                    ++shown;
                }
                if (summary.size() < 4) {
                    const QString codec = val.section(QLatin1Char(' '), 1).trimmed();
                    if (!codec.isEmpty())
                        summary << QStringLiteral("%1 %2").arg(m.media, codec);
                }
            } else if (a.startsWith(QLatin1String("fmtp:"))) {
                if (shown < 28) {
                    track.lines << QStringLiteral("  fmtp: ") + truncateForInfo(a.mid(5).trimmed(), 160);
                    ++shown;
                }
            } else if (a.startsWith(QLatin1String("control:")) || a.startsWith(QLatin1String("rtcp:"))
                       || a == QLatin1String("rtcp-mux") || a.startsWith(QLatin1String("rtcp-fb:"))
                       || a.startsWith(QLatin1String("framerate:")) || a.startsWith(QLatin1String("framesize:"))
                       || a.startsWith(QLatin1String("send")) || a.startsWith(QLatin1String("recv"))
                       || a.startsWith(QLatin1String("ptime:")) || a.startsWith(QLatin1String("maxptime:"))
                       || a.startsWith(QLatin1String("orientation:")) || a.startsWith(QLatin1String("type:"))
                       || a.startsWith(QLatin1String("b="))) {
                if (shown < 34) {
                    track.lines << QStringLiteral("  a=") + truncateForInfo(a, 160);
                    ++shown;
                }
            }
            if (shown >= 34)
                break;
        }
        g.children.append(std::move(track));
    }

    if (g.lines.isEmpty() && g.children.isEmpty())
        return QString();
    out.append(g);
    return summary.join(QStringLiteral(", "));
}

void parseSip(const QByteArray &raw, PacketRecord &rec, PktCount &stats)
{
    rec.proto = QStringLiteral("SIP");
    ++stats.n_sip;

    const TextMessage msg = parseTextMessage(raw);
    if (!msg.valid) {
        rec.details.append(DetailGroup{QStringLiteral("SIP"), {QStringLiteral("SIP 消息被截断或格式无法识别")}});
        rec.info = QStringLiteral("SIP（%1 字节）").arg(raw.size());
        return;
    }

    DetailGroup g;
    g.title = QStringLiteral("SIP");
    const bool response = msg.startLine.startsWith(QLatin1String("SIP/2.0"));
    const QString cseq = headerValue(msg, QStringLiteral("CSeq"));
    const QStringList cseqParts = cseq.split(QLatin1Char(' '), Qt::SkipEmptyParts);
    const QString cseqMethod = cseqParts.isEmpty() ? QString() : cseqParts.last();
    QString info;

    if (response) {
        const QString rest = msg.startLine.mid(7).trimmed();
        const int sp = rest.indexOf(QLatin1Char(' '));
        const QString code = sp > 0 ? rest.left(sp) : rest;
        const QString reason = sp > 0 ? rest.mid(sp + 1).trimmed() : QString();
        g.lines << QStringLiteral("类型: 应答（Response）")
                << QStringLiteral("状态码: ") + code
                << QStringLiteral("原因: ") + reason;
        info = code + QLatin1Char(' ') + reason;
        if (!cseq.isEmpty())
            info += QStringLiteral("（%1，CSeq=%2）").arg(cseqMethod.isEmpty() ? QStringLiteral("应答") : cseqMethod, cseqParts.value(0));
    } else {
        const QStringList p = msg.startLine.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        const QString method = p.value(0);
        const QString uri = p.value(1);
        g.lines << QStringLiteral("类型: 请求（Request）")
                << QStringLiteral("方法: ") + method
                << QStringLiteral("请求 URI: ") + uri;
        info = method + QLatin1Char(' ') + uri;
        if (!cseq.isEmpty())
            info += QStringLiteral("，CSeq=%1").arg(cseqParts.value(0));
    }

    appendHeaders(g, msg, {
        QStringLiteral("Via"), QStringLiteral("From"), QStringLiteral("To"), QStringLiteral("Call-ID"),
        QStringLiteral("CSeq"), QStringLiteral("Contact"), QStringLiteral("User-Agent"),
        QStringLiteral("Max-Forwards"), QStringLiteral("Expires"), QStringLiteral("Content-Type"),
        QStringLiteral("Content-Length"), QStringLiteral("WWW-Authenticate"), QStringLiteral("Proxy-Authenticate")
    });
    rec.details.append(g);

    if (sdpBodyPresent(msg) && catalog::children(rec.proto).contains("SDP")) {
        const QString summary = appendSdpGroups(msg.body, rec.details.last().children);
        if (!summary.isEmpty())
            info += QStringLiteral(" · ") + summary;
    }
    rec.info = truncateForInfo(info, 220);
}

void parseRtsp(const QByteArray &raw, PacketRecord &rec, PktCount &stats)
{
    rec.proto = QStringLiteral("RTSP");
    ++stats.n_rtsp;

    const TextMessage msg = parseTextMessage(raw);
    if (!msg.valid) {
        rec.details.append(DetailGroup{QStringLiteral("RTSP"), {QStringLiteral("RTSP 消息被截断或格式无法识别")}});
        rec.info = QStringLiteral("RTSP（%1 字节）").arg(raw.size());
        return;
    }

    DetailGroup g;
    g.title = QStringLiteral("RTSP");
    const bool response = msg.startLine.startsWith(QLatin1String("RTSP/"));
    const QString cseq = headerValue(msg, QStringLiteral("CSeq"));
    QString info;

    if (response) {
        const int sp = msg.startLine.indexOf(QLatin1Char(' '));
        const QString rest = sp > 0 ? msg.startLine.mid(sp + 1).trimmed() : QString();
        const int sp2 = rest.indexOf(QLatin1Char(' '));
        const QString code = sp2 > 0 ? rest.left(sp2) : rest;
        const QString reason = sp2 > 0 ? rest.mid(sp2 + 1).trimmed() : QString();
        g.lines << QStringLiteral("类型: 应答（Response）")
                << QStringLiteral("状态码: ") + code
                << QStringLiteral("原因: ") + reason;
        info = code + QLatin1Char(' ') + reason;
        if (!cseq.isEmpty())
            info += QStringLiteral("，CSeq=%1").arg(cseq);
    } else {
        const QStringList p = msg.startLine.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        const QString method = p.value(0);
        const QString uri = p.value(1);
        g.lines << QStringLiteral("类型: 请求（Request）")
                << QStringLiteral("方法: ") + method
                << QStringLiteral("URI: ") + uri;
        info = method + QLatin1Char(' ') + uri;
        if (!cseq.isEmpty())
            info += QStringLiteral("，CSeq=%1").arg(cseq);
    }

    appendHeaders(g, msg, {
        QStringLiteral("CSeq"), QStringLiteral("Session"), QStringLiteral("Transport"),
        QStringLiteral("RTP-Info"), QStringLiteral("Content-Type"), QStringLiteral("Content-Length"),
        QStringLiteral("Public"), QStringLiteral("Require"), QStringLiteral("User-Agent"),
        QStringLiteral("Server"), QStringLiteral("WWW-Authenticate"), QStringLiteral("Range"),
        QStringLiteral("Scale"), QStringLiteral("Speed"), QStringLiteral("Accept"),
        QStringLiteral("Accept-Encoding")
    });
    rec.details.append(g);

    if (sdpBodyPresent(msg) && catalog::children(rec.proto).contains("SDP")) {
        const QString summary = appendSdpGroups(msg.body, rec.details.last().children);
        if (!summary.isEmpty())
            info += QStringLiteral(" · ") + summary;
    }
    rec.info = truncateForInfo(info, 220);
}

void parseHttp(const QByteArray &raw, PacketRecord &rec, PktCount &stats)
{
    rec.proto = QStringLiteral("HTTP");
    ++stats.n_http;

    const TextMessage msg = parseTextMessage(raw);
    DetailGroup g;
    g.title = QStringLiteral("HTTP");
    if (!msg.valid) {
        g.lines << QStringLiteral("HTTP 消息被截断或格式无法识别");
        rec.details.append(g);
        rec.info = QStringLiteral("HTTP（%1 字节）").arg(raw.size());
        return;
    }

    QString info;
    rec.parsedHttp = true;
    const bool response = msg.startLine.startsWith(QLatin1String("HTTP/"));
    if (response) {
        const QString status = httpStartLineStatus(msg.startLine);
        g.lines << QStringLiteral("类型: 应答（Response）") << QStringLiteral("状态: ") + status;
        info = status;
    } else {
        const QStringList p = msg.startLine.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        const QString method = p.value(0);
        const QString uri = p.value(1);
        g.lines << QStringLiteral("类型: 请求（Request）")
                << QStringLiteral("方法: ") + method
                << QStringLiteral("URI: ") + uri;
        info = method + QLatin1Char(' ') + uri;
    }

    appendHeaders(g, msg, {
        QStringLiteral("Host"), QStringLiteral("User-Agent"), QStringLiteral("Content-Type"),
        QStringLiteral("Content-Length"), QStringLiteral("Authorization"), QStringLiteral("WWW-Authenticate"),
        QStringLiteral("Connection"), QStringLiteral("Transfer-Encoding"), QStringLiteral("Server"),
        QStringLiteral("Location")
    });
    rec.details.append(g);
    rec.info = truncateForInfo(info, 200);
}

void parseTextContinuation(const QString &protoName, const QByteArray &raw,
                           quint64 *counter, PacketRecord &rec)
{
    rec.proto = protoName;
    if (counter)
        ++(*counter);

    if (looksLikeSdp(raw) && catalog::children(protoName).contains("SDP")) {
        rec.details.append(DetailGroup{protoName + QStringLiteral(" 续传"), {QStringLiteral("TCP 分段：SDP 会话描述")}});
        const QString summary = appendSdpGroups(safeText(raw, 65536), rec.details.last().children);
        rec.info = protoName + QStringLiteral(" 续传 · SDP")
                   + (summary.isEmpty() ? QString() : QStringLiteral(" · ") + summary);
        return;
    }

    DetailGroup g;
    g.title = protoName + QStringLiteral(" 续传");
    g.lines << QStringLiteral("该 TCP 分段属于已识别的 %1 连接（消息后续数据）").arg(protoName)
            << QStringLiteral("本段长度: %1 字节").arg(raw.size());

    const QString text = safeText(raw, 8192);
    const QStringList lines = text.split(QLatin1Char('\n'));
    int shown = 0;
    for (const QString &rawLine : lines) {
        const QString ln = rawLine.trimmed();
        if (ln.isEmpty())
            continue;
        g.lines << truncateForInfo(ln, 200);
        if (++shown >= 10) {
            g.lines << QStringLiteral("…");
            break;
        }
    }
    rec.details.append(g);
    rec.info = protoName + QStringLiteral(" 续传（%1 字节）").arg(raw.size());
}

} // namespace proto
