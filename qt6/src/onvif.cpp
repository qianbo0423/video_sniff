#include "protocols.h"

#include <QRegularExpression>

namespace proto {

namespace {

QString decodeXmlEntities(QString s)
{
    s.replace(QLatin1String("&lt;"), QLatin1String("<"));
    s.replace(QLatin1String("&gt;"), QLatin1String(">"));
    s.replace(QLatin1String("&quot;"), QLatin1String("\""));
    s.replace(QLatin1String("&apos;"), QLatin1String("'"));
    s.replace(QLatin1String("&amp;"), QLatin1String("&"));
    return s;
}

QString shortenValue(const QString &s, int maxLen)
{
    const QString t = s.simplified();
    return t.size() > maxLen ? t.left(maxLen - 1) + QChar(0x2026) : t;
}

// Extracts the text content of the first element whose local name is `localName`,
// regardless of namespace prefix.
QString extractXmlTag(const QString &xml, const QString &localName)
{
    const QString esc = QRegularExpression::escape(localName);
    const QRegularExpression re(
        QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?%1(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z0-9_.-]+:)?%1\\s*>").arg(esc),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch m = re.match(xml);
    if (!m.hasMatch())
        return QString();
    return decodeXmlEntities(m.captured(1).trimmed());
}

// Finds the first element inside the SOAP Body (e.g. GetDeviceInformation, ProbeMatches).
QString extractSoapOperation(const QString &xml)
{
    static const QRegularExpression bodyRe(
        QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?Body\\b[^>]*>"),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch bm = bodyRe.match(xml);
    if (!bm.hasMatch())
        return QString();

    int pos = bm.capturedEnd();
    const int n = xml.size();
    while (pos < n) {
        while (pos < n && xml.at(pos).isSpace())
            ++pos;
        if (xml.mid(pos, 4) == QLatin1String("<!--")) {
            const int end = xml.indexOf(QLatin1String("-->"), pos + 4);
            if (end < 0)
                return QString();
            pos = end + 3;
            continue;
        }
        break;
    }
    static const QRegularExpression tagRe(
        QStringLiteral("^<([A-Za-z_][A-Za-z0-9_.-]*:)?([A-Za-z_][A-Za-z0-9_.-]*)"));
    const QRegularExpressionMatch tm = tagRe.match(xml.mid(pos));
    if (!tm.hasMatch())
        return QString();
    return tm.captured(2);
}

QStringList prettyXml(const QString &xml, int maxChars = 6000)
{
    QString s = xml.trimmed();
    if (s.isEmpty())
        return {};

    bool truncated = false;
    if (s.size() > maxChars) {
        s = s.left(maxChars);
        truncated = true;
    }
    s.replace(QLatin1String("><"), QLatin1String(">\n<"));

    QStringList out;
    const QStringList rawLines = s.split(QLatin1Char('\n'));
    for (const QString &rawLine : rawLines) {
        const QString t = rawLine.trimmed();
        if (t.isEmpty())
            continue;
        out << shortenValue(t, 260);
        if (out.size() >= 100) {
            out << QStringLiteral("…（XML 行数较多，已截断）");
            return out;
        }
    }
    if (truncated)
        out << QStringLiteral("…（XML 内容过长，已截断）");
    return out;
}

QString actionShortName(const QString &action)
{
    QString t = action;
    const int slash = t.lastIndexOf(QLatin1Char('/'));
    if (slash >= 0 && slash + 1 < t.size())
        t = t.mid(slash + 1);
    return shortenValue(t, 48);
}

QString httpStatusOf(const QString &startLine)
{
    const int sp = startLine.indexOf(QLatin1Char(' '));
    return sp >= 0 ? startLine.mid(sp + 1).trimmed() : startLine;
}

} // namespace

bool looksLikeOnvifTcp(const QByteArray &raw)
{
    if (raw.size() < 16)
        return false;

    const QByteArray head = raw.left(16384);
    const QByteArray low = head.toLower();
    if (!low.contains("onvif.org") && !low.contains("/onvif/") && !low.contains("onvif://"))
        return false;

    const bool httpLike = low.startsWith("post ") || low.startsWith("get ") || low.startsWith("put ")
                          || low.startsWith("http/1.") || low.startsWith("soapaction")
                          || low.contains("content-type: application/soap+xml")
                          || low.contains("content-type: text/xml");

    bool xmlLike = false;
    int i = 0;
    while (i < low.size() && (low.at(i) == ' ' || low.at(i) == '\r' || low.at(i) == '\n' || low.at(i) == '\t'))
        ++i;
    if (i < low.size() && low.at(i) == '<')
        xmlLike = true;

    return httpLike || xmlLike;
}

bool looksLikeOnvifUdp(const QByteArray &raw, quint16 sport, quint16 dport)
{
    if (raw.size() < 24)
        return false;

    const QByteArray low = raw.left(32768).toLower();
    Q_UNUSED(sport);
    Q_UNUSED(dport);
    return low.contains("onvif.org") || low.contains("onvif://") || low.contains("/onvif/");
}

void parseOnvif(const QByteArray &raw, quint16 sport, quint16 dport, bool continuation,
                PacketRecord &rec, PktCount &stats)
{
    Q_UNUSED(sport);
    Q_UNUSED(dport);

    rec.proto = QStringLiteral("ONVIF");
    ++stats.n_onvif;

    const bool isHttp = looksLikeHttp(raw);
    DetailGroup g;
    g.title = continuation ? QStringLiteral("ONVIF（续传）") : QStringLiteral("ONVIF");

    QString xml;
    QString info;
    QString soapAction;

    if (isHttp) {
        const TextMessage msg = parseTextMessage(raw);
        if (msg.valid) {
            const bool response = msg.startLine.startsWith(QLatin1String("HTTP/"));
            g.lines << QStringLiteral("承载协议: HTTP（SOAP/XML）")
                    << QStringLiteral("起始行: ") + msg.startLine;

            if (response) {
                const QString status = httpStatusOf(msg.startLine);
                g.lines << QStringLiteral("HTTP 状态: ") + status;
                info = status;
            } else {
                const QStringList p = msg.startLine.split(QLatin1Char(' '), Qt::SkipEmptyParts);
                const QString method = p.value(0);
                const QString uri = p.value(1);
                g.lines << QStringLiteral("HTTP 方法: ") + method
                        << QStringLiteral("请求 URI: ") + uri;
                info = method + QLatin1Char(' ') + uri;
            }

            static const QStringList kWanted = {
                QStringLiteral("Host"), QStringLiteral("Content-Type"), QStringLiteral("SOAPAction"),
                QStringLiteral("Content-Length"), QStringLiteral("Authorization"),
                QStringLiteral("WWW-Authenticate"), QStringLiteral("User-Agent"),
                QStringLiteral("Server"), QStringLiteral("Connection")
            };
            for (const QString &name : kWanted) {
                const QStringList vals = headerValues(msg, name);
                for (const QString &v : vals) {
                    if (!v.isEmpty())
                        g.lines << QStringLiteral("%1: %2").arg(name, shortenValue(v, 300));
                }
            }

            soapAction = headerValue(msg, QStringLiteral("SOAPAction"));
            if (soapAction.isEmpty()) {
                const QString ct = headerValue(msg, QStringLiteral("Content-Type"));
                const int a = ct.indexOf(QLatin1String("action="), 0, Qt::CaseInsensitive);
                if (a >= 0) {
                    QString val = ct.mid(a + 7).trimmed();
                    if (val.startsWith(QLatin1Char('"'))) {
                        val = val.mid(1);
                        const int q = val.indexOf(QLatin1Char('"'));
                        if (q >= 0)
                            val.truncate(q);
                    }
                    soapAction = val.trimmed();
                }
            }
            xml = msg.body;
        } else {
            g.lines << QStringLiteral("HTTP 消息不完整（可能被 TCP 分段）");
            xml = safeText(raw, 65536);
        }
    } else {
        g.title = continuation ? QStringLiteral("ONVIF（续传）")
                               : QStringLiteral("ONVIF（WS-Discovery / SOAP）");
        xml = safeText(raw, 65536);
    }

    QString wsType;
    if (!isHttp && !xml.isEmpty()) {
        if (xml.contains(QLatin1String("ProbeMatches"), Qt::CaseInsensitive)) wsType = QStringLiteral("ProbeMatches");
        else if (xml.contains(QLatin1String("ResolveMatches"), Qt::CaseInsensitive)) wsType = QStringLiteral("ResolveMatches");
        else if (xml.contains(QLatin1String("Probe"), Qt::CaseInsensitive)) wsType = QStringLiteral("Probe");
        else if (xml.contains(QLatin1String("Resolve"), Qt::CaseInsensitive)) wsType = QStringLiteral("Resolve");
        else if (xml.contains(QLatin1String("Hello"), Qt::CaseInsensitive)) wsType = QStringLiteral("Hello");
        else if (xml.contains(QLatin1String("Bye"), Qt::CaseInsensitive)) wsType = QStringLiteral("Bye");
    }

    QString operation;
    QString action, messageId, relatesTo, address, xaddrs, types, scopes;
    if (!xml.isEmpty() && xml.contains(QLatin1Char('<'))) {
        operation = extractSoapOperation(xml);
        action = extractXmlTag(xml, QStringLiteral("Action"));
        messageId = extractXmlTag(xml, QStringLiteral("MessageID"));
        relatesTo = extractXmlTag(xml, QStringLiteral("RelatesTo"));
        address = extractXmlTag(xml, QStringLiteral("Address"));
        xaddrs = extractXmlTag(xml, QStringLiteral("XAddrs"));
        types = extractXmlTag(xml, QStringLiteral("Types"));
        scopes = extractXmlTag(xml, QStringLiteral("Scopes"));
    }

    const QString shortAction = actionShortName(action.isEmpty() ? soapAction : action);
    if (!wsType.isEmpty())
        g.lines << QStringLiteral("WS-Discovery 消息: ") + wsType;
    if (!operation.isEmpty())
        g.lines << QStringLiteral("SOAP 操作: ") + operation;
    if (!action.isEmpty())
        g.lines << QStringLiteral("Action: ") + shortenValue(action, 260);
    if (!messageId.isEmpty())
        g.lines << QStringLiteral("MessageID: ") + shortenValue(messageId, 120);
    if (!relatesTo.isEmpty())
        g.lines << QStringLiteral("RelatesTo: ") + shortenValue(relatesTo, 120);
    if (!address.isEmpty())
        g.lines << QStringLiteral("Address: ") + shortenValue(address, 200);
    if (!xaddrs.isEmpty())
        g.lines << QStringLiteral("XAddrs: ") + shortenValue(xaddrs, 300);
    if (!types.isEmpty())
        g.lines << QStringLiteral("设备类型 (Types): ") + shortenValue(types, 200);
    if (!scopes.isEmpty())
        g.lines << QStringLiteral("Scopes: ") + shortenValue(scopes, 240);

    if (operation.compare(QLatin1String("Fault"), Qt::CaseInsensitive) == 0) {
        QString faultCode = extractXmlTag(xml, QStringLiteral("faultcode"));
        if (faultCode.isEmpty())
            faultCode = extractXmlTag(xml, QStringLiteral("Value"));
        QString faultString = extractXmlTag(xml, QStringLiteral("faultstring"));
        if (faultString.isEmpty())
            faultString = extractXmlTag(xml, QStringLiteral("Text"));
        if (!faultCode.isEmpty() || !faultString.isEmpty()) {
            g.lines << QStringLiteral("SOAP Fault 代码: ") + shortenValue(faultCode, 160)
                    << QStringLiteral("SOAP Fault 原因: ") + shortenValue(faultString, 240);
        }
    }

    // Compose the one-line list summary.
    if (isHttp) {
        if (!operation.isEmpty() && !info.contains(operation))
            info += QStringLiteral(" · ") + operation;
        else if (operation.isEmpty() && !shortAction.isEmpty() && !info.contains(shortAction))
            info += QStringLiteral(" · ") + shortAction;
    } else {
        QString wsInfo;
        if (!wsType.isEmpty())
            wsInfo = QStringLiteral("WS-Discovery ") + wsType;
        else if (!operation.isEmpty())
            wsInfo = operation;
        else if (!shortAction.isEmpty())
            wsInfo = shortAction;
        else if (continuation)
            wsInfo = QStringLiteral("ONVIF 续传");
        else
            wsInfo = QStringLiteral("ONVIF");
        info = wsInfo;
    }
    rec.info = truncateForInfo(info, 200);

    rec.details.append(g);

    const bool xmlLooksRelevant = xml.contains(QLatin1String("Envelope"), Qt::CaseInsensitive)
                                  || xml.contains(QLatin1String("Body"), Qt::CaseInsensitive)
                                  || xml.contains(QLatin1String("Probe"), Qt::CaseInsensitive)
                                  || xml.contains(QLatin1String("Discovery"), Qt::CaseInsensitive);
    if (xmlLooksRelevant) {
        const QStringList xmlLines = prettyXml(xml, 6000);
        if (!xmlLines.isEmpty())
            rec.details.append(DetailGroup{QStringLiteral("SOAP XML"), xmlLines});
    }
}

} // namespace proto
