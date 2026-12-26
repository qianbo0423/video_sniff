#include "protocols.h"

#include <QRegularExpression>

namespace proto {

namespace {

QString prettyXml(const QString &xml)
{
    const QString t = xml.trimmed();
    QString out;
    out.reserve(t.size() + 64);
    int indent = 0;
    int i = 0;
    while (i < t.size()) {
        if (t.at(i) != '<') {
            int j = t.indexOf('<', i);
            if (j < 0)
                j = t.size();
            const QString text = t.mid(i, j - i).simplified();
            if (!text.isEmpty())
                out += QString(indent * 2, ' ') + text + '\n';
            i = j;
            continue;
        }
        const int j = t.indexOf('>', i);
        if (j < 0) {
            out += QString(indent * 2, ' ') + t.mid(i) + '\n';
            break;
        }
        const QString tag = t.mid(i, j - i + 1);
        const bool closing = tag.startsWith(QLatin1String("</"));
        const bool selfClosing = tag.endsWith(QLatin1String("/>"))
                                 || tag.startsWith(QLatin1String("<?"))
                                 || tag.startsWith(QLatin1String("<!"));
        if (closing)
            indent = qMax(0, indent - 1);
        out += QString(indent * 2, ' ') + tag + '\n';
        if (!closing && !selfClosing)
            ++indent;
        i = j + 1;
    }
    return out.trimmed();
}

QString soapActionName(const QString &body)
{
    static const QRegularExpression bodyRe(QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?Body\\b[^>]*>"),
                                           QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch bm = bodyRe.match(body);
    const int start = bm.hasMatch() ? bm.capturedEnd() : 0;
    static const QRegularExpression tagRe(QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?([A-Za-z_][A-Za-z0-9_.-]*)"));
    const QRegularExpressionMatch tm = tagRe.match(body, start);
    return tm.hasMatch() ? tm.captured(1) : QString();
}

QString xmlTextValue(const QString &xml, const QString &tag)
{
    const QRegularExpression re(QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?%1\\b[^>]*>([\\s\\S]*?)</(?:[A-Za-z0-9_.-]+:)?%1\\s*>")
                                    .arg(QRegularExpression::escape(tag)),
                                QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch m = re.match(xml);
    return m.hasMatch() ? m.captured(1).trimmed() : QString();
}

QString xmlAttrValue(const QString &xml, const QString &tag, const QString &attr)
{
    const QRegularExpression re(QStringLiteral("<(?:[A-Za-z0-9_.-]+:)?%1\\b[^>]*\\b%2\\s*=\\s*[\"']([^\"']*)[\"']")
                                    .arg(QRegularExpression::escape(tag),
                                         QRegularExpression::escape(attr)),
                                QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch m = re.match(xml);
    return m.hasMatch() ? m.captured(1).trimmed() : QString();
}

} // namespace

bool looksLikeSsdp(const QByteArray &raw)
{
    const QString text = safeText(raw, 4096);
    const QString trimmed = text.trimmed();
    if (trimmed.startsWith(QLatin1String("M-SEARCH "), Qt::CaseInsensitive)
        || trimmed.startsWith(QLatin1String("NOTIFY "), Qt::CaseInsensitive)) {
        return true;
    }
    if (trimmed.startsWith(QLatin1String("HTTP/1.1 200"), Qt::CaseInsensitive)) {
        return text.contains(QLatin1String("ST:"), Qt::CaseSensitivity::CaseInsensitive)
               || text.contains(QLatin1String("USN:"), Qt::CaseSensitivity::CaseInsensitive)
               || text.contains(QLatin1String("CACHE-CONTROL:"), Qt::CaseInsensitive);
    }
    return false;
}

bool looksLikeDlnaHttp(const QByteArray &raw)
{
    if (!looksLikeHttp(raw))
        return false;
    const QString text = safeText(raw, 65536).toLower();
    return text.contains(QLatin1String("schemas-upnp-org"))
           || text.contains(QLatin1String("upnp.org"))
           || text.contains(QLatin1String("didl-lite"))
           || text.contains(QLatin1String("dlna.org"))
           || text.contains(QLatin1String("getcontentfeatures.dlna.org"))
           || text.contains(QLatin1String("contentfeatures.dlna.org"))
           || text.contains(QLatin1String("transfermode.dlna.org"));
}

void parseDlna(const QByteArray &raw, quint16 sport, quint16 dport, bool ssdp,
               PacketRecord &rec, PktCount &stats)
{
    const TextMessage msg = parseTextMessage(raw);
    const QString body = msg.body.trimmed();
    const auto lower = raw.left(65536).toLower();
    rec.upnp = ssdp || lower.contains("schemas-upnp-org") || lower.contains("upnp.org");
    const bool media = lower.contains("dlna.org") || lower.contains("didl-lite")
        || lower.contains("avtransport") || lower.contains("renderingcontrol")
        || lower.contains("contentdirectory") || lower.contains("connectionmanager")
        || lower.contains("mediaserver") || lower.contains("mediarenderer");
    const bool genericDiscovery = ssdp && (lower.contains("ssdp:all")
        || lower.contains("upnp:rootdevice") || !lower.contains("schemas-upnp-org"));
    const bool dlna = media || genericDiscovery;

    QString soapActionHeader = headerValue(msg, QStringLiteral("SOAPACTION"));
    if (soapActionHeader.size() >= 2 && soapActionHeader.startsWith('"')
        && soapActionHeader.endsWith('"')) {
        soapActionHeader = soapActionHeader.mid(1, soapActionHeader.size() - 2);
    }
    const QString soapService = soapActionHeader.section(QLatin1Char('#'), 0, 0).section(QLatin1Char(':'), -2, -2);
    const bool isSoap = !soapActionHeader.isEmpty()
                        || body.contains(QLatin1String("Envelope"), Qt::CaseSensitive)
                        || body.contains(QLatin1String(":Body"), Qt::CaseSensitive);
    QString action;
    if (isSoap) {
        action = soapActionName(body);
        if (action.isEmpty())
            action = soapActionHeader.section(QLatin1Char('#'), 1);
    }

    QString deviceType = xmlTextValue(body, QStringLiteral("deviceType"));
    QString friendlyName = xmlTextValue(body, QStringLiteral("friendlyName"));
    QString manufacturer = xmlTextValue(body, QStringLiteral("manufacturer"));
    QString modelName = xmlTextValue(body, QStringLiteral("modelName"));
    QString serviceType = xmlTextValue(body, QStringLiteral("serviceType"));
    QString controlURL = xmlTextValue(body, QStringLiteral("controlURL"));

    QString didlTitle = xmlTextValue(body, QStringLiteral("dc:title"));
    if (didlTitle.isEmpty())
        didlTitle = xmlTextValue(body, QStringLiteral("title"));
    QString mediaUrl = xmlTextValue(body, QStringLiteral("res"));
    QString protocolInfo = xmlAttrValue(body, QStringLiteral("res"), QStringLiteral("protocolInfo"));

    DetailGroup g;
    g.title = ssdp ? QStringLiteral("SSDP（DLNA/UPnP 发现）")
                   : QStringLiteral("UPnP / DLNA");
    g.lines << QStringLiteral("协议: %1").arg(ssdp ? QStringLiteral("SSDP")
                                                   : (isSoap ? QStringLiteral("UPnP SOAP")
                                                             : QStringLiteral("UPnP/DLNA HTTP")));
    if (sport || dport)
        g.lines << QStringLiteral("端口: %1 → %2").arg(sport).arg(dport);
    if (!msg.startLine.isEmpty())
        g.lines << QStringLiteral("起始行: %1").arg(msg.startLine);

    const QStringList keepHeaders = {
        QStringLiteral("HOST"), QStringLiteral("ST"), QStringLiteral("USN"),
        QStringLiteral("NT"), QStringLiteral("NTS"), QStringLiteral("LOCATION"),
        QStringLiteral("MX"), QStringLiteral("MAN"), QStringLiteral("SERVER"),
        QStringLiteral("CACHE-CONTROL"), QStringLiteral("SOAPACTION"),
        QStringLiteral("CONTENT-TYPE"), QStringLiteral("CONTENT-LENGTH"),
        QStringLiteral("TRANSFERMODE.DLNA.ORG"),
        QStringLiteral("GETCONTENTFEATURES.DLNA.ORG"),
        QStringLiteral("CONTENTFEATURES.DLNA.ORG")
    };
    for (const auto &h : msg.headers) {
        bool keep = false;
        for (const QString &k : keepHeaders) {
            if (h.first.compare(k, Qt::CaseInsensitive) == 0) {
                keep = true;
                break;
            }
        }
        if (keep)
            g.lines << QStringLiteral("%1: %2").arg(h.first, h.second);
    }

    if (isSoap) {
        if (!soapService.isEmpty())
            g.lines << QStringLiteral("SOAP 服务: %1").arg(soapService);
        if (!action.isEmpty())
            g.lines << QStringLiteral("SOAP 操作: %1").arg(action);
        if (!soapActionHeader.isEmpty())
            g.lines << QStringLiteral("SOAPACTION: %1").arg(soapActionHeader);
    }
    if (!deviceType.isEmpty())
        g.lines << QStringLiteral("设备类型: %1").arg(deviceType);
    if (!friendlyName.isEmpty())
        g.lines << QStringLiteral("设备名称: %1").arg(friendlyName);
    if (!manufacturer.isEmpty())
        g.lines << QStringLiteral("制造商: %1").arg(manufacturer);
    if (!modelName.isEmpty())
        g.lines << QStringLiteral("型号: %1").arg(modelName);
    if (!serviceType.isEmpty())
        g.lines << QStringLiteral("服务类型: %1").arg(serviceType);
    if (!controlURL.isEmpty())
        g.lines << QStringLiteral("控制地址: %1").arg(controlURL);
    if (!didlTitle.isEmpty())
        g.lines << QStringLiteral("媒体标题: %1").arg(didlTitle);
    if (!mediaUrl.isEmpty())
        g.lines << QStringLiteral("媒体地址: %1").arg(mediaUrl);
    if (!protocolInfo.isEmpty())
        g.lines << QStringLiteral("媒体格式: %1").arg(protocolInfo);
    if (!dlna) g.title = ssdp ? "SSDP / UPnP" : "UPnP";
    rec.details.append(g);

    if (!body.isEmpty()) {
        DetailGroup xmlGroup;
        xmlGroup.title = isSoap ? QStringLiteral("SOAP XML")
                                : (body.contains(QLatin1String("DIDL-Lite"), Qt::CaseInsensitive)
                                       ? QStringLiteral("DIDL-Lite XML")
                                       : QStringLiteral("XML / 正文"));
        xmlGroup.lines = prettyXml(body).split('\n', Qt::SkipEmptyParts);
        rec.details.append(xmlGroup);
    }

    rec.ssdp = ssdp;
    rec.proto = dlna ? QStringLiteral("DLNA") : QStringLiteral("UPnP");
    if (dlna) ++stats.n_dlna;

    QString info = ssdp ? QStringLiteral("SSDP ") : QStringLiteral("UPnP ");
    info += msg.startLine;
    if (!action.isEmpty())
        info += QStringLiteral(" · ") + action;
    if (!deviceType.isEmpty())
        info += QStringLiteral(" · ") + deviceType.section(QLatin1Char(':'), -2, -2);
    if (!friendlyName.isEmpty())
        info += QStringLiteral(" · ") + friendlyName;
    if (!didlTitle.isEmpty())
        info += QStringLiteral(" · ") + didlTitle;
    rec.info = truncateForInfo(info, 180);
}

} // namespace proto
