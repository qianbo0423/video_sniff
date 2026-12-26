#include "protocols.h"

namespace proto {

QString safeText(const QByteArray &raw, int maxBytes)
{
    const int n = qMin(raw.size(), maxBytes);
    QString s = QString::fromUtf8(raw.constData(), n);
    const int nul = s.indexOf(QChar('\0'));
    if (nul >= 0)
        s.truncate(nul);
    return s;
}

QString truncateForInfo(const QString &s, int maxLen)
{
    QString t = s.simplified();
    if (t.size() > maxLen)
        t = t.left(maxLen - 1) + QChar(0x2026);
    return t;
}

TextMessage parseTextMessage(const QByteArray &raw, int maxBytes)
{
    TextMessage msg;
    if (raw.isEmpty())
        return msg;

    QString text = QString::fromUtf8(raw.constData(), qMin(raw.size(), maxBytes));
    const int nul = text.indexOf(QChar('\0'));
    if (nul >= 0)
        text.truncate(nul);
    text.replace("\r\n", "\n");
    text.replace('\r', '\n');

    const QStringList lines = text.split('\n');
    int idx = 0;
    while (idx < lines.size() && lines.at(idx).trimmed().isEmpty())
        ++idx;
    if (idx >= lines.size())
        return msg;

    msg.startLine = lines.at(idx).trimmed();
    ++idx;

    for (; idx < lines.size(); ++idx) {
        const QString &ln = lines.at(idx);
        if (ln.trimmed().isEmpty()) {
            ++idx;
            break;
        }
        const int colon = ln.indexOf(':');
        if (colon > 0) {
            msg.headers.append({ln.left(colon).trimmed(), ln.mid(colon + 1).trimmed()});
        } else if (!msg.headers.isEmpty()) {
            // folded header continuation line
            msg.headers.last().second += QLatin1Char(' ') + ln.trimmed();
        }
    }

    QStringList bodyLines;
    for (int j = idx; j < lines.size(); ++j)
        bodyLines << lines.at(j);
    msg.body = bodyLines.join(QLatin1Char('\n'));

    // Trim body to Content-Length bytes when present (avoids swallowing a following
    // pipelined message or trailing garbage).
    const QString cl = headerValue(msg, QStringLiteral("Content-Length"));
    if (!cl.isEmpty()) {
        bool ok = false;
        const int len = cl.toInt(&ok);
        if (ok && len >= 0) {
            const QByteArray bytes = msg.body.toUtf8();
            if (bytes.size() > len)
                msg.body = QString::fromUtf8(bytes.constData(), len);
        }
    }

    msg.valid = true;
    return msg;
}

QString headerValue(const TextMessage &msg, const QString &name)
{
    for (const auto &h : msg.headers) {
        if (h.first.compare(name, Qt::CaseInsensitive) == 0)
            return h.second;
    }
    return QString();
}

QStringList headerValues(const TextMessage &msg, const QString &name)
{
    QStringList out;
    for (const auto &h : msg.headers) {
        if (h.first.compare(name, Qt::CaseInsensitive) == 0)
            out << h.second;
    }
    return out;
}

} // namespace proto
