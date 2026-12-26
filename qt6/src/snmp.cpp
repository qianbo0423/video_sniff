#include "protocols.h"

#include <QStringList>
#include <QVector>

#include <limits>

namespace proto {

namespace {

inline int u8(const QByteArray &b, int off)
{
    return static_cast<unsigned char>(b.at(off));
}

struct Tlv {
    int tag = 0;
    int valueOff = 0;
    int len = 0;
    int end = 0;
};

bool readTlv(const QByteArray &b, int &pos, int limit, Tlv &out)
{
    if (pos < 0 || pos >= limit || limit > b.size())
        return false;
    int p = pos;
    const int tag = u8(b, p++);
    if ((tag & 0x1f) == 0x1f) // high-tag-number form is not used by SNMP
        return false;
    if (p >= limit)
        return false;
    int len = u8(b, p++);
    if (len & 0x80) {
        const int n = len & 0x7f;
        if (n == 0 || n > 4 || p + n > limit)
            return false;
        len = 0;
        for (int i = 0; i < n; ++i) {
            len = (len << 8) | u8(b, p++);
            if (len < 0)
                return false;
        }
    }
    if (len < 0 || p + len > limit)
        return false;
    out.tag = tag;
    out.valueOff = p;
    out.len = len;
    out.end = p + len;
    pos = out.end;
    return true;
}

bool readSignedInt(const QByteArray &b, int &pos, int limit, qint64 &value)
{
    Tlv t;
    if (!readTlv(b, pos, limit, t) || t.tag != 0x02 || t.len < 1 || t.len > 8)
        return false;
    quint64 u = 0;
    for (int i = 0; i < t.len; ++i)
        u = (u << 8) | static_cast<unsigned char>(b.at(t.valueOff + i));
    if (t.len < 8 && (static_cast<unsigned char>(b.at(t.valueOff)) & 0x80))
        u |= (~quint64(0)) << (t.len * 8);
    value = static_cast<qint64>(u);
    return true;
}

bool readUnsigned(const QByteArray &b, int &pos, int limit, int wantedTag, quint64 &value)
{
    Tlv t;
    if (!readTlv(b, pos, limit, t) || t.tag != wantedTag || t.len < 1 || t.len > 9)
        return false;
    quint64 u = 0;
    for (int i = 0; i < t.len; ++i) {
        if (u > (std::numeric_limits<quint64>::max() >> 8))
            return false;
        u = (u << 8) | static_cast<unsigned char>(b.at(t.valueOff + i));
    }
    value = u;
    return true;
}

QString oidToString(const QByteArray &b, int off, int len)
{
    if (len <= 0 || off < 0 || off + len > b.size())
        return QString();
    QVector<quint64> subs;
    quint64 cur = 0;
    bool have = false;
    bool firstByte = true;
    for (int i = 0; i < len; ++i) {
        const int byte = static_cast<unsigned char>(b.at(off + i));
        if (firstByte && byte == 0x80)
            return QString(); // non-minimal subidentifier
        firstByte = false;
        if (cur > (std::numeric_limits<quint64>::max() >> 7))
            return QString();
        cur = (cur << 7) | quint64(byte & 0x7f);
        have = true;
        if (!(byte & 0x80)) {
            subs.append(cur);
            cur = 0;
            have = false;
            if (subs.size() > 128)
                return QString();
        }
    }
    if (have || subs.isEmpty())
        return QString();

    QStringList parts;
    const quint64 first = subs.at(0);
    if (first < 40) {
        parts << QStringLiteral("0") << QString::number(first);
    } else if (first < 80) {
        parts << QStringLiteral("1") << QString::number(first - 40);
    } else {
        parts << QStringLiteral("2") << QString::number(first - 80);
    }
    for (int i = 1; i < subs.size(); ++i)
        parts << QString::number(subs.at(i));
    return parts.join(QLatin1Char('.'));
}

QString oidLabel(const QString &oid)
{
    struct Entry {
        const char *base;
        const char *name;
    };
    static const Entry entries[] = {
        {"1.3.6.1.2.1.1.1", "sysDescr"},
        {"1.3.6.1.2.1.1.2", "sysObjectID"},
        {"1.3.6.1.2.1.1.3", "sysUpTime"},
        {"1.3.6.1.2.1.1.4", "sysContact"},
        {"1.3.6.1.2.1.1.5", "sysName"},
        {"1.3.6.1.2.1.1.6", "sysLocation"},
        {"1.3.6.1.2.1.1.7", "sysServices"},
        {"1.3.6.1.2.1.2.1", "ifNumber"},
        {"1.3.6.1.2.1.2.2.1.1", "ifIndex"},
        {"1.3.6.1.2.1.2.2.1.2", "ifDescr"},
        {"1.3.6.1.2.1.2.2.1.3", "ifType"},
        {"1.3.6.1.2.1.2.2.1.4", "ifMtu"},
        {"1.3.6.1.2.1.2.2.1.5", "ifSpeed"},
        {"1.3.6.1.2.1.2.2.1.6", "ifPhysAddress"},
        {"1.3.6.1.2.1.2.2.1.7", "ifAdminStatus"},
        {"1.3.6.1.2.1.2.2.1.8", "ifOperStatus"},
        {"1.3.6.1.2.1.2.2.1.9", "ifLastChange"},
        {"1.3.6.1.2.1.2.2.1.10", "ifInOctets"},
        {"1.3.6.1.2.1.2.2.1.11", "ifInUcastPkts"},
        {"1.3.6.1.2.1.2.2.1.16", "ifOutOctets"},
        {"1.3.6.1.2.1.2.2.1.17", "ifOutUcastPkts"},
        {"1.3.6.1.6.3.1.1.4.1", "snmpTrapOID"},
        {"1.3.6.1.6.3.1.1.4.3", "snmpTrapEnterprise"},
        {"1.3.6.1.6.3.1.1.5.1", "coldStart"},
        {"1.3.6.1.6.3.1.1.5.2", "warmStart"},
        {"1.3.6.1.6.3.1.1.5.3", "linkDown"},
        {"1.3.6.1.6.3.1.1.5.4", "linkUp"},
        {"1.3.6.1.6.3.1.1.5.5", "authenticationFailure"},
        {"1.3.6.1.6.3.1.1.5.6", "egpNeighborLoss"},
    };
    for (const Entry &e : entries) {
        const QString base = QLatin1String(e.base);
        if (oid == base)
            return QLatin1String(e.name);
        if (oid.startsWith(base) && oid.size() > base.size() && oid.at(base.size()) == QLatin1Char('.'))
            return QLatin1String(e.name) + oid.mid(base.size());
    }
    return QString();
}

QString formatTicks(quint32 ticks)
{
    const quint32 cs = ticks % 100;
    quint32 totalSec = ticks / 100;
    const quint32 days = totalSec / 86400;
    totalSec %= 86400;
    const quint32 hours = totalSec / 3600;
    totalSec %= 3600;
    const quint32 minutes = totalSec / 60;
    const quint32 seconds = totalSec % 60;
    if (days > 0) {
        return QStringLiteral("%1d %2:%3:%4.%5")
            .arg(days)
            .arg(hours, 2, 10, QLatin1Char('0'))
            .arg(minutes, 2, 10, QLatin1Char('0'))
            .arg(seconds, 2, 10, QLatin1Char('0'))
            .arg(cs, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("%1:%2:%3.%4")
        .arg(hours, 2, 10, QLatin1Char('0'))
        .arg(minutes, 2, 10, QLatin1Char('0'))
        .arg(seconds, 2, 10, QLatin1Char('0'))
        .arg(cs, 2, 10, QLatin1Char('0'));
}

QString hexPreview(const QByteArray &b, int off, int len, int maxBytes = 64)
{
    const int n = qMin(len, maxBytes);
    QStringList parts;
    for (int i = 0; i < n; ++i)
        parts << QStringLiteral("%1").arg(static_cast<unsigned char>(b.at(off + i)), 2, 16, QLatin1Char('0')).toUpper();
    QString s = parts.join(QLatin1Char(' '));
    if (len > n)
        s += QStringLiteral(" ...");
    return s;
}

QString quotedText(const QString &text, int maxChars = 512)
{
    QString t = text;
    t.replace(QLatin1Char('\r'), QStringLiteral("\\r"));
    t.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
    if (t.size() > maxChars)
        t = t.left(maxChars - 1) + QChar(0x2026);
    return QLatin1Char('"') + t + QLatin1Char('"');
}

bool isSnmpValueTag(int tag)
{
    switch (tag) {
    case 0x02: // INTEGER
    case 0x04: // OCTET STRING
    case 0x05: // NULL
    case 0x06: // OBJECT IDENTIFIER
    case 0x40: // IpAddress
    case 0x41: // Counter32
    case 0x42: // Gauge32 / Unsigned32
    case 0x43: // TimeTicks
    case 0x44: // Opaque
    case 0x45: // NsapAddress
    case 0x46: // Counter64
    case 0x47: // Uinteger32
    case 0x80: // noSuchObject
    case 0x81: // noSuchInstance
    case 0x82: // endOfMibView
        return true;
    default:
        return false;
    }
}

struct ValueInfo {
    QString type;
    QString display;
};

quint64 bytesToUint(const QByteArray &b, int off, int len)
{
    quint64 u = 0;
    for (int i = 0; i < len; ++i)
        u = (u << 8) | static_cast<unsigned char>(b.at(off + i));
    return u;
}

ValueInfo decodeValue(const QByteArray &b, const Tlv &v)
{
    ValueInfo out;
    const int off = v.valueOff;
    const int len = v.len;
    switch (v.tag) {
    case 0x02: { // INTEGER
        out.type = QStringLiteral("INTEGER");
        if (len < 1 || len > 8) {
            out.display = QStringLiteral("0x%1").arg(hexPreview(b, off, len));
            break;
        }
        quint64 u = bytesToUint(b, off, len);
        if (len < 8 && (static_cast<unsigned char>(b.at(off)) & 0x80))
            u |= (~quint64(0)) << (len * 8);
        out.display = QString::number(static_cast<qint64>(u));
        break;
    }
    case 0x04: { // OCTET STRING
        out.type = QStringLiteral("OCTET STRING");
        bool printable = len > 0;
        for (int i = 0; i < len; ++i) {
            const int c = static_cast<unsigned char>(b.at(off + i));
            if (!((c >= 0x20 && c < 0x7f) || c == '\r' || c == '\n' || c == '\t')) {
                printable = false;
                break;
            }
        }
        if (printable) {
            const QString text = QString::fromUtf8(b.constData() + off, qMin(len, 4096));
            out.display = quotedText(text) + QStringLiteral(" (%1 字节)").arg(len);
        } else if (len == 0) {
            out.display = QStringLiteral("\"\" (0 字节)");
        } else {
            out.display = QStringLiteral("hex: %1 (%2 字节)").arg(hexPreview(b, off, len)).arg(len);
        }
        break;
    }
    case 0x05:
        out.type = QStringLiteral("NULL");
        out.display = len == 0 ? QStringLiteral("NULL")
                               : QStringLiteral("NULL (非空 %1 字节)").arg(len);
        break;
    case 0x06: { // OBJECT IDENTIFIER
        out.type = QStringLiteral("OID");
        const QString oid = oidToString(b, off, len);
        const QString label = oidLabel(oid);
        out.display = oid.isEmpty() ? QStringLiteral("无效 OID (%1 字节)").arg(len)
                                    : (label.isEmpty() ? oid : QStringLiteral("%1 (%2)").arg(oid, label));
        break;
    }
    case 0x40: { // IpAddress
        out.type = QStringLiteral("IpAddress");
        if (len == 4) {
            out.display = QStringLiteral("%1.%2.%3.%4")
                .arg(static_cast<unsigned char>(b.at(off)))
                .arg(static_cast<unsigned char>(b.at(off + 1)))
                .arg(static_cast<unsigned char>(b.at(off + 2)))
                .arg(static_cast<unsigned char>(b.at(off + 3)));
        } else {
            out.display = QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        }
        break;
    }
    case 0x41:
        out.type = QStringLiteral("Counter32");
        out.display = len >= 1 && len <= 5 ? QString::number(bytesToUint(b, off, len))
                                           : QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        break;
    case 0x42:
        out.type = QStringLiteral("Gauge32");
        out.display = len >= 1 && len <= 5 ? QString::number(bytesToUint(b, off, len))
                                           : QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        break;
    case 0x43: {
        out.type = QStringLiteral("TimeTicks");
        if (len >= 1 && len <= 5) {
            const quint32 ticks = quint32(bytesToUint(b, off, len));
            out.display = QStringLiteral("%1 (%2)").arg(ticks).arg(formatTicks(ticks));
        } else {
            out.display = QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        }
        break;
    }
    case 0x44:
        out.type = QStringLiteral("Opaque");
        out.display = QStringLiteral("hex: %1 (%2 字节)").arg(hexPreview(b, off, len)).arg(len);
        break;
    case 0x45:
        out.type = QStringLiteral("NsapAddress");
        out.display = QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        break;
    case 0x46: { // Counter64
        out.type = QStringLiteral("Counter64");
        if (len >= 1 && len <= 8) {
            out.display = QString::number(bytesToUint(b, off, len));
        } else if (len == 9 && static_cast<unsigned char>(b.at(off)) == 0) {
            out.display = QString::number(bytesToUint(b, off + 1, 8));
        } else {
            out.display = QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        }
        break;
    }
    case 0x47:
        out.type = QStringLiteral("UInteger32");
        out.display = len >= 1 && len <= 5 ? QString::number(bytesToUint(b, off, len))
                                           : QStringLiteral("hex: %1").arg(hexPreview(b, off, len));
        break;
    case 0x80:
        out.type = QStringLiteral("noSuchObject");
        out.display = QStringLiteral("noSuchObject");
        break;
    case 0x81:
        out.type = QStringLiteral("noSuchInstance");
        out.display = QStringLiteral("noSuchInstance");
        break;
    case 0x82:
        out.type = QStringLiteral("endOfMibView");
        out.display = QStringLiteral("endOfMibView");
        break;
    default:
        out.type = QStringLiteral("Tag 0x%1").arg(v.tag, 2, 16, QLatin1Char('0')).toUpper();
        out.display = QStringLiteral("hex: %1 (%2 字节)").arg(hexPreview(b, off, len)).arg(len);
        break;
    }
    return out;
}

struct VarBind {
    QString oid;
    QString label;
    QString type;
    QString value;
};

bool parseVarBindList(const QByteArray &b, const Tlv &list, QVector<VarBind> &out,
                      int &total, bool &truncated)
{
    if (list.tag != 0x30)
        return false;
    int p = list.valueOff;
    while (p < list.end) {
        Tlv vb;
        if (!readTlv(b, p, list.end, vb) || vb.tag != 0x30)
            return false;
        int q = vb.valueOff;
        Tlv oidTlv;
        if (!readTlv(b, q, vb.end, oidTlv) || oidTlv.tag != 0x06 || oidTlv.len <= 0)
            return false;
        const QString oid = oidToString(b, oidTlv.valueOff, oidTlv.len);
        if (oid.isEmpty())
            return false;
        Tlv valTlv;
        if (!readTlv(b, q, vb.end, valTlv) || !isSnmpValueTag(valTlv.tag))
            return false;
        if (q != vb.end)
            return false;
        ++total;
        if (out.size() < 64) {
            VarBind item;
            item.oid = oid;
            item.label = oidLabel(oid);
            const ValueInfo vi = decodeValue(b, valTlv);
            item.type = vi.type;
            item.value = vi.display;
            out.append(item);
        } else {
            truncated = true;
        }
    }
    return p == list.end;
}

QString pduName(int tag)
{
    switch (tag) {
    case 0xA0: return QStringLiteral("GetRequest");
    case 0xA1: return QStringLiteral("GetNextRequest");
    case 0xA2: return QStringLiteral("Response");
    case 0xA3: return QStringLiteral("SetRequest");
    case 0xA4: return QStringLiteral("Trap");
    case 0xA5: return QStringLiteral("GetBulkRequest");
    case 0xA6: return QStringLiteral("InformRequest");
    case 0xA7: return QStringLiteral("SNMPv2-Trap");
    case 0xA8: return QStringLiteral("Report");
    default: return QStringLiteral("PDU 0x%1").arg(tag, 2, 16, QLatin1Char('0')).toUpper();
    }
}

QString errorStatusName(qint64 v)
{
    switch (v) {
    case 0: return QStringLiteral("noError");
    case 1: return QStringLiteral("tooBig");
    case 2: return QStringLiteral("noSuchName");
    case 3: return QStringLiteral("badValue");
    case 4: return QStringLiteral("readOnly");
    case 5: return QStringLiteral("genErr");
    case 6: return QStringLiteral("noAccess");
    case 7: return QStringLiteral("wrongType");
    case 8: return QStringLiteral("wrongLength");
    case 9: return QStringLiteral("wrongEncoding");
    case 10: return QStringLiteral("wrongValue");
    case 11: return QStringLiteral("noCreation");
    case 12: return QStringLiteral("inconsistentValue");
    case 13: return QStringLiteral("resourceUnavailable");
    case 14: return QStringLiteral("commitFailed");
    case 15: return QStringLiteral("undoFailed");
    case 16: return QStringLiteral("authorizationError");
    case 17: return QStringLiteral("notWritable");
    case 18: return QStringLiteral("inconsistentName");
    default: return QStringLiteral("status %1").arg(v);
    }
}

QString genericTrapName(qint64 v)
{
    switch (v) {
    case 0: return QStringLiteral("coldStart");
    case 1: return QStringLiteral("warmStart");
    case 2: return QStringLiteral("linkDown");
    case 3: return QStringLiteral("linkUp");
    case 4: return QStringLiteral("authenticationFailure");
    case 5: return QStringLiteral("egpNeighborLoss");
    case 6: return QStringLiteral("enterpriseSpecific");
    default: return QStringLiteral("trap %1").arg(v);
    }
}

struct PduInfo {
    int tag = 0;
    QString name;
    qint64 requestId = 0;
    qint64 errorStatus = 0;
    qint64 errorIndex = 0;
    qint64 nonRepeaters = 0;
    qint64 maxRepetitions = 0;
    bool isV1Trap = false;
    QString enterpriseOid;
    QString enterpriseLabel;
    QString agentAddr;
    qint64 genericTrap = 0;
    qint64 specificTrap = 0;
    quint64 timeStamp = 0;
    int totalVarBinds = 0;
    bool varBindsTruncated = false;
    QVector<VarBind> varBinds;
};

bool parsePdu(const QByteArray &b, const Tlv &pdu, PduInfo &out)
{
    if (pdu.tag < 0xA0 || pdu.tag > 0xA8)
        return false;
    out.tag = pdu.tag;
    out.name = pduName(pdu.tag);
    int p = pdu.valueOff;

    if (pdu.tag == 0xA4) { // SNMPv1 Trap
        out.isV1Trap = true;
        Tlv ent;
        if (!readTlv(b, p, pdu.end, ent) || ent.tag != 0x06 || ent.len <= 0)
            return false;
        out.enterpriseOid = oidToString(b, ent.valueOff, ent.len);
        if (out.enterpriseOid.isEmpty())
            return false;
        out.enterpriseLabel = oidLabel(out.enterpriseOid);
        Tlv agent;
        if (!readTlv(b, p, pdu.end, agent) || agent.tag != 0x40 || agent.len != 4)
            return false;
        out.agentAddr = QStringLiteral("%1.%2.%3.%4")
            .arg(static_cast<unsigned char>(b.at(agent.valueOff)))
            .arg(static_cast<unsigned char>(b.at(agent.valueOff + 1)))
            .arg(static_cast<unsigned char>(b.at(agent.valueOff + 2)))
            .arg(static_cast<unsigned char>(b.at(agent.valueOff + 3)));
        if (!readSignedInt(b, p, pdu.end, out.genericTrap)
            || !readSignedInt(b, p, pdu.end, out.specificTrap)
            || !readUnsigned(b, p, pdu.end, 0x43, out.timeStamp))
            return false;
    } else {
        if (!readSignedInt(b, p, pdu.end, out.requestId))
            return false;
        if (pdu.tag == 0xA5) { // GetBulkRequest
            if (!readSignedInt(b, p, pdu.end, out.nonRepeaters)
                || !readSignedInt(b, p, pdu.end, out.maxRepetitions))
                return false;
        } else {
            if (!readSignedInt(b, p, pdu.end, out.errorStatus)
                || !readSignedInt(b, p, pdu.end, out.errorIndex))
                return false;
        }
    }

    Tlv list;
    if (!readTlv(b, p, pdu.end, list) || !parseVarBindList(b, list, out.varBinds,
                                                           out.totalVarBinds,
                                                           out.varBindsTruncated))
        return false;
    return p == pdu.end;
}

struct SnmpInfo {
    int version = 0;
    QString versionName;
    QByteArray community;
    bool isV3 = false;
    qint64 msgId = 0;
    qint64 msgMaxSize = 0;
    int msgFlags = 0;
    qint64 securityModel = 0;
    QString engineIdHex;
    QString userName;
    bool encrypted = false;
    int encryptedLen = 0;
    bool hasPdu = false;
    PduInfo pdu;
};

bool parseSnmpMessage(const QByteArray &b, SnmpInfo &out)
{
    int pos = 0;
    Tlv top;
    if (!readTlv(b, pos, b.size(), top) || top.tag != 0x30 || top.end != b.size())
        return false;
    int p = top.valueOff;
    Tlv ver;
    if (!readTlv(b, p, top.end, ver) || ver.tag != 0x02 || ver.len < 1 || ver.len > 4)
        return false;
    qint64 version = 0;
    for (int i = 0; i < ver.len; ++i)
        version = (version << 8) | static_cast<unsigned char>(b.at(ver.valueOff + i));
    if (version != 0 && version != 1 && version != 3)
        return false;
    out.version = int(version);

    if (version == 0 || version == 1) {
        out.versionName = version == 0 ? QStringLiteral("SNMPv1") : QStringLiteral("SNMPv2c");
        Tlv community;
        if (!readTlv(b, p, top.end, community) || community.tag != 0x04 || community.len > 255)
            return false;
        out.community = b.mid(community.valueOff, community.len);
        Tlv pdu;
        if (!readTlv(b, p, top.end, pdu))
            return false;
        if (!parsePdu(b, pdu, out.pdu))
            return false;
        if (p != top.end)
            return false;
        out.hasPdu = true;
        return true;
    }

    // SNMPv3
    out.isV3 = true;
    out.versionName = QStringLiteral("SNMPv3");
    Tlv global;
    if (!readTlv(b, p, top.end, global) || global.tag != 0x30)
        return false;
    int g = global.valueOff;
    Tlv flags;
    if (!readSignedInt(b, g, global.end, out.msgId)
        || !readSignedInt(b, g, global.end, out.msgMaxSize)
        || !readTlv(b, g, global.end, flags) || flags.tag != 0x04 || flags.len != 1
        || !readSignedInt(b, g, global.end, out.securityModel))
        return false;
    if (g != global.end)
        return false;
    out.msgFlags = static_cast<unsigned char>(b.at(flags.valueOff));

    Tlv secParams;
    if (!readTlv(b, p, top.end, secParams) || secParams.tag != 0x04 || secParams.len > 4096)
        return false;
    if (out.securityModel == 3) { // USM
        int sp = secParams.valueOff;
        Tlv usm;
        if (!readTlv(b, sp, secParams.end, usm) || usm.tag != 0x30 || usm.end != secParams.end)
            return false;
        int q = usm.valueOff;
        Tlv engineId, userName, authParams, privParams;
        qint64 engineBoots = 0, engineTime = 0;
        if (!readTlv(b, q, usm.end, engineId) || engineId.tag != 0x04 || engineId.len > 64
            || !readSignedInt(b, q, usm.end, engineBoots)
            || !readSignedInt(b, q, usm.end, engineTime)
            || !readTlv(b, q, usm.end, userName) || userName.tag != 0x04 || userName.len > 255
            || !readTlv(b, q, usm.end, authParams) || authParams.tag != 0x04
            || !readTlv(b, q, usm.end, privParams) || privParams.tag != 0x04
            || q != usm.end)
            return false;
        out.engineIdHex = hexPreview(b, engineId.valueOff, engineId.len, 32);
        out.userName = safeText(b.mid(userName.valueOff, userName.len), 255);
    }

    Tlv data;
    if (!readTlv(b, p, top.end, data))
        return false;
    if (data.tag == 0x30) { // plaintext ScopedPDU
        int q = data.valueOff;
        Tlv ctxEngine, ctxName;
        if (!readTlv(b, q, data.end, ctxEngine) || ctxEngine.tag != 0x04
            || !readTlv(b, q, data.end, ctxName) || ctxName.tag != 0x04)
            return false;
        Tlv pdu;
        if (!readTlv(b, q, data.end, pdu) || !parsePdu(b, pdu, out.pdu) || q != data.end)
            return false;
        out.hasPdu = true;
    } else if (data.tag == 0x04) { // encryptedPDU
        out.encrypted = true;
        out.encryptedLen = data.len;
    } else {
        return false;
    }
    return p == top.end;
}

} // namespace

bool looksLikeSnmp(const QByteArray &raw)
{
    if (raw.size() < 20 || static_cast<unsigned char>(raw.at(0)) != 0x30)
        return false;
    SnmpInfo info;
    return parseSnmpMessage(raw, info);
}

void parseSnmp(const QByteArray &raw, quint16 sport, quint16 dport,
               PacketRecord &rec, PktCount &stats)
{
    Q_UNUSED(sport);
    Q_UNUSED(dport);
    SnmpInfo info;
    if (!parseSnmpMessage(raw, info))
        return;

    rec.proto = QStringLiteral("SNMP");
    ++stats.n_snmp;

    DetailGroup g{"SNMP", {}};
    g.lines << QStringLiteral("版本: %1 (%2)").arg(info.versionName).arg(info.version);
    if (info.isV3) {
        g.lines << QStringLiteral("消息 ID: %1").arg(info.msgId)
                << QStringLiteral("最大消息长度: %1").arg(info.msgMaxSize)
                << QStringLiteral("标志: 0x%1").arg(info.msgFlags, 2, 16, QLatin1Char('0'))
                << QStringLiteral("安全模型: %1").arg(info.securityModel);
        if (!info.userName.isEmpty())
            g.lines << QStringLiteral("USM 用户名: %1").arg(info.userName);
        if (!info.engineIdHex.isEmpty())
            g.lines << QStringLiteral("引擎 ID: %1").arg(info.engineIdHex);
        if (info.encrypted)
            g.lines << QStringLiteral("内容: 加密的 ScopedPDU（%1 字节，需 USM 密钥解密）")
                           .arg(info.encryptedLen);
    } else {
        g.lines << QStringLiteral("团体名 (Community): %1")
                       .arg(info.community.isEmpty() ? QStringLiteral("\"\"")
                                                     : quotedText(QString::fromUtf8(info.community), 128));
    }

    QStringList infoParts;
    infoParts << info.versionName;
    if (info.hasPdu) {
        const PduInfo &pdu = info.pdu;
        const QString tagHex = QStringLiteral("%1").arg(pdu.tag, 2, 16, QLatin1Char('0')).toUpper();
        g.lines << QStringLiteral("PDU 类型: %1 (0x%2)").arg(pdu.name, tagHex);
        if (pdu.isV1Trap) {
            g.lines << QStringLiteral("Enterprise: %1%2")
                           .arg(pdu.enterpriseOid,
                                pdu.enterpriseLabel.isEmpty() ? QString()
                                                              : QStringLiteral(" (%1)").arg(pdu.enterpriseLabel))
                    << QStringLiteral("Agent 地址: %1").arg(pdu.agentAddr)
                    << QStringLiteral("Generic Trap: %1 (%2)")
                           .arg(genericTrapName(pdu.genericTrap)).arg(pdu.genericTrap)
                    << QStringLiteral("Specific Trap: %1").arg(pdu.specificTrap)
                    << QStringLiteral("时间戳: %1 (%2)")
                           .arg(pdu.timeStamp).arg(formatTicks(quint32(pdu.timeStamp)));
            infoParts << pdu.name << QStringLiteral("generic=%1").arg(genericTrapName(pdu.genericTrap));
        } else {
            g.lines << QStringLiteral("请求 ID: %1").arg(pdu.requestId);
            if (pdu.tag == 0xA5) {
                g.lines << QStringLiteral("Non-repeaters: %1").arg(pdu.nonRepeaters)
                        << QStringLiteral("Max-repetitions: %1").arg(pdu.maxRepetitions);
                infoParts << pdu.name << QStringLiteral("req=%1").arg(pdu.requestId);
            } else {
                g.lines << QStringLiteral("错误状态: %1 (%2)")
                               .arg(errorStatusName(pdu.errorStatus)).arg(pdu.errorStatus)
                        << QStringLiteral("错误索引: %1").arg(pdu.errorIndex);
                infoParts << pdu.name << QStringLiteral("req=%1").arg(pdu.requestId);
                if (pdu.errorStatus != 0)
                    infoParts << QStringLiteral("error=%1").arg(errorStatusName(pdu.errorStatus));
            }
        }
        g.lines << QStringLiteral("变量绑定: %1 个").arg(pdu.totalVarBinds);
        infoParts << QStringLiteral("%1 个变量").arg(pdu.totalVarBinds);

        if (!pdu.varBinds.isEmpty()) {
            const VarBind &first = pdu.varBinds.first();
            const QString key = first.label.isEmpty() ? first.oid : first.label;
            QString val = first.value;
            if (val.size() > 48)
                val = val.left(46) + QChar(0x2026);
            infoParts << QStringLiteral("%1=%2").arg(key, val);
        }
        if (!pdu.isV1Trap && pdu.totalVarBinds == 0 && pdu.errorStatus != 0)
            infoParts << errorStatusName(pdu.errorStatus);

        for (int i = 0; i < pdu.varBinds.size(); ++i) {
            const VarBind &vb = pdu.varBinds.at(i);
            DetailGroup vg;
            vg.title = QStringLiteral("变量绑定 #%1").arg(i + 1);
            vg.lines << QStringLiteral("OID: %1").arg(vb.oid);
            if (!vb.label.isEmpty())
                vg.lines << QStringLiteral("名称: %1").arg(vb.label);
            vg.lines << QStringLiteral("类型: %1").arg(vb.type)
                     << QStringLiteral("值: %1").arg(vb.value);
            rec.details.append(vg);
        }
        if (pdu.varBindsTruncated || pdu.totalVarBinds > pdu.varBinds.size()) {
            DetailGroup more{"变量绑定", {}};
            more.lines << QStringLiteral("其余 %1 个变量绑定未展开（仅显示前 %2 个）")
                              .arg(pdu.totalVarBinds - pdu.varBinds.size())
                              .arg(pdu.varBinds.size());
            rec.details.append(more);
        }
    } else if (info.encrypted) {
        infoParts << QStringLiteral("加密 ScopedPDU（%1 字节）").arg(info.encryptedLen);
        if (!info.userName.isEmpty())
            infoParts << QStringLiteral("user=%1").arg(info.userName);
    }
    g.lines << QStringLiteral("报文长度: %1 字节").arg(raw.size());
    rec.details.prepend(g);
    rec.info = truncateForInfo(infoParts.join(QStringLiteral(" · ")), 160);
}

} // namespace proto
