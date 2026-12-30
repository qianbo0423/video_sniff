#include <QCoreApplication>
#include "packetmodel.h"

#include <QFont>
#include <algorithm>
#include <utility>

PacketModel::PacketModel(QObject *parent)
    : QAbstractTableModel(parent)
{
}

int PacketModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_visible.size();
}

int PacketModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColCount;
}

QVariant PacketModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= m_visible.size())
        return QVariant();

    const PacketRecord &r = m_records.at(m_visible.at(index.row()));
    const int col = index.column();

    switch (role) {
    case Qt::DisplayRole:
        switch (col) {
        case ColNo: return r.index;
        case ColTime: return r.timestamp.toString("HH:mm:ss.zzz");
        case ColLen: return r.len;
        case ColSrcMac: return r.srcMac;
        case ColDstMac: return r.dstMac;
        case ColProto: return r.proto;
        case ColSrcIp: return r.srcIp;
        case ColDstIp: return r.dstIp;
        case ColProcess: return r.processName.isEmpty() ? QCoreApplication::translate("Sniff", "未知") : r.processName;
        case ColPid: return r.processId ? QString::number(r.processId) : QStringLiteral("-");
        case ColDirection:
            switch (r.direction) {
            case PacketRecord::Outgoing: return QCoreApplication::translate("Sniff", "发送");
            case PacketRecord::Incoming: return QCoreApplication::translate("Sniff", "接收");
            case PacketRecord::Local: return QCoreApplication::translate("Sniff", "本机");
            default: return QStringLiteral("-");
            }
        default: return QVariant();
        }
    case Qt::BackgroundRole:
        return col == ColProto ? QVariant(protoBgColor(r.proto)) : QVariant();
    case Qt::ForegroundRole:
        return col == ColProto ? QVariant(protoFgColor(r.proto)) : QVariant();
    case Qt::ToolTipRole:
        if (col == ColProto && (!r.service.isEmpty() || !r.rtp.codec.isEmpty())) {
            QStringList labels;
            if (!r.service.isEmpty()) labels << r.service;
            if (r.service != r.proto) labels << r.proto;
            if (!r.rtp.codec.isEmpty()) labels << r.rtp.codec;
            return labels.join(" / ");
        }
        if ((col == ColProcess || col == ColPid) && !r.processPath.isEmpty())
            return r.processPath;
        if (col == ColTime)
            return r.timestamp.toString("yyyy-MM-dd HH:mm:ss.zzz");
        return QCoreApplication::translate("Sniff", "帧长度 %1 字节，捕获 %2 字节").arg(r.len).arg(r.capLen);
    case Qt::TextAlignmentRole:
        if (col == ColNo || col == ColLen)
            return int(Qt::AlignCenter);
        if (col == ColProto)
            return int(Qt::AlignCenter);
        return int(Qt::AlignVCenter | Qt::AlignLeft);
    case Qt::FontRole:
        if (col == ColProto) {
            QFont f;
            f.setBold(true);
            return f;
        }
        return QVariant();
    default:
        return QVariant();
    }
}

QVariant PacketModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return QAbstractTableModel::headerData(section, orientation, role);

    switch (section) {
    case ColProcess: return QCoreApplication::translate("Sniff", "本机进程");
    case ColPid: return "PID";
    case ColDirection: return QCoreApplication::translate("Sniff", "方向");
    case ColNo: return QCoreApplication::translate("Sniff", "编号");
    case ColTime: return QCoreApplication::translate("Sniff", "时间");
    case ColLen: return QCoreApplication::translate("Sniff", "长度");
    case ColSrcMac: return QCoreApplication::translate("Sniff", "源 MAC 地址");
    case ColDstMac: return QCoreApplication::translate("Sniff", "目的 MAC 地址");
    case ColProto: return QCoreApplication::translate("Sniff", "协议");
    case ColSrcIp: return QCoreApplication::translate("Sniff", "源 IP 地址");
    case ColDstIp: return QCoreApplication::translate("Sniff", "目的 IP 地址");
    default: return QVariant();
    }
}

void PacketModel::clear()
{
    beginResetModel();
    m_plan = {};
    m_records.clear();
    m_visible.clear();
    m_filter = m_excludeFilter = FilterAll;
    m_sessionKey.clear();
    m_sessionLabel.clear();
    endResetModel();
}

void PacketModel::appendBatch(QVector<PacketRecord> batch)
{
    if (batch.isEmpty())
        return;

    const bool noFilter = (!m_plan.hasView() && m_filter == FilterAll && m_sessionKey.isEmpty()
                           && m_excludeFilter == FilterAll);
    const int firstVisible = m_visible.size();
    QVector<int> newVisible;
    newVisible.reserve(noFilter ? batch.size() : 0);

    for (PacketRecord &r : batch) {
        const int idx = m_records.size();
        m_records.append(std::move(r));
        if (noFilter || matches(m_records.at(idx)))
            newVisible.append(idx);
    }

    if (!newVisible.isEmpty()) {
        beginInsertRows(QModelIndex(), firstVisible, firstVisible + newVisible.size() - 1);
        m_visible += newVisible;
        endInsertRows();
    }
}

const PacketRecord *PacketModel::recordAt(int row) const
{
    if (row < 0 || row >= m_visible.size())
        return nullptr;
    return &m_records.at(m_visible.at(row));
}

bool PacketModel::cardMatches(Filter filter, const PacketRecord &r)
{
    switch (filter) {
    case FilterAll:    return true;
    case FilterTcp:    return r.transport == QLatin1String("TCP");
    case FilterUdp:    return r.transport == QLatin1String("UDP");
    case FilterHttp:   return r.proto == QLatin1String("HTTP");
    case FilterHttps:  return r.proto == QLatin1String("HTTPS") || r.proto == QLatin1String("TLS");
    case FilterRtp:    return r.proto == QLatin1String("RTP");
    case FilterRtcp:   return r.proto == QLatin1String("RTCP");
    case FilterRtsp:   return r.proto == QLatin1String("RTSP");
    case FilterSip:    return r.proto == QLatin1String("SIP");
    case FilterSoap: return r.soap;
    case FilterMiracast: return r.service=="Miracast";
    case FilterOnvif:  return r.proto == QLatin1String("ONVIF");
    case FilterVideo:  return r.proto == "RTP" || r.proto == "RTCP" || r.proto == "RTSP";
    case FilterDlna:   return r.proto == QLatin1String("DLNA") || r.proto == "SSDP";
    case FilterSnmp:   return r.proto == QLatin1String("SNMP");
    case FilterIcmp:   return r.transport == QLatin1String("ICMP");
    case FilterIcmp6:  return r.transport == QLatin1String("ICMPv6");
    case FilterArp:    return r.transport == QLatin1String("ARP");
    case FilterIpv4:   return r.ipVersion == 4;
    case FilterIpv6:   return r.ipVersion == 6;
    case FilterOther:  return r.proto == QLatin1String("OTHER");
    default:           return true;
    }
}

bool PacketModel::matchesCard(const PacketRecord &r) const
{
    return cardMatches(m_filter, r);
}

bool PacketModel::matches(const PacketRecord &r) const
{
    if (m_excludeFilter != FilterAll && cardMatches(m_excludeFilter, r))
        return false;
    if (!m_plan.matches(r) || !matchesCard(r))
        return false;
    if (!m_sessionKey.isEmpty())
        return sessionKey(r) == m_sessionKey;
    return true;
}

void PacketModel::rebuildVisible()
{
    beginResetModel();
    m_visible.clear();
    if (!m_plan.hasView() && m_filter == FilterAll && m_sessionKey.isEmpty() && m_excludeFilter == FilterAll) {
        m_visible.reserve(m_records.size());
        for (int i = 0; i < m_records.size(); ++i)
            m_visible.append(i);
    } else {
        for (int i = 0; i < m_records.size(); ++i) {
            if (matches(m_records.at(i)))
                m_visible.append(i);
        }
    }
    endResetModel();
}

// A statistics card represents the whole capture, regardless of the current view.
int PacketModel::visibleRow(int recordIndex) const
{
    const auto it = std::lower_bound(m_visible.cbegin(), m_visible.cend(), recordIndex);
    return it != m_visible.cend() && *it == recordIndex ? int(it - m_visible.cbegin()) : -1;
}

void PacketModel::showCategory(Filter filter, const nl::Plan &plan)
{
    m_plan = plan;
    m_sessionKey.clear();
    m_sessionLabel.clear();
    m_excludeFilter = FilterAll;
    m_filter = filter;
    rebuildVisible();
}

void PacketModel::setFilter(Filter filter)
{
    if (m_filter == filter)
        return;
    m_filter = filter;
    rebuildVisible();
}

void PacketModel::setExcludeFilter(Filter filter)
{
    if (m_excludeFilter == filter)
        return;
    m_excludeFilter = filter;
    rebuildVisible();
}

void PacketModel::setSessionFilter(const QString &key, const QString &label)
{
    if (key.isEmpty() || (m_sessionKey == key && m_sessionLabel == label))
        return;
    m_sessionKey = key;
    m_sessionLabel = label;
    rebuildVisible();
}

void PacketModel::clearSessionFilter()
{
    if (m_sessionKey.isEmpty())
        return;
    m_sessionKey.clear();
    m_sessionLabel.clear();
    rebuildVisible();
}

QString PacketModel::sessionKey(const PacketRecord &r)
{
    if (r.srcIp.isEmpty() || r.dstIp.isEmpty())
        return QString();
    const QString transport = r.transport.isEmpty() ? r.proto : r.transport;
    const bool withPorts = (r.transport == QLatin1String("TCP") || r.transport == QLatin1String("UDP"));
    auto endpoint = [withPorts](const QString &ip, quint16 port) {
        return withPorts ? QStringLiteral("%1:%2").arg(ip).arg(port) : ip;
    };
    QString a = endpoint(r.srcIp, r.srcPort);
    QString b = endpoint(r.dstIp, r.dstPort);
    if (a > b)
        std::swap(a, b);
    return transport + QLatin1Char('|') + a + QLatin1Char('|') + b;
}

QString PacketModel::sessionLabel(const PacketRecord &r)
{
    if (r.srcIp.isEmpty() || r.dstIp.isEmpty())
        return QString();
    const QString transport = r.transport.isEmpty() ? r.proto : r.transport;
    const bool withPorts = (r.transport == QLatin1String("TCP") || r.transport == QLatin1String("UDP"));
    auto endpoint = [withPorts](const QString &ip, quint16 port) {
        return withPorts ? QStringLiteral("%1:%2").arg(ip).arg(port) : ip;
    };
    return QStringLiteral("%1 %2 \u2194 %3")
        .arg(transport, endpoint(r.srcIp, r.srcPort), endpoint(r.dstIp, r.dstPort));
}

QString PacketModel::filterLabel(Filter filter)
{
    switch (filter) {
    case FilterAll:   return QString();
    case FilterTcp:   return QStringLiteral("TCP");
    case FilterUdp:   return QStringLiteral("UDP");
    case FilterHttp:  return QStringLiteral("HTTP");
    case FilterHttps: return QStringLiteral("HTTPS");
    case FilterRtp:   return QStringLiteral("RTP");
    case FilterRtcp:  return QStringLiteral("RTCP");
    case FilterRtsp:  return QStringLiteral("RTSP");
    case FilterSip:   return QStringLiteral("SIP");
    case FilterSoap: return QStringLiteral("SOAP");
    case FilterMiracast: return QStringLiteral("Miracast");
    case FilterOnvif: return QStringLiteral("ONVIF");
    case FilterVideo: return QCoreApplication::translate("Sniff", "视频候选 RTP/RTCP/RTSP");
    case FilterDlna:  return QStringLiteral("DLNA");
    case FilterSnmp:  return QStringLiteral("SNMP");
    case FilterIcmp:  return QStringLiteral("ICMP");
    case FilterIcmp6: return QStringLiteral("ICMPv6");
    case FilterArp:   return QStringLiteral("ARP");
    case FilterIpv4:  return QStringLiteral("IPv4");
    case FilterIpv6:  return QStringLiteral("IPv6");
    case FilterOther: return QCoreApplication::translate("Sniff", "其他");
    default:          return QString();
    }
}

QColor PacketModel::protoBgColor(const QString &proto)
{
    if (proto == "TCP")    return QColor(38, 56, 74);
    if (proto == "UDP")    return QColor(62, 48, 88);
    if (proto == "HTTP")   return QColor(74, 62, 34);
    if (proto == "HTTPS")  return QColor(28, 76, 82);
    if (proto == "TLS")    return QColor(36, 66, 78);
    if (proto == "RTP")    return QColor(30, 84, 72);
    if (proto == "RTCP")   return QColor(24, 92, 100);
    if (proto == "RTSP")   return QColor(92, 58, 28);
    if (proto == "SIP")    return QColor(88, 44, 96);
    if (proto == "ONVIF")  return QColor(40, 72, 108);
    if (proto == "DLNA")   return QColor(70, 58, 92);
    if (proto == "SNMP")   return QColor(66, 82, 38);
    if (proto == "ICMP")   return QColor(34, 76, 92);
    if (proto == "ICMPv6") return QColor(42, 82, 48);
    if (proto == "ARP")    return QColor(82, 44, 56);
    if (proto == "IPv4")   return QColor(44, 54, 50);
    if (proto == "IPv6")   return QColor(48, 58, 82);
    return QColor(50, 52, 56);
}

QColor PacketModel::protoFgColor(const QString &proto)
{
    if (proto == "TCP")    return QColor(168, 210, 255);
    if (proto == "UDP")    return QColor(210, 180, 255);
    if (proto == "HTTP")   return QColor(255, 224, 130);
    if (proto == "HTTPS")  return QColor(136, 232, 226);
    if (proto == "TLS")    return QColor(148, 214, 226);
    if (proto == "RTP")    return QColor(140, 240, 196);
    if (proto == "RTCP")   return QColor(130, 232, 255);
    if (proto == "RTSP")   return QColor(255, 196, 140);
    if (proto == "SIP")    return QColor(232, 168, 255);
    if (proto == "ONVIF")  return QColor(154, 204, 255);
    if (proto == "DLNA")   return QColor(214, 184, 255);
    if (proto == "SNMP")   return QColor(220, 240, 140);
    if (proto == "ICMP")   return QColor(130, 224, 255);
    if (proto == "ICMPv6") return QColor(154, 240, 154);
    if (proto == "ARP")    return QColor(255, 170, 190);
    if (proto == "IPv4")   return QColor(190, 228, 210);
    if (proto == "IPv6")   return QColor(174, 196, 255);
    return QColor(200, 203, 208);
}
