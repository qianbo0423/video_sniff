#pragma once

#include <QAbstractTableModel>
#include <QColor>
#include <QVector>

#include "packetcore.h"
#include "nlengine/nlengine.h"

class PacketModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Column {
        ColNo = 0,
        ColTime,
        ColLen,
        ColSrcMac,
        ColDstMac,
        ColProto,
        ColSrcIp,
        ColDstIp,
        ColProcess,
        ColPid,
        ColDirection,
        ColCount
    };

    // Display-only filter categories, one per statistics card at the bottom.
    enum Filter {
        FilterAll = 0,
        FilterTcp,
        FilterUdp,
        FilterHttp,
        FilterHttps,
        FilterRtp,
        FilterRtcp,
        FilterRtsp,
        FilterSip,
        FilterOnvif,
        FilterDlna,
        FilterSoap,
        FilterMiracast,
        FilterSnmp,
        FilterIcmp,
        FilterIcmp6,
        FilterArp,
        FilterIpv4,
        FilterIpv6,
        FilterOther,
        FilterVideo,
        FilterCount
    };

    explicit PacketModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    void clear();
    void setPlan(const nl::Plan &plan) { m_plan = plan; rebuildVisible(); }
    const nl::Plan &plan() const { return m_plan; }
    void appendBatch(QVector<PacketRecord> batch);
    const PacketRecord *recordAt(int row) const;

    void setFilter(Filter filter);
    void showCategory(Filter filter, const nl::Plan &plan = {});
    int visibleRow(int recordIndex) const;
    Filter filter() const { return m_filter; }
    // Exclude mode: hide records belonging to the given card category
    // (e.g. filter DLNA/SSDP noise out while everything else stays visible).
    void setExcludeFilter(Filter filter);
    Filter excludeFilter() const { return m_excludeFilter; }
    void clearExcludeFilter() { setExcludeFilter(FilterAll); }
    void setSessionFilter(const QString &key, const QString &label);
    void clearSessionFilter();
    bool hasSessionFilter() const { return !m_sessionKey.isEmpty(); }
    QString sessionFilterLabel() const { return m_sessionLabel; }
    static QString sessionKey(const PacketRecord &r);
    static QString sessionLabel(const PacketRecord &r);
    int totalRowCount() const { return m_records.size(); }
    static QString filterLabel(Filter filter);

    static QColor protoBgColor(const QString &proto);
    static QColor protoFgColor(const QString &proto);

private:
    static bool cardMatches(Filter filter, const PacketRecord &r);
    bool matches(const PacketRecord &r) const;
    bool matchesCard(const PacketRecord &r) const;
    void rebuildVisible();

    QVector<PacketRecord> m_records;
    QVector<int> m_visible; // indices into m_records, in display order
    nl::Plan m_plan;
    Filter m_filter = FilterAll;
    Filter m_excludeFilter = FilterAll;
    QString m_sessionKey;
    QString m_sessionLabel;

public:
    const QVector<PacketRecord> &records() const { return m_records; }
};
