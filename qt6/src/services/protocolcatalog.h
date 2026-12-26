#pragma once
#include <QStringList>
struct PacketRecord;

namespace catalog {
const QStringList &children(const QString &protocol);
const QStringList &related(const QString &protocol);
const QStringList &transports(const QString &protocol);
QStringList parents(const QString &child);

struct Selector {
    QString parent, child;
    bool active() const { return !child.isEmpty(); }
    bool matches(const PacketRecord &record) const;
};
}
