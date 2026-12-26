#include "protocolcatalog.h"
#include "packetcore.h"
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>

namespace {
struct Entry {
    QStringList children, related, transport;
};
const QHash<QString,Entry> &entries()
{
    static const auto table = [] {
        QHash<QString,Entry> result;
        QFile file(":/protocols.json");
        if (!file.open(QIODevice::ReadOnly)) return result;
        const auto root = QJsonDocument::fromJson(file.readAll()).object();
        for (auto it = root.begin(); it != root.end(); ++it) {
            const auto obj = it.value().toObject();
            result.insert(it.key(), {obj["children"].toVariant().toStringList(),
                                     obj["related"].toVariant().toStringList(),
                                     obj["transport"].toVariant().toStringList()});
        }
        return result;
    }();
    return table;
}
const Entry &lookup(const QString &name)
{
    static const Entry empty;
    const auto &table = entries();
    auto it = table.constFind(name);
    return it == table.cend() ? empty : it.value();
}
}

const QStringList &catalog::children(const QString &p) { return lookup(p).children; }
const QStringList &catalog::related(const QString &p) { return lookup(p).related; }
const QStringList &catalog::transports(const QString &p) { return lookup(p).transport; }
QStringList catalog::parents(const QString &child)
{
    QStringList names;
    const auto &table = entries();
    for (auto it = table.cbegin(); it != table.cend(); ++it)
        if (it->children.contains(child)) names << it.key();
    names.sort();
    return names;
}

bool catalog::Selector::matches(const PacketRecord &r) const
{
    if (!active()) return true;
    if (parent=="Cast") return r.proto=="DLNA" || r.service=="Miracast";
    if (parent=="SOAP") return r.soap && (child=="session" || r.discovery);
    if (parent=="WS-Discovery") return r.discovery;
    if (parent=="SSDP") return r.ssdp;
    if (parent=="UPnP") return r.upnp && (child=="session" || (child=="SOAP" && r.soap)
        || (child=="SSDP" && r.ssdp));
    if (parent=="Miracast") {
        if (r.service!=parent) return false;
        return child=="session" || r.proto==child;
    }
    if (parent=="ONVIF" || parent=="DLNA") {
        if (r.proto!=parent) return false;
        if (child=="session") return true;
        if (child=="SOAP") return r.soap;
        if (child=="WS-Discovery") return r.discovery;
        if (child=="SSDP") return r.ssdp;
        return false;
    }
    if (parent == "GB28181") {
        if (r.service != parent) return false;
        if (child == "session") return true;
        if (child == "SIP") return r.proto == "SIP";
        if (child == "SDP") return Selector{"SIP","SDP"}.matches(r);
        return r.proto == child || (r.rtp.valid && r.rtp.codec == child);
    }
    if (parent == "RTP" && r.rtp.valid)
        return children(parent).contains(child) && r.rtp.codec == child;
    if (!parent.isEmpty() && r.proto != parent) return false;
    if (!children(r.proto).contains(child)) return false;
    for (const auto &group : r.details) {
        if (group.protocol == child) return true;
        for (const auto &nested : group.children)
            if (nested.protocol == child) return true;
    }
    return false;
}
