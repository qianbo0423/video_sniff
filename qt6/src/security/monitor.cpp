#include "monitor.h"
#include <QHostAddress>

namespace security {
void Monitor::append(const PacketRecord &packet)
{
    const int row = processed++;
    const auto length = qMax(0, packet.len);
    bytes += length;
    const auto second = packet.timestamp.toSecsSinceEpoch();
    if (packet.timestamp.isValid()) {
        traffic[second] += length;
        while (traffic.firstKey() <= traffic.lastKey() - seconds)
            traffic.erase(traffic.begin());
    }

    auto observe = [&](const QString &ip, bool source) -> Asset * {
        if (ip.isEmpty()) return nullptr;
        auto it = assets.find(ip);
        if (it == assets.end()) {
            const QHostAddress address(ip);
            if (address.isNull() || address.isMulticast() || address.isBroadcast()
                || address == QHostAddress::AnyIPv4 || address == QHostAddress::AnyIPv6)
                return nullptr;
            it = assets.insert(ip, Asset{});
        }
        Asset &asset = it.value();
        (source ? asset.sent : asset.received) += length;
        asset.lastRow = row;
        if (!packet.proto.isEmpty() && !asset.protocols.contains(packet.proto))
            asset.protocols.append(packet.proto);
        return &asset;
    };

    observe(packet.dstIp, false);
    Asset *sender = observe(packet.srcIp, true);
    if (!sender) return;
    auto record = [&](Rule rule) {
        Event &event = events[{packet.srcIp, rule}];
        const qint64 time = packet.timestamp.toMSecsSinceEpoch();
        if (!event.count) event.first = time;
        event.ip = packet.srcIp;
        event.rule = rule;
        ++event.count;
        event.row = row;
        event.last = time;
    };
    if (packet.parsedHttp) record(Http);
    if (packet.timestamp.isValid() && (packet.transport == "ICMP" || packet.transport == "ICMPv6")) {
        if (sender->second != second) {
            sender->second = second;
            sender->icmp = 0;
        }
        if (++sender->icmp == threshold) record(Icmp);
    }
}
}
