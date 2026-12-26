#include "processresolver.h"
#include <QNetworkInterface>
#include <QFileInfo>

SocketSnapshot ProcessResolver::collect()
{
    SocketSnapshot result;
    for (auto address : QNetworkInterface::allAddresses()) {
        address.setScopeId({});
        result.local.insert(address);
    }
    result.load();
    return result;
}

ProcessResolver::ProcessResolver()
    : pending(std::async(std::launch::async, collect))
{
    timer.start();
}

void ProcessResolver::resolve(PacketRecord &r)
{
    const bool tcp = r.transport == "TCP";
    if (!tcp && r.transport != "UDP")
        return;
    if (pending.valid() && pending.wait_for(std::chrono::seconds(0)) == std::future_status::ready)
        snapshot = pending.get();
    if (timer.elapsed() >= 1500)
        snapshot = {};
    if (!pending.valid() && timer.elapsed() >= 500) {
        pending = std::async(std::launch::async, collect);
        timer.restart();
    }
    if (snapshot.ports.isEmpty())
        return;

    const QHostAddress src(r.srcIp), dst(r.dstIp);
    const bool send = snapshot.local.contains(src) || src.isLoopback();
    const bool receive = snapshot.local.contains(dst) || dst.isLoopback();
    if (!send && !receive)
        return;
    // For local-to-local traffic attribute the sending endpoint only.
    r.direction = send ? (receive ? PacketRecord::Local : PacketRecord::Outgoing)
                       : PacketRecord::Incoming;
    const auto &address = send ? src : dst;
    const auto &peer = send ? dst : src;
    const auto it = snapshot.ports.constFind(send ? r.srcPort : r.dstPort);
    if (it == snapshot.ports.cend())
        return;
    const SocketSnapshot::Owner *owner = nullptr;
    for (const auto &entry : it.value()) {
        if (entry.tcp != tcp || entry.address.protocol() != address.protocol())
            continue;
        if (entry.address != address && entry.address != QHostAddress::AnyIPv4
            && entry.address != QHostAddress::AnyIPv6)
            continue;
        if (entry.peerPort && (entry.peerPort != (send ? r.dstPort : r.srcPort)
                               || entry.peer != peer))
            continue;
        if (!entry.owner.pid || (owner && owner->pid != entry.owner.pid))
            return;
        owner = &entry.owner;
    }
    if (owner) {
        r.processId = owner->pid;
        r.processPath = owner->path;
        r.processName = QFileInfo(owner->path).fileName();
    }
}
