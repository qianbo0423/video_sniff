#include "redirectworker.h"

#include <QDateTime>
#include <QHostAddress>
#include <QRegularExpression>
#include <QtGlobal>

#include <winsock2.h>
#include <ws2tcpip.h>

#include "windivert.h"

namespace {

struct Endpoint {
    quint32 ip = 0;   // host byte order IPv4
    quint16 port = 0;
};

bool parseEndpoint(const QString &text, Endpoint &ep, bool resolveDomain)
{
    Q_UNUSED(resolveDomain);
    const int colon = text.lastIndexOf(QLatin1Char(':'));
    if (colon <= 0)
        return false;
    ep.port = text.mid(colon + 1).toUShort();
    if (!ep.port)
        return false;
    const QByteArray host = text.left(colon).toLocal8Bit();

    // IP literal first (no reverse lookup), then DNS via getaddrinfo, which
    // is safe on worker threads unlike QHostInfo::fromName.
    QHostAddress a;
    if (a.setAddress(QString::fromLocal8Bit(host))
        && a.protocol() == QAbstractSocket::IPv4Protocol) {
        ep.ip = a.toIPv4Address();
        return true;
    }
    addrinfo hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *res = nullptr;
    if (getaddrinfo(host.constData(), nullptr, &hints, &res) != 0 || !res)
        return false;
    ep.ip = ntohl(reinterpret_cast<sockaddr_in *>(res->ai_addr)->sin_addr.s_addr);
    freeaddrinfo(res);
    return true;
}

QString ipToString(quint32 ip)
{
    return QString("%1.%2.%3.%4")
        .arg((ip >> 24) & 0xff)
        .arg((ip >> 16) & 0xff)
        .arg((ip >> 8) & 0xff)
        .arg(ip & 0xff);
}

// Active NAT mapping: one per client connection (client tuple + target tuple
// uniquely identifies it) so the return path can restore the original host.
struct NatKey {
    quint8 proto;
    quint32 clientIp;
    quint16 clientPort;
    quint32 targetIp;
    quint16 targetPort;
    bool operator==(const NatKey &o) const
    {
        return proto == o.proto && clientIp == o.clientIp && clientPort == o.clientPort
               && targetIp == o.targetIp && targetPort == o.targetPort;
    }
};

struct NatEntry {
    quint32 origIp;
    quint16 origPort;
    qint64 lastSeenMs;
};

inline size_t qHash(const NatKey &k, size_t seed = 0)
{
    return qHashMulti(seed, k.proto, k.clientIp, k.clientPort, k.targetIp, k.targetPort);
}

struct PacketView {
    quint8 proto = 0;    // 6 TCP, 17 UDP
    quint32 srcIp = 0;
    quint32 dstIp = 0;
    quint16 srcPort = 0;
    quint16 dstPort = 0;
    UINT l3Len = 0;      // header length
};

bool parseIpv4(const UINT8 *p, UINT len, PacketView &v)
{
    if (len < 20 || (p[0] >> 4) != 4)
        return false;
    const UINT ihl = (p[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl)
        return false;
    v.proto = p[9];
    v.srcIp = (quint32(p[12]) << 24) | (quint32(p[13]) << 16) | (quint32(p[14]) << 8) | p[15];
    v.dstIp = (quint32(p[16]) << 24) | (quint32(p[17]) << 16) | (quint32(p[18]) << 8) | p[19];
    v.l3Len = ihl;
    if (v.proto == 6 || v.proto == 17) {
        if (len < ihl + 4)
            return false;
        v.srcPort = (quint16(p[ihl]) << 8) | p[ihl + 1];
        v.dstPort = (quint16(p[ihl + 2]) << 8) | p[ihl + 3];
    }
    return true;
}

} // namespace

RedirectWorker::RedirectWorker(QVector<RedirectRule> rules, QObject *parent)
    : QThread(parent), m_rules(std::move(rules))
{
    m_stop = 0;
}

RedirectWorker::~RedirectWorker()
{
    requestStop();
    wait(3000);
}

void RedirectWorker::run()
{
    // getaddrinfo requires Winsock to be initialised on this thread's process.
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        m_error = QStringLiteral("Winsock 初始化失败");
        return;
    }

    wd::Api api;
    const char *err = nullptr;
    if (!wd::load(api, &err)) {
        m_error = QString::fromUtf8(err);
        return;
    }

    // Resolve rules: hosts (domains/literals) -> IPv4, target -> IPv4:port.
    struct HostHit {
        Endpoint target;
        bool blockQuic;
    };
    QHash<quint32, HostHit> hostToRule;
    QStringList errors;
    for (const RedirectRule &r : std::as_const(m_rules)) {
        if (!r.enabled)
            continue;
        Endpoint target;
        if (!parseEndpoint(r.target, target, true)) {
            errors << QString("目标地址无效: %1").arg(r.target);
            continue;
        }
        const QStringList hosts = r.hosts.split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts);
        for (const QString &h : hosts) {
            Endpoint ep;
            if (!parseEndpoint(h, ep, true)) {
                errors << QString("无法解析: %1").arg(h);
                continue;
            }
            hostToRule[ep.ip] = HostHit{target, r.blockQuic};
        }
    }
    if (hostToRule.isEmpty()) {
        m_error = errors.join(QStringLiteral("; "));
        if (m_error.isEmpty())
            m_error = QStringLiteral("没有生效的规则");
        WSACleanup();
        return;
    }

    // Capture matched outbound traffic and traffic from the targets (return
    // path). The filter stays broad on the inbound side; NAT lookup decides.
    QStringList dstConds;
    for (auto it = hostToRule.begin(); it != hostToRule.end(); ++it)
        dstConds << QString("ip.DstAddr == %1").arg(ipToString(it.key()));
    QSet<quint32> targetIps;
    for (auto it = hostToRule.begin(); it != hostToRule.end(); ++it)
        targetIps.insert(it.value().target.ip);
    QStringList srcConds;
    for (quint32 tip : std::as_const(targetIps))
        srcConds << QString("ip.SrcAddr == %1").arg(ipToString(tip));

    const QString filter = QStringLiteral(
                               "ip and ((outbound and (%1))%2)")
                               .arg(dstConds.join(QStringLiteral(" or ")),
                                    srcConds.isEmpty()
                                        ? QString()
                                        : QStringLiteral(" or (inbound and (%1))")
                                              .arg(srcConds.join(QStringLiteral(" or "))));

    HANDLE h = api.open(filter.toLocal8Bit().constData(), wd::LAYER_NETWORK, 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        m_error = e == 5 ? QStringLiteral("没有权限：请以管理员身份运行")
                         : QStringLiteral("WinDivertOpen 失败（错误 %1）").arg(e);
        return;
    }

    QHash<NatKey, NatEntry> nat;

    wd::ADDRESS addr;
    UINT8 packet[65536];
    UINT len;
    qint64 lastEmit = 0;
    qint64 lastSweep = 0;

    while (!m_stop.loadRelaxed()) {
        if (!api.recv(h, &addr, packet, sizeof(packet), &len))
            break;
        PacketView v;
        if (!parseIpv4(packet, len, v) || (v.proto != 6 && v.proto != 17)) {
            api.send(h, &addr, packet, len, nullptr);
            continue;
        }

        const qint64 now = QDateTime::currentMSecsSinceEpoch();

        if (addr.Outbound) {
            auto hit = hostToRule.find(v.dstIp);
            if (hit == hostToRule.end()) {
                api.send(h, &addr, packet, len, nullptr);
                continue;
            }
            // QUIC bypass: drop outbound UDP/443 so the browser falls back to TCP.
            if (v.proto == 17 && v.dstPort == 443 && hit->blockQuic) {
                m_quicBlocked++;
                continue; // not re-injected
            }
            const Endpoint target = hit.value().target;
            nat[NatKey{v.proto, v.srcIp, v.srcPort, target.ip, target.port}] =
                NatEntry{v.dstIp, v.dstPort, now};

            UINT8 *p = packet;
            p[16] = UINT8(target.ip >> 24);
            p[17] = UINT8(target.ip >> 16);
            p[18] = UINT8(target.ip >> 8);
            p[19] = UINT8(target.ip);
            p[v.l3Len] = UINT8(target.port >> 8);
            p[v.l3Len + 1] = UINT8(target.port);
            api.calcChecksums(packet, len, &addr, 0);
            api.send(h, &addr, packet, len, nullptr);
            m_redirected++;
        } else {
            // Return path: src must be one of the targets; the client tuple +
            // target tuple uniquely identifies the connection.
            auto it = nat.find(NatKey{v.proto, v.dstIp, v.dstPort, v.srcIp, v.srcPort});
            if (it == nat.end()) {
                api.send(h, &addr, packet, len, nullptr);
                continue;
            }
            it.value().lastSeenMs = now;
            UINT8 *p = packet;
            p[12] = UINT8(it.value().origIp >> 24);
            p[13] = UINT8(it.value().origIp >> 16);
            p[14] = UINT8(it.value().origIp >> 8);
            p[15] = UINT8(it.value().origIp);
            p[v.l3Len] = UINT8(it.value().origPort >> 8);
            p[v.l3Len + 1] = UINT8(it.value().origPort);
            api.calcChecksums(packet, len, &addr, 0);
            api.send(h, &addr, packet, len, nullptr);
            m_redirected++;
        }

        // Age out stale NAT entries every 30 s (10 min idle timeout).
        if (now - lastSweep > 30000) {
            lastSweep = now;
            for (auto it = nat.begin(); it != nat.end();) {
                if (now - it.value().lastSeenMs > 600000)
                    it = nat.erase(it);
                else
                    ++it;
            }
        }
        if (now - lastEmit > 1000) {
            lastEmit = now;
            emit statsUpdated(m_redirected, m_quicBlocked);
        }
    }

    api.close(h);
    WSACleanup();
    emit statsUpdated(m_redirected, m_quicBlocked);
}
