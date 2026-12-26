// sniffcli - console front-end for the core packet parsing engine.
//
// Every subcommand prints a single JSON document on stdout and exits 0 on
// success; on failure it prints {"error": "..."} and exits 1. The Python MCP
// server (mcp/server.py) shells out to this executable.
//
// Subcommands:
//   sniffcli ifaces
//   sniffcli capture --iface <N|name> [--seconds N] [--filter <BPF>]
//                     [--out file.pcap] [--max-packets N]
//   sniffcli parse <file> [--filter <BPF>] [--protocol <PROT>]
//                  [--limit N] [--offset N]
//   sniffcli stats <file> [--filter <BPF>]
//   sniffcli conversations <file> [--filter <BPF>] [--limit N]
//   sniffcli follow <file> <packetIndex> [--max-bytes N]

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

#include "pcapdyn.h"
#ifdef Q_OS_WIN
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <algorithm>

// Older WinPcap/Npcap SDK headers may not define this.
#ifndef PCAP_NETMASK_UNKNOWN
#define PCAP_NETMASK_UNKNOWN 0xffffffffu
#endif

#include "followstream.h"
#include "packetcore.h"
#include "services/mediasession.h"
#include "pcapio.h"

namespace {

QJsonObject statsToJson(const PktCount &s)
{
    QJsonObject o;
    o["total"] = qlonglong(s.n_sum);
    o["ipv4"] = qlonglong(s.n_ip);
    o["ipv6"] = qlonglong(s.n_ip6);
    o["arp"] = qlonglong(s.n_arp);
    o["tcp"] = qlonglong(s.n_tcp);
    o["udp"] = qlonglong(s.n_udp);
    o["icmp"] = qlonglong(s.n_icmp);
    o["icmpv6"] = qlonglong(s.n_icmp6);
    o["http"] = qlonglong(s.n_http);
    o["https"] = qlonglong(s.n_https);
    o["rtp"] = qlonglong(s.n_rtp);
    o["rtcp"] = qlonglong(s.n_rtcp);
    o["rtsp"] = qlonglong(s.n_rtsp);
    o["sip"] = qlonglong(s.n_sip);
    o["onvif"] = qlonglong(s.n_onvif);
    o["soap"] = qlonglong(s.n_soap);
    o["miracast"] = qlonglong(s.n_miracast);
    o["dlna"] = qlonglong(s.n_dlna);
    o["snmp"] = qlonglong(s.n_snmp);
    o["other"] = qlonglong(s.n_other);
    return o;
}

QJsonObject recordToJson(const PacketRecord &r)
{
    QJsonObject o;
    o["index"] = qlonglong(r.index);
    o["time"] = r.timestamp.toString("yyyy-MM-dd HH:mm:ss.zzz");
    o["epoch_ms"] = qlonglong(r.timestamp.toMSecsSinceEpoch());
    o["len"] = r.len;
    o["caplen"] = r.capLen;
    o["proto"] = r.proto;
    if (!r.service.isEmpty()) o["service"] = r.service;
    if (r.soap) o["soap"] = true;
    if (!r.transport.isEmpty())
        o["transport"] = r.transport;
    if (!r.srcIp.isEmpty())
        o["src_ip"] = r.srcIp;
    if (!r.dstIp.isEmpty())
        o["dst_ip"] = r.dstIp;
    if (r.srcPort)
        o["src_port"] = r.srcPort;
    if (r.dstPort)
        o["dst_port"] = r.dstPort;
    o["info"] = r.info;
    return o;
}

QString loadOrDie(const QString &path, const QString &bpf, QVector<PacketRecord> &records,
                  PktCount &stats)
{
    QString err;
    ParseState state;
    if (!loadPcapFile(path, records, stats, &state, &err, bpf)) {
        QJsonObject o;
        o["error"] = err;
        fputs(QJsonDocument(o).toJson(QJsonDocument::Compact).constData(), stdout);
        fputc('\n', stdout);
        exit(1);
    }
    return err; // non-empty on trailing read error (packets kept)
}

// Case-insensitive protocol match against a packet's transport/proto fields,
// mirroring the GUI statistics-card semantics.
bool matchesProtocol(const PacketRecord &r, const QString &proto)
{
    const QString p = proto.toUpper();
    if (p=="SOAP") return r.soap;
    if (p=="MIRACAST" || p=="WFD") return r.service=="Miracast";
    if (p=="SSDP") return r.ssdp;
    if (p=="UPNP") return r.upnp;
    if (p=="WS-DISCOVERY") return r.discovery;
    if (p == QLatin1String("TCP"))
        return r.transport == QLatin1String("TCP");
    if (p == QLatin1String("UDP"))
        return r.transport == QLatin1String("UDP");
    if (p == QLatin1String("ICMP"))
        return r.transport == QLatin1String("ICMP");
    if (p == QLatin1String("ICMPV6") || p == QLatin1String("ICMP6"))
        return r.transport == QLatin1String("ICMPv6");
    if (p == QLatin1String("ARP"))
        return r.transport == QLatin1String("ARP");
    if (p == QLatin1String("IPV4"))
        return r.ipVersion == 4;
    if (p == QLatin1String("IPV6") || p == QLatin1String("IP6"))
        return r.ipVersion == 6;
    if (p == QLatin1String("HTTPS"))
        return r.proto == QLatin1String("HTTPS") || r.proto == QLatin1String("TLS");
    if (p == QLatin1String("TLS"))
        return r.proto == QLatin1String("TLS") || r.proto == QLatin1String("HTTPS");
    if (p == QLatin1String("OTHER"))
        return r.proto == QLatin1String("OTHER");
    return r.proto.compare(p, Qt::CaseInsensitive) == 0;
}

QString flowKey(const PacketRecord &r)
{
    const bool withPorts = (r.transport == QLatin1String("TCP")
                            || r.transport == QLatin1String("UDP"));
    QString key = r.srcIp + QLatin1Char('>') + r.dstIp;
    if (withPorts)
        key += QString(":%1>%2").arg(r.srcPort).arg(r.dstPort);
    else
        key += QString("[%1]").arg(r.transport.isEmpty() ? r.proto : r.transport);
    return key;
}

QJsonArray renderBlocksToJson(const QVector<follow::RenderBlock> &blocks, qint64 maxBytes)
{
    QJsonArray arr;
    for (const follow::RenderBlock &b : blocks) {
        QJsonObject o;
        o["from_client"] = b.fromClient;
        o["notice"] = b.notice;
        QString text = b.text;
        if (maxBytes > 0 && text.size() > maxBytes) {
            text.truncate(int(maxBytes));
            text += "\n... [truncated]";
        }
        o["text"] = text;
        arr.append(o);
    }
    return arr;
}

void printJson(const QJsonObject &o)
{
    fputs(QJsonDocument(o).toJson(QJsonDocument::Compact).constData(), stdout);
    fputc('\n', stdout);
}

void fail(const QString &msg)
{
    QJsonObject o;
    o["error"] = msg;
    printJson(o);
    exit(1);
}

QString takeValue(QStringList &args, const QString &name, const QString &def = {})
{
    const int i = args.indexOf(name);
    if (i >= 0 && i + 1 < args.size()) {
        QString v = args.at(i + 1);
        args.removeAt(i + 1);
        args.removeAt(i);
        return v;
    }
    if (i >= 0)
        fail(QString("missing value for %1").arg(name));
    return def;
}

int takeInt(QStringList &args, const QString &name, int def)
{
    const QString v = takeValue(args, name);
    if (v.isEmpty())
        return def;
    bool ok = false;
    const int n = v.toInt(&ok);
    if (!ok)
        fail(QString("invalid integer for %1: %2").arg(name, v));
    return n;
}

} // namespace

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QString loadError;
    if (!dynpcap::ensureLoaded(&loadError))
        fail(loadError);
    app.setApplicationName("sniffcli");

    QStringList args;
    for (int i = 1; i < argc; ++i)
        args << QString::fromLocal8Bit(argv[i]);
    if (args.isEmpty())
        fail("usage: sniffcli <ifaces|capture|parse|stats|conversations|follow> [options]");

    const QString cmd = args.takeFirst().toLower();

    if (cmd == QLatin1String("ifaces")) {
        char errbuf[PCAP_ERRBUF_SIZE] = {0};
        pcap_if_t *devs = nullptr;
        if (pcap_findalldevs(&devs, errbuf) != 0)
            fail(QString::fromLocal8Bit(errbuf));
        QJsonArray arr;
        int i = 0;
        for (pcap_if_t *d = devs; d; d = d->next) {
            QJsonObject o;
            o["index"] = ++i;
            o["name"] = QString::fromLocal8Bit(d->name);
            if (d->description && *d->description)
                o["description"] = QString::fromLocal8Bit(d->description);
            o["loopback"] = bool(d->flags & PCAP_IF_LOOPBACK);
            QJsonArray addrs;
            for (pcap_addr_t *a = d->addresses; a; a = a->next) {
                char buf[INET6_ADDRSTRLEN] = {0};
                const int family = a->addr ? a->addr->sa_family : 0;
                if (family != AF_INET && family != AF_INET6)
                    continue;
                const void *src = (family == AF_INET)
                                      ? (const void *)&reinterpret_cast<sockaddr_in *>(a->addr)->sin_addr
                                      : (const void *)&reinterpret_cast<sockaddr_in6 *>(a->addr)->sin6_addr;
#ifdef _WIN32
                InetNtopA(family, const_cast<void *>(src), buf, sizeof(buf));
#else
                inet_ntop(family, src, buf, sizeof(buf));
#endif
                QJsonObject ao;
                ao["family"] = family == AF_INET ? "ipv4" : "ipv6";
                ao["addr"] = QString::fromLatin1(buf);
                addrs.append(ao);
            }
            o["addresses"] = addrs;
            arr.append(o);
        }
        pcap_freealldevs(devs);
        QJsonObject o;
        o["interfaces"] = arr;
        printJson(o);
        return 0;
    }

    if (cmd == QLatin1String("capture")) {
        const QString ifaceArg = takeValue(args, "--iface");
        const int seconds = takeInt(args, "--seconds", 5);
        const int maxPackets = takeInt(args, "--max-packets", 0);
        const QString bpf = takeValue(args, "--filter");
        const QString out = takeValue(args, "--out");
        if (ifaceArg.isEmpty())
            fail("capture requires --iface <N|name>");
        if (seconds < 0)
            fail("--seconds must be >= 0");

        char errbuf[PCAP_ERRBUF_SIZE] = {0};
        pcap_if_t *devs = nullptr;
        QString devName = ifaceArg;
        if (pcap_findalldevs(&devs, errbuf) == 0) {
            bool ok = false;
            const int idx = ifaceArg.toInt(&ok);
            if (ok && idx >= 1) {
                pcap_if_t *d = devs;
                for (int i = 1; d && i < idx; ++i)
                    d = d->next;
                if (d)
                    devName = QString::fromLocal8Bit(d->name);
            } else {
                for (pcap_if_t *d = devs; d; d = d->next) {
                    if (QString::fromLocal8Bit(d->name) == ifaceArg)
                        break;
                }
            }
            pcap_freealldevs(devs);
        }

        pcap_t *ad = pcap_open_live(devName.toLocal8Bit().constData(), 65536, 1, 100, errbuf);
        if (!ad)
            fail(QString("cannot open interface '%1': %2").arg(devName, QString::fromLocal8Bit(errbuf)));

        if (!bpf.isEmpty()) {
            struct bpf_program prog;
            if (pcap_compile(ad, &prog, bpf.toLocal8Bit().constData(), 1, 0xffffffffu) < 0) {
                QString e = QString::fromLocal8Bit(pcap_geterr(ad));
                pcap_close(ad);
                fail("BPF filter error: " + e);
            }
            pcap_setfilter(ad, &prog);
            pcap_freecode(&prog);
        }

        pcap_dumper_t *dumper = nullptr;
        if (!out.isEmpty()) {
            dumper = pcap_dump_open(ad, QDir::toNativeSeparators(out).toLocal8Bit().constData());
            if (!dumper) {
                QString e = QString::fromLocal8Bit(pcap_geterr(ad));
                pcap_close(ad);
                fail("cannot open output file: " + e);
            }
        }

        PktCount stats;
        ParseState state;
        MediaSession media;
        QJsonArray samples;
        const int sampleEvery = 100;
        quint64 count = 0;
        const qint64 deadline = QDateTime::currentMSecsSinceEpoch() + qlonglong(seconds) * 1000;
        struct pcap_pkthdr *hdr = nullptr;
        const u_char *data = nullptr;
        int linkType = pcap_datalink(ad);
        while (seconds == 0 || QDateTime::currentMSecsSinceEpoch() < deadline) {
            int res = pcap_next_ex(ad, &hdr, &data);
            if (res == 0) // timeout, keep polling until the deadline
                continue;
            if (res < 0)
                break;
            count++;
            QDateTime ts = QDateTime::currentDateTime();
            PacketRecord rec;
            parseLinkFrame(data, int(hdr->len), int(hdr->caplen), linkType, count, ts, rec,
                           stats, &state);
            media.inspect(rec,state);
            if (rec.service=="Miracast") ++stats.n_miracast;
            if (dumper)
                pcap_dump(reinterpret_cast<u_char *>(dumper), hdr, data);
            if (samples.size() < 50 && (count <= 20 || count % sampleEvery == 0))
                samples.append(recordToJson(rec));
            if (maxPackets > 0 && count >= quint64(maxPackets))
                break;
        }
        if (dumper)
            pcap_dump_close(dumper);
        pcap_close(ad);

        QJsonObject o;
        o["interface"] = devName;
        o["seconds"] = seconds;
        o["packets"] = qlonglong(count);
        o["saved_to"] = out;
        o["stats"] = statsToJson(stats);
        o["first_packets"] = samples;
        printJson(o);
        return 0;
    }

    // File-based subcommands
    if (!QStringList({"parse", "stats", "conversations", "follow"}).contains(cmd))
        fail(QString("unknown subcommand: %1").arg(cmd));

    if (args.isEmpty())
        fail(QString("usage: sniffcli %1 <file> [options]").arg(cmd));
    const QString path = args.takeFirst();

    QVector<PacketRecord> records;
    PktCount stats;
    QString readErr = loadOrDie(path, takeValue(args, "--filter"), records, stats);

    QJsonObject o;
    o["file"] = path;
    o["packets_total"] = qlonglong(records.size());
    if (!readErr.isEmpty())
        o["read_warning"] = readErr;

    if (cmd == QLatin1String("stats")) {
        o["stats"] = statsToJson(stats);
        printJson(o);
        return 0;
    }

    if (cmd == QLatin1String("parse")) {
        const QString proto = takeValue(args, "--protocol");
        const int limit = takeInt(args, "--limit", 100);
        const int offset = takeInt(args, "--offset", 0);
        QVector<PacketRecord> filtered;
        for (const PacketRecord &r : records) {
            if (proto.isEmpty() || matchesProtocol(r, proto))
                filtered.append(r);
        }
        QJsonArray arr;
        int emitted = 0;
        for (int i = offset; i < filtered.size() && emitted < limit; ++i, ++emitted)
            arr.append(recordToJson(filtered.at(i)));
        o["protocol_filter"] = proto;
        o["matched"] = qlonglong(filtered.size());
        o["offset"] = offset;
        o["returned"] = emitted;
        o["packets"] = arr;
        printJson(o);
        return 0;
    }

    if (cmd == QLatin1String("conversations")) {
        const int limit = takeInt(args, "--limit", 100);
        struct Conv {
            quint64 packets = 0;
            quint64 bytes = 0;
            QString transport;
            QString proto;
            qint64 firstMs = 0;
            qint64 lastMs = 0;
        };
        QHash<QString, Conv> convs;
        for (const PacketRecord &r : records) {
            Conv &c = convs[flowKey(r)];
            c.packets++;
            c.bytes += quint64(r.capLen);
            if (c.transport.isEmpty())
                c.transport = r.transport.isEmpty() ? r.proto : r.transport;
            // Remember the first recognized application-level protocol.
            static const QSet<QString> transportOnly = {QLatin1String("TCP"),
                                                        QLatin1String("UDP"),
                                                        QLatin1String("OTHER")};
            if (c.proto.isEmpty() && !r.proto.isEmpty() && !transportOnly.contains(r.proto))
                c.proto = r.proto;
            const qint64 ms = r.timestamp.toMSecsSinceEpoch();
            if (c.firstMs == 0 || ms < c.firstMs)
                c.firstMs = ms;
            if (ms > c.lastMs)
                c.lastMs = ms;
        }
        QVector<QPair<QString, Conv>> list;
        for (auto it = convs.begin(); it != convs.end(); ++it)
            list.append({it.key(), it.value()});
        std::sort(list.begin(), list.end(), [](const auto &a, const auto &b) {
            return a.second.bytes > b.second.bytes;
        });
        QJsonArray arr;
        int emitted = 0;
        for (const auto &kv : list) {
            if (emitted++ >= limit)
                break;
            QJsonObject co;
            co["flow"] = kv.first;
            co["transport"] = kv.second.transport;
            if (!kv.second.proto.isEmpty())
                co["proto"] = kv.second.proto;
            co["packets"] = qlonglong(kv.second.packets);
            co["bytes"] = qlonglong(kv.second.bytes);
            co["first_ms"] = kv.second.firstMs;
            co["last_ms"] = kv.second.lastMs;
            arr.append(co);
        }
        o["conversations_total"] = qlonglong(list.size());
        o["returned"] = qMin(emitted, limit);
        o["conversations"] = arr;
        printJson(o);
        return 0;
    }

    // follow
    if (args.isEmpty())
        fail("usage: sniffcli follow <file> <packetIndex> [--max-bytes N]");
    bool ok = false;
    const quint64 idx = args.takeFirst().toULongLong(&ok);
    if (!ok || idx < 1 || idx > quint64(records.size()))
        fail(QString("packet index out of range: %1 (1..%2)").arg(idx).arg(records.size()));
    const qint64 maxBytes = takeInt(args, "--max-bytes", 262144);

    const PacketRecord &selected = records.at(int(idx - 1));
    follow::Stream stream = follow::buildStream(records, selected);
    const QVector<follow::RenderBlock> blocks = follow::renderBlocks(stream, 0, false);

    QJsonObject so;
    so["transport"] = stream.transport;
    so["proto"] = stream.protocol;
    so["client"] = follow::endpointLabel(stream.clientIp, stream.clientPort);
    so["server"] = follow::endpointLabel(stream.serverIp, stream.serverPort);
    so["packet_count"] = stream.packetCount;
    so["client_bytes"] = qlonglong(stream.clientBytes);
    so["server_bytes"] = qlonglong(stream.serverBytes);
    so["duplicate_bytes"] = qlonglong(stream.duplicateBytes);
    so["gap_bytes"] = qlonglong(stream.gapBytes);
    if (!stream.tlsSummary.isEmpty())
        so["tls_summary"] = stream.tlsSummary;
    o["stream"] = so;
    o["blocks"] = renderBlocksToJson(blocks, maxBytes);
    printJson(o);
    return 0;
}
