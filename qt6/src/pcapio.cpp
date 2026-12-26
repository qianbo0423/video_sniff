#include "pcapio.h"
#include "services/mediasession.h"

#include <pcap.h>
#include "pcapdyn.h"

// Older WinPcap/Npcap SDK headers may not define this.
#ifndef PCAP_NETMASK_UNKNOWN
#define PCAP_NETMASK_UNKNOWN 0xffffffffu
#endif

bool loadPcapFile(const QString &path, QVector<PacketRecord> &records,
                  PktCount &stats, ParseState *state, QString *errMsg,
                  const QString &bpfFilter)
{
    QString pcapErr;
    if (!dynpcap::ensureLoaded(&pcapErr)) {
        if (errMsg)
            *errMsg = pcapErr;
        return false;
    }
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    const QByteArray localPath = path.toLocal8Bit();
    pcap_t *fp = pcap_open_offline(localPath.constData(), errbuf);
    if (!fp) {
        if (errMsg)
            *errMsg = QString::fromLocal8Bit(errbuf);
        return false;
    }
    if (!bpfFilter.isEmpty()) {
        struct bpf_program prog;
        if (pcap_compile(fp, &prog, bpfFilter.toLocal8Bit().constData(), 1,
                         PCAP_NETMASK_UNKNOWN) != 0
            || pcap_setfilter(fp, &prog) != 0) {
            if (errMsg)
                *errMsg = QString::fromLocal8Bit(pcap_geterr(fp));
            pcap_close(fp);
            return false;
        }
        pcap_freecode(&prog);
    }
    const int linkType = pcap_datalink(fp);
    if (!isSupportedLinkType(linkType)) {
        if (errMsg)
            *errMsg = QString("unsupported link type (DLT=%1)").arg(linkType);
        pcap_close(fp);
        return false;
    }

    MediaSession media;
    ParseState local;
    if (!state) state = &local;
    quint64 index = 0;
    struct pcap_pkthdr *hdr = nullptr;
    const u_char *data = nullptr;
    int res = 0;
    while ((res = pcap_next_ex(fp, &hdr, &data)) >= 0) {
        if (res == 0 || !hdr || !data)
            continue;
        index++;
        QDateTime ts = QDateTime::fromSecsSinceEpoch(qint64(hdr->ts.tv_sec))
                           .addMSecs(hdr->ts.tv_usec / 1000);
        PacketRecord rec;
        parseLinkFrame(data, int(hdr->len), int(hdr->caplen), linkType, index, ts, rec,
                       stats, state);
        media.inspect(rec,*state);
        if (rec.service=="Miracast") ++stats.n_miracast;
        records.append(std::move(rec));
    }
    if (res == -1 && errMsg)
        *errMsg = QString::fromLocal8Bit(pcap_geterr(fp));
    pcap_close(fp);
    return true;
}
