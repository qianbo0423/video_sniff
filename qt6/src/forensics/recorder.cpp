#include "recorder.h"
#include <pcap.h>
#include "pcapdyn.h"
#include <memory>

namespace forensic {
void Recorder::run()
{
    error.clear();
    if (!dynpcap::ensureLoaded(&error)) return;
    char err[PCAP_ERRBUF_SIZE] = {};
    auto closeHandle = [](pcap_t *handle) { pcap_close(handle); };
    std::unique_ptr<pcap_t, decltype(closeHandle)> handle(
        pcap_open_live(device.toLocal8Bit().constData(),262144,1,100,err),closeHandle);
    if (!handle || pcap_setnonblock(handle.get(),1,err) != 0) {
        error = QString::fromLocal8Bit(err);
        return;
    }
    Archive writer;
    auto report = [&] {
        pcap_stat stats{};
        const qint64 drops = pcap_stats(handle.get(), &stats) == 0 ? qint64(stats.ps_drop) : -1;
        emit progress(writer.packets, writer.written, writer.sealed, drops);
    };
    try {
        writer.open(root);
        writer.start(policy, device, pcap_datalink(handle.get()));
        QElapsedTimer timer;
        timer.start();
        report();
        while (!isInterruptionRequested()) {
            pcap_pkthdr *header = nullptr;
            const u_char *data = nullptr;
            const int rc = pcap_next_ex(handle.get(), &header, &data);
            if (rc < 0) {
                error = QString::fromLocal8Bit(pcap_geterr(handle.get()));
                break;
            }
            if (rc == 0) msleep(5);
            else writer.append(qint64(header->ts.tv_sec)*1000000 + header->ts.tv_usec,
                               header->len, data, header->caplen);
            if (timer.elapsed() >= 500) {
                writer.rotateIfDue();
                report();
                timer.restart();
            }
        }
        writer.finish();
        report();
    } catch (const QString &message) {
        error = message;
    }
}
}
