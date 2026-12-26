#pragma once

#include <QThread>
#include <QString>
#include <atomic>

#include "packetcore.h"
#include "services/mediasession.h"
#include "services/protocolcatalog.h"

enum class CaptureBackend {
    Npcap = 0,     // Npcap / libpcap live capture
    Pktmon = 1,    // Windows Packet Monitor realtime stream SDK (PktMonApi.dll)
    WinDivert = 2  // WinDivert driver (IP layer, loopback included)
};

class CaptureWorker : public QThread
{
    Q_OBJECT
public:
    CaptureWorker(CaptureBackend backend, QString device, QString filter,
                  QString outputFile, QObject *parent = nullptr);

    void setService(RtspScope scope, bool displayOnly, const catalog::Selector &selector)
    {
        m_scope = scope;
        m_displayOnly = displayOnly;
        m_selector = selector;
    }
    void requestStop();

    QString errorText() const { return m_error; }
    QString warningText() const { return m_warning; }
    QString outputFile() const { return m_outputFile; }
    quint64 totalPackets() const { return m_total; }
    quint64 writtenPackets() const { return m_written; }

signals:
    void batchCaptured(const QVector<PacketRecord> &batch, const PktCount &stats);

protected:
    void run() override;

private:
    RtspScope m_scope = RtspScope::None;
    bool m_displayOnly = false;
    MediaSession m_session;
    catalog::Selector m_selector;
    void runNpcap();
    void runPktmon();
    void runWinDivert();

    CaptureBackend m_backend = CaptureBackend::Npcap;
    QString m_device;
    QString m_filter;
    QString m_outputFile;
    std::atomic<bool> m_stop{false};
    std::atomic<void *> m_wdHandle{nullptr};

    // Written by the capture thread, read by the UI only after finished().
    QString m_error;
    QString m_warning;
    quint64 m_total = 0;
    quint64 m_written = 0;
};
