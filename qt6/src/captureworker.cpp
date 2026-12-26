#include "captureworker.h"
#include "processresolver.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QHash>

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "pktmonsdk.h"
#endif
#include "pcap.h"
#include "pcapdyn.h"

namespace {

#ifdef Q_OS_WIN

// Minimal WinDivert ABI (WinDivert 2.2.x) loaded dynamically so no import
// library is required with MinGW.
struct WdAddress {
    qint64 Timestamp;
    quint32 Layer : 8;
    quint32 Event : 8;
    quint32 Sniffed : 1;
    quint32 Outbound : 1;
    quint32 Loopback : 1;
    quint32 Impostor : 1;
    quint32 IPv6 : 1;
    quint32 IPChecksum : 1;
    quint32 TCPChecksum : 1;
    quint32 UDPChecksum : 1;
    quint32 Reserved1 : 8;
    quint32 Reserved2;
    union {
        struct {
            quint32 IfIdx;
            quint32 SubIfIdx;
        } Network;
        quint8 Reserved3[64];
    };
};

typedef HANDLE (*WdOpenFn)(const char *, int, qint16, quint64);
typedef BOOL (*WdRecvFn)(HANDLE, void *, UINT, UINT *, WdAddress *);
typedef BOOL (*WdShutdownFn)(HANDLE, int);
typedef BOOL (*WdCloseFn)(HANDLE);

std::atomic<WdShutdownFn> g_wdShutdown{nullptr};

qint64 wdTimestampToUnixMicros(qint64 t)
{
    // WinDivert timestamps are 100ns units since 1601-01-01 (UTC).
    const qint64 offset = 11644473600LL * 1000000LL;
    return t / 10 + offset;
}

struct PktmonFrame {
    qint64 ticks = 0;
    quint16 packetType = 0;
    quint64 groupId = 0;
    quint16 pktCount = 0;
    QByteArray payload;
};

struct PktmonContext {
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<PktmonFrame> queue;
    bool fatal = false;
    DWORD fatalReason = 0;
    bool stopped = false;
    DWORD stopReason = 0;
};

std::mutex g_pktmonContextsMutex;
std::unordered_map<void *, std::shared_ptr<PktmonContext>> g_pktmonContexts;

std::shared_ptr<PktmonContext> findPktmonContext(void *context)
{
    std::lock_guard<std::mutex> lock(g_pktmonContextsMutex);
    auto it = g_pktmonContexts.find(context);
    if (it == g_pktmonContexts.end())
        return nullptr;
    return it->second;
}

VOID CALLBACK pktmonDataCallback(VOID *context,
                                 const PktMonSdk::StreamDataDescriptor *data)
{
    std::shared_ptr<PktmonContext> ctx = findPktmonContext(context);
    if (!ctx || !data || !data->Data)
        return;

    const auto *base = static_cast<const quint8 *>(data->Data);
    const quint64 size = data->DataSize;
    if (data->MetadataOffset > size
        || sizeof(PktMonSdk::StreamMetadata) > size - data->MetadataOffset)
        return;
    if (data->PacketOffset > size
        || data->PacketLength > size - data->PacketOffset)
        return;
    if (data->PacketLength == 0 || data->PacketLength > 65536)
        return;

    PktMonSdk::StreamMetadata meta;
    memcpy(&meta, base + data->MetadataOffset, sizeof(meta));

    PktmonFrame frame;
    frame.ticks = meta.TimeStamp.QuadPart;
    frame.packetType = meta.PacketType;
    frame.groupId = meta.PktGroupId;
    frame.pktCount = meta.PktCount;
    frame.payload = QByteArray(
        reinterpret_cast<const char *>(base + data->PacketOffset),
        int(data->PacketLength));

    {
        std::lock_guard<std::mutex> lock(ctx->mutex);
        // The pktmon ring buffer bounds latency; this is only a memory guard
        // if the UI thread falls very far behind.
        if (ctx->queue.size() >= 65536)
            return;
        ctx->queue.push_back(std::move(frame));
    }
    ctx->cv.notify_one();
}

VOID CALLBACK pktmonEventCallback(VOID *context,
                                  const PktMonSdk::StreamEventInfo *info,
                                  PktMonSdk::StreamEventKind kind)
{
    if (kind != PktMonSdk::StreamEventFatalError
        && kind != PktMonSdk::StreamEventStopped)
        return;
    std::shared_ptr<PktmonContext> ctx = findPktmonContext(context);
    if (!ctx)
        return;
    {
        std::lock_guard<std::mutex> lock(ctx->mutex);
        if (kind == PktMonSdk::StreamEventFatalError) {
            ctx->fatal = true;
            ctx->fatalReason = info ? DWORD(info->StreamStopInfo.Reason) : 0;
        } else {
            ctx->stopped = true;
            ctx->stopReason = info ? DWORD(info->StreamStopInfo.Reason) : 0;
        }
    }
    ctx->cv.notify_all();
}

bool convertWifiFrame(const quint8 *payload, int len, QByteArray *out)
{
    if (len < 32)
        return false;
    const quint8 fc0 = payload[0];
    const quint8 fc1 = payload[1];
    if (((fc0 >> 2) & 0x03) != 2) // 802.11 data frames only
        return false;
    const quint8 subtype = (fc0 >> 4) & 0x0f;
    if ((subtype & 0x04) != 0) // null-data subtypes carry no payload
        return false;
    const bool toDs = (fc1 & 0x01) != 0;
    const bool fromDs = (fc1 & 0x02) != 0;
    const bool order = (fc1 & 0x80) != 0;
    const bool qos = (subtype & 0x08) != 0;

    int headerLen = 24;
    if (toDs && fromDs)
        headerLen += 6; // Address4
    if (qos)
        headerLen += 2;
    if (qos && order)
        headerLen += 4; // HT Control
    if (headerLen + 8 > len)
        return false;

    const quint8 *llc = payload + headerLen;
    // LLC/SNAP header: aa aa 03 00 00 00 <ethertype>. Encrypted frames fail
    // this check and are skipped.
    if (llc[0] != 0xaa || llc[1] != 0xaa || llc[2] != 0x03)
        return false;
    if (llc[3] != 0x00 || llc[4] != 0x00 || llc[5] != 0x00)
        return false;
    const quint16 etherType = quint16((quint16(llc[6]) << 8) | llc[7]);
    if (etherType < 0x0600)
        return false;

    const quint8 *addr1 = payload + 4;
    const quint8 *addr2 = payload + 10;
    const quint8 *addr3 = payload + 16;
    const quint8 *addr4 = payload + 24;
    const quint8 *dst = nullptr;
    const quint8 *src = nullptr;
    if (toDs && !fromDs) {
        dst = addr3;
        src = addr2;
    } else if (!toDs && fromDs) {
        dst = addr1;
        src = addr3;
    } else if (!toDs && !fromDs) {
        dst = addr1;
        src = addr2;
    } else {
        dst = addr3;
        src = addr4;
    }

    const int payloadLen = len - headerLen - 8;
    QByteArray frame(14 + payloadLen, '\0');
    memcpy(frame.data(), dst, 6);
    memcpy(frame.data() + 6, src, 6);
    frame[12] = char(etherType >> 8);
    frame[13] = char(etherType & 0xff);
    if (payloadLen > 0)
        memcpy(frame.data() + 14, llc + 8, size_t(payloadLen));
    *out = std::move(frame);
    return true;
}

bool normalizePktmonFrame(const PktmonFrame &in, QByteArray *out)
{
    const int len = in.payload.size();
    if (len <= 0)
        return false;
    const auto *payload =
        reinterpret_cast<const quint8 *>(in.payload.constData());
    const quint8 version = quint8(payload[0] >> 4);
    const bool looksLikeIp = (version == 4 || version == 6);

    if (in.packetType == PktMonSdk::kPayloadEthernet) {
        if (len < 14)
            return false;
        *out = in.payload;
        return true;
    }
    if (in.packetType == PktMonSdk::kPayloadWiFi)
        return convertWifiFrame(payload, len, out);
    if (in.packetType == PktMonSdk::kPayloadIP
        || (in.packetType == PktMonSdk::kPayloadUnknown && looksLikeIp)) {
        if (!looksLikeIp || len < 20)
            return false;
        QByteArray frame(14 + len, '\0');
        frame[12] = char(version == 6 ? 0x86 : 0x08);
        frame[13] = char(version == 6 ? 0xdd : 0x00);
        memcpy(frame.data() + 14, payload, size_t(len));
        *out = std::move(frame);
        return true;
    }
    return false;
}

qint64 pktmonTicksToUnixMicros(qint64 ticks)
{
    if (ticks <= 0)
        return -1;
    // TimeStamp is 100ns ticks since 1601-01-01 UTC.
    const qint64 seconds = ticks / 10000000LL - 11644473600LL;
    const qint64 remainder = ticks % 10000000LL;
    return seconds * 1000000LL + remainder / 10;
}

#endif // Q_OS_WIN

} // namespace

CaptureWorker::CaptureWorker(CaptureBackend backend, QString device, QString filter,
                             QString outputFile, QObject *parent)
    : QThread(parent)
    , m_backend(backend)
    , m_device(std::move(device))
    , m_filter(std::move(filter))
    , m_outputFile(std::move(outputFile))
{
}

void CaptureWorker::requestStop()
{
    m_stop.store(true);
#ifdef Q_OS_WIN
    void *h = m_wdHandle.load();
    WdShutdownFn shutdown = g_wdShutdown.load();
    if (h && h != INVALID_HANDLE_VALUE && shutdown)
        shutdown(h, 1); // WINDIVERT_SHUTDOWN_RECV
#endif
}

void CaptureWorker::run()
{
    switch (m_backend) {
    case CaptureBackend::Pktmon:
        runPktmon();
        break;
    case CaptureBackend::WinDivert:
        runWinDivert();
        break;
    case CaptureBackend::Npcap:
    default:
        runNpcap();
        break;
    }
}

void CaptureWorker::runNpcap()
{
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    if (!dynpcap::ensureLoaded(&m_error))
        return;

    QByteArray devName = m_device.toLocal8Bit();
    pcap_t *ad = pcap_open_live(devName.constData(), 65536, 1, 100, errbuf);
    if (!ad) {
        m_error = QString("无法打开网卡：%1").arg(QString::fromLocal8Bit(errbuf));
        return;
    }

    const int linkType = pcap_datalink(ad);
    if (!isSupportedLinkType(linkType)) {
        const char *dltName = pcap_datalink_val_to_name(linkType);
        m_error = QString("该网卡链路类型为 %1 (%2)，当前版本仅支持以太网与回环封装")
                      .arg(dltName ? QString::fromLatin1(dltName) : QString::number(linkType))
                      .arg(linkType);
        pcap_close(ad);
        return;
    }

    if (!m_filter.isEmpty()) {
        struct bpf_program fcode;
        QByteArray filterText = m_filter.toLocal8Bit();
        if (pcap_compile(ad, &fcode, filterText.constData(), 1, 0xffffffffu) < 0) {
            m_error = QString("过滤规则语法错误：%1").arg(QString::fromLocal8Bit(pcap_geterr(ad)));
            pcap_close(ad);
            return;
        }
        if (pcap_setfilter(ad, &fcode) < 0) {
            m_error = QString("设置过滤规则失败：%1").arg(QString::fromLocal8Bit(pcap_geterr(ad)));
            pcap_freecode(&fcode);
            pcap_close(ad);
            return;
        }
        pcap_freecode(&fcode);
    }

    QByteArray outPath = m_outputFile.toLocal8Bit();
    pcap_dumper_t *dumper = pcap_dump_open(ad, outPath.constData());
    if (!dumper) {
        m_error = QString("无法创建抓包文件：%1").arg(QString::fromLocal8Bit(pcap_geterr(ad)));
        pcap_close(ad);
        return;
    }

    PktCount stats;
    ParseState flowState;
    ProcessResolver resolver;
    QVector<PacketRecord> batch;
    batch.reserve(256);
    QElapsedTimer flushTimer;
    flushTimer.start();
    quint64 index = 0;

    while (!m_stop.load()) {
        struct pcap_pkthdr *hdr = nullptr;
        const u_char *data = nullptr;
        int res = pcap_next_ex(ad, &hdr, &data);
        if (res == 0) {
            if (!batch.isEmpty() && flushTimer.elapsed() >= 50) {
                emit batchCaptured(batch, stats);
                batch.clear();
                flushTimer.restart();
            }
            continue;
        }
        if (res < 0)
            break; // error or EOF
        if (!hdr || !data)
            continue;

        PktCount nextStats = stats;
        QDateTime ts = QDateTime::fromSecsSinceEpoch(qint64(hdr->ts.tv_sec)).addMSecs(hdr->ts.tv_usec / 1000);
        PacketRecord rec;
        parseLinkFrame(data, int(hdr->len), int(hdr->caplen), linkType, index + 1, ts, rec,
                       nextStats, &flowState);
        rec.serviceMatch = m_session.inspect(rec, flowState, m_scope, m_selector);
        if (!rec.serviceMatch && !m_displayOnly) continue;
        if (rec.service=="Miracast") ++nextStats.n_miracast;
        stats = nextStats;
        ++index;
        pcap_dump(reinterpret_cast<u_char *>(dumper), hdr, data);
        m_written++;
        m_total++;

        resolver.resolve(rec);
        batch.append(std::move(rec));

        if (batch.size() >= 200 || flushTimer.elapsed() >= 50) {
            emit batchCaptured(batch, stats);
            batch.clear();
            flushTimer.restart();
        }
    }

    if (!batch.isEmpty())
        emit batchCaptured(batch, stats);

    pcap_dump_close(dumper);
    pcap_close(ad);
}

void CaptureWorker::runPktmon()
{
#ifdef Q_OS_WIN
    if (m_stop.load())
        return;

    QString pcapErr;
    // pktmon itself does not need Npcap; wpcap.dll only provides the BPF
    // compiler for filtering and the pcap dumper for saving. Degrade to an
    // unfiltered, table-only capture when it is missing.
    bool pcapOk = dynpcap::ensureLoaded(&pcapErr);
    if (!pcapOk)
        m_warning = QStringLiteral("未安装 Npcap：BPF 过滤（含排除噪声勾选）不可用，"
                                   "本次抓包不会保存 pcap 文件");

    PktMonSdk::Api api;
    QString apiError;
    if (!api.load(&apiError)) {
        m_error = apiError;
        return;
    }

    void *handle = nullptr;
    void *session = nullptr;
    void *stream = nullptr;
    pcap_t *dead = nullptr;
    pcap_dumper_t *dumper = nullptr;
    struct bpf_program filterProg;
    bool hasFilter = false;
    std::shared_ptr<PktmonContext> ctx;
    bool registered = false;
    bool active = false;

    auto cleanup = [&]() {
        if (active && session) {
            api.SetSessionActive(session, FALSE);
            active = false;
        }
        if (stream) {
            api.CloseRealtimeStream(stream);
            stream = nullptr;
        }
        if (ctx && registered) {
            std::lock_guard<std::mutex> lock(g_pktmonContextsMutex);
            g_pktmonContexts.erase(ctx.get());
            registered = false;
        }
        if (session) {
            api.CloseSessionHandle(session);
            session = nullptr;
        }
        if (handle) {
            api.Uninitialize(handle);
            handle = nullptr;
        }
        if (hasFilter) {
            pcap_freecode(&filterProg);
            hasFilter = false;
        }
        if (dumper) {
            pcap_dump_close(dumper);
            dumper = nullptr;
        }
        if (dead) {
            pcap_close(dead);
            dead = nullptr;
        }
        api.unload();
    };

    auto fail = [&](const QString &message) {
        m_error = message;
        cleanup();
    };

    HRESULT hr = api.Initialize(PktMonSdk::kApiVersion, nullptr, &handle);
    if (FAILED(hr)) {
        fail(QStringLiteral("PacketMonitorInitialize 失败（HRESULT %1）%2")
                 .arg(PktMonSdk::hresultString(hr), PktMonSdk::hresultHint(hr)));
        return;
    }

    const QString sessionName = QStringLiteral("sniff_qt6_%1_%2")
                                    .arg(QCoreApplication::applicationPid())
                                    .arg(QDateTime::currentMSecsSinceEpoch());
    hr = api.CreateLiveSession(handle,
                               reinterpret_cast<PCWSTR>(sessionName.utf16()),
                               &session);
    if (FAILED(hr)) {
        fail(QStringLiteral("PacketMonitorCreateLiveSession 失败（HRESULT %1）%2")
                 .arg(PktMonSdk::hresultString(hr), PktMonSdk::hresultHint(hr)));
        return;
    }

    const QString device = m_device.trimmed();
    const UINT32 sourceKind =
        (device.compare(QLatin1String("nics"), Qt::CaseInsensitive) == 0)
            ? PktMonSdk::kDataSourceKindNetworkInterface
            : PktMonSdk::kDataSourceKindAll;
    QVector<PktMonSdk::DataSourceSpecification> sources;
    QString enumError;
    if (!PktMonSdk::enumerateDataSources(api, handle, sourceKind, &sources,
                                         &enumError)) {
        fail(enumError);
        return;
    }
    if (sources.isEmpty()) {
        fail(QStringLiteral("pktmon 未找到可用的数据源"));
        return;
    }
    for (const PktMonSdk::DataSourceSpecification &source : sources) {
        hr = api.AddSingleDataSourceToSession(session, &source);
        if (FAILED(hr)) {
            fail(QStringLiteral("向 pktmon 会话添加数据源失败（HRESULT %1）%2")
                     .arg(PktMonSdk::hresultString(hr), PktMonSdk::hresultHint(hr)));
            return;
        }
    }

    const QByteArray outPath = m_outputFile.toLocal8Bit();
    if (pcapOk) {
        dead = pcap_open_dead(LinkEthernet, 262144);
        if (!dead) {
            fail(QStringLiteral("pcap_open_dead 失败"));
            return;
        }
        if (!m_filter.isEmpty()) {
            const QByteArray filterText = m_filter.toLocal8Bit();
            if (pcap_compile(dead, &filterProg, filterText.constData(), 1,
                             0xffffffffu) < 0) {
                fail(QStringLiteral("过滤规则语法错误：%1")
                         .arg(QString::fromLocal8Bit(pcap_geterr(dead))));
                return;
            }
            hasFilter = true;
        }
        dumper = pcap_dump_open(dead, outPath.constData());
        if (!dumper) {
            fail(QStringLiteral("无法创建抓包文件：%1")
                     .arg(QString::fromLocal8Bit(pcap_geterr(dead))));
            return;
        }
    }

    ctx = std::make_shared<PktmonContext>();
    {
        std::lock_guard<std::mutex> lock(g_pktmonContextsMutex);
        g_pktmonContexts.emplace(ctx.get(), ctx);
        registered = true;
    }

    PktMonSdk::RealtimeStreamConfiguration config;
    memset(&config, 0, sizeof(config));
    config.UserContext = ctx.get();
    config.EventCallback = &pktmonEventCallback;
    config.DataCallback = &pktmonDataCallback;
    config.BufferSizeMultiplier = 10; // 10 * 256 KB ring buffer (max allowed)
    config.TruncationSize = 9000;     // full frames (max allowed)
    hr = api.CreateRealtimeStream(handle, &config, &stream);
    if (FAILED(hr)) {
        fail(QStringLiteral("PacketMonitorCreateRealtimeStream 失败（HRESULT %1）%2")
                 .arg(PktMonSdk::hresultString(hr), PktMonSdk::hresultHint(hr)));
        return;
    }
    hr = api.AttachOutputToSession(session, stream);
    if (FAILED(hr)) {
        fail(QStringLiteral("PacketMonitorAttachOutputToSession 失败（HRESULT %1）%2")
                 .arg(PktMonSdk::hresultString(hr), PktMonSdk::hresultHint(hr)));
        return;
    }
    hr = api.SetSessionActive(session, TRUE);
    if (FAILED(hr)) {
        fail(QStringLiteral("启动 pktmon 会话失败（HRESULT %1）%2")
                 .arg(PktMonSdk::hresultString(hr), PktMonSdk::hresultHint(hr)));
        return;
    }
    active = true;

    PktCount stats;
    ParseState flowState;
    ProcessResolver resolver;
    QVector<PacketRecord> batch;
    batch.reserve(256);
    QElapsedTimer flushTimer;
    flushTimer.start();
    quint64 index = 0;
    QByteArray frame;
    quint64 processedFrames = 0;
    QHash<quint64, quint64> seenGroups;
    std::deque<std::pair<quint64, quint64>> seenOrder;

    auto processPending = [&]() {
        std::deque<PktmonFrame> frames;
        {
            std::lock_guard<std::mutex> lock(ctx->mutex);
            frames.swap(ctx->queue);
        }
        for (const PktmonFrame &pf : frames) {
            ++processedFrames;
            // "All components" mode reports the same packet at several stack
            // layers. PktGroupId + PktCount identifies those copies.
            if (pf.groupId != 0) {
                const quint64 key =
                    pf.groupId ^ (quint64(pf.pktCount) * 0x9e3779b97f4a7c15ULL);
                auto it = seenGroups.constFind(key);
                if (it != seenGroups.constEnd()
                    && processedFrames - it.value() <= 4096)
                    continue;
                seenGroups.insert(key, processedFrames);
                seenOrder.emplace_back(key, processedFrames);
                while (!seenOrder.empty()
                       && processedFrames - seenOrder.front().second > 4096) {
                    const auto &front = seenOrder.front();
                    auto old = seenGroups.find(front.first);
                    if (old != seenGroups.end() && old.value() == front.second)
                        seenGroups.erase(old);
                    seenOrder.pop_front();
                }
            }
            if (!normalizePktmonFrame(pf, &frame))
                continue;

            qint64 micros = pktmonTicksToUnixMicros(pf.ticks);
            if (micros <= 0)
                micros = QDateTime::currentMSecsSinceEpoch() * 1000LL;
            struct pcap_pkthdr hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.ts.tv_sec = long(micros / 1000000LL);
            hdr.ts.tv_usec = long(micros % 1000000LL);
            hdr.caplen = bpf_u_int32(frame.size());
            hdr.len = bpf_u_int32(frame.size());

            if (hasFilter
                && pcap_offline_filter(
                       &filterProg, &hdr,
                       reinterpret_cast<const u_char *>(frame.constData()))
                       == 0)
                continue;

            PktCount nextStats = stats;
            QDateTime ts = QDateTime::fromSecsSinceEpoch(qint64(hdr.ts.tv_sec))
                               .addMSecs(hdr.ts.tv_usec / 1000);
            PacketRecord rec;
            parseLinkFrame(
                reinterpret_cast<const unsigned char *>(frame.constData()),
                int(hdr.len), int(hdr.caplen), LinkEthernet, index + 1, ts, rec,
                nextStats, &flowState);
            rec.serviceMatch = m_session.inspect(rec, flowState, m_scope, m_selector);
            if (!rec.serviceMatch && !m_displayOnly) continue;
            if (rec.service=="Miracast") ++nextStats.n_miracast;
            stats = nextStats;
            ++index;
            if (dumper)
                pcap_dump(reinterpret_cast<u_char *>(dumper), &hdr,
                          reinterpret_cast<const u_char *>(frame.constData()));
            m_written++;
            m_total++;

            resolver.resolve(rec);
            batch.append(std::move(rec));

            if (batch.size() >= 200 || flushTimer.elapsed() >= 50) {
                emit batchCaptured(batch, stats);
                batch.clear();
                flushTimer.restart();
            }
        }
    };

    while (!m_stop.load()) {
        bool fatal = false;
        bool stopped = false;
        DWORD fatalReason = 0;
        DWORD stopReason = 0;
        {
            std::unique_lock<std::mutex> lock(ctx->mutex);
            ctx->cv.wait_for(lock, std::chrono::milliseconds(50), [&]() {
                return !ctx->queue.empty() || ctx->fatal || ctx->stopped;
            });
            fatal = ctx->fatal;
            stopped = ctx->stopped;
            fatalReason = ctx->fatalReason;
            stopReason = ctx->stopReason;
        }
        processPending();
        if (!batch.isEmpty() && flushTimer.elapsed() >= 50) {
            emit batchCaptured(batch, stats);
            batch.clear();
            flushTimer.restart();
        }
        if (fatal) {
            m_error = QStringLiteral("pktmon 实时流异常终止（原因 0x%1）")
                          .arg(quint32(fatalReason), 8, 16, QLatin1Char('0'));
            break;
        }
        if (stopped) {
            m_error = QStringLiteral("pktmon 实时流已停止（原因 %1）").arg(stopReason);
            break;
        }
    }

    if (active) {
        api.SetSessionActive(session, FALSE);
        active = false;
    }
    processPending();
    if (!batch.isEmpty())
        emit batchCaptured(batch, stats);

    cleanup();

    if (!m_error.isEmpty() && m_written == 0)
        QFile::remove(m_outputFile);
#else
    m_error = QStringLiteral("pktmon 抓包仅支持 Windows");
#endif
}

void CaptureWorker::runWinDivert()
{
#ifdef Q_OS_WIN
    const QString dllPath =
        QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("WinDivert.dll"));
    HMODULE mod = LoadLibraryW(reinterpret_cast<LPCWSTR>(dllPath.utf16()));
    if (!mod) {
        m_error = QStringLiteral("无法加载 WinDivert.dll（错误 %1）。请将 WinDivert.dll 和 "
                                 "WinDivert64.sys 放到程序目录：%2")
                      .arg(GetLastError())
                      .arg(QDir::toNativeSeparators(QCoreApplication::applicationDirPath()));
        return;
    }

    WdOpenFn pOpen = reinterpret_cast<WdOpenFn>(
        reinterpret_cast<void *>(GetProcAddress(mod, "WinDivertOpen")));
    WdRecvFn pRecv = reinterpret_cast<WdRecvFn>(
        reinterpret_cast<void *>(GetProcAddress(mod, "WinDivertRecv")));
    WdShutdownFn pShutdown = reinterpret_cast<WdShutdownFn>(
        reinterpret_cast<void *>(GetProcAddress(mod, "WinDivertShutdown")));
    WdCloseFn pClose = reinterpret_cast<WdCloseFn>(
        reinterpret_cast<void *>(GetProcAddress(mod, "WinDivertClose")));
    if (!pOpen || !pRecv || !pShutdown || !pClose) {
        m_error = QStringLiteral("WinDivert.dll 缺少必要的导出函数，请使用 WinDivert 2.2.x");
        FreeLibrary(mod);
        return;
    }

    QString base = m_device.trimmed();
    QString user = m_filter.trimmed();
    QString filter;
    if (!base.isEmpty() && !user.isEmpty())
        filter = QStringLiteral("(%1) and (%2)").arg(base, user);
    else if (!base.isEmpty())
        filter = base;
    else if (!user.isEmpty())
        filter = user;
    else
        filter = QStringLiteral("true");

    const QByteArray filterText = filter.toLocal8Bit();
    HANDLE h = pOpen(filterText.constData(), 0 /* NETWORK */, 0, 0x0001 /* SNIFF */);
    if (h == INVALID_HANDLE_VALUE || !h) {
        const DWORD err = GetLastError();
        QString hint;
        if (err == 5) {
            hint = QStringLiteral("，需要以管理员身份运行本程序");
        } else if (err == 87) {
            hint = QStringLiteral("，过滤规则语法可能无效");
        }
        m_error = QStringLiteral("WinDivert 打开失败（错误 %1%2）。过滤规则：%3")
                      .arg(err)
                      .arg(hint, filter);
        FreeLibrary(mod);
        return;
    }

    g_wdShutdown.store(pShutdown);
    m_wdHandle.store(h);

    const QByteArray outPath = m_outputFile.toLocal8Bit();
    QString pcapErr;
    if (!dynpcap::ensureLoaded(&pcapErr)) {
        m_error = QStringLiteral("WinDivert 需要 wpcap.dll 写 pcap 文件：") + pcapErr;
        m_wdHandle.store(nullptr);
        g_wdShutdown.store(nullptr);
        pClose(h);
        FreeLibrary(mod);
        return;
    }
    pcap_t *dead = pcap_open_dead(LinkEthernet, 262144);
    pcap_dumper_t *dumper = dead ? pcap_dump_open(dead, outPath.constData()) : nullptr;
    if (!dead || !dumper) {
        m_error = QStringLiteral("无法创建抓包文件：%1")
                      .arg(dead ? QString::fromLocal8Bit(pcap_geterr(dead))
                                : QStringLiteral("pcap_open_dead 失败"));
        if (dumper)
            pcap_dump_close(dumper);
        if (dead)
            pcap_close(dead);
        m_wdHandle.store(nullptr);
        g_wdShutdown.store(nullptr);
        pClose(h);
        FreeLibrary(mod);
        return;
    }

    PktCount stats;
    ParseState flowState;
    ProcessResolver resolver;
    QVector<PacketRecord> batch;
    batch.reserve(256);
    QElapsedTimer flushTimer;
    flushTimer.start();
    quint64 index = 0;

    QByteArray packet(65536, '\0');
    for (;;) {
        if (m_stop.load())
            break;

        WdAddress addr;
        memset(&addr, 0, sizeof(addr));
        UINT len = 0;
        if (!pRecv(h, packet.data(), UINT(packet.size()), &len, &addr)) {
            if (m_stop.load())
                break;
            const DWORD err = GetLastError();
            if (err != ERROR_NO_MORE_ITEMS && err != ERROR_OPERATION_ABORTED)
                m_error = QStringLiteral("WinDivert 接收数据包失败（错误 %1）").arg(err);
            break;
        }
        if (len == 0)
            continue;

        const int ipLen = int(len);
        const int caplen = ipLen + 14;
        const int version = (static_cast<unsigned char>(packet.at(0)) >> 4);
        QByteArray frame(caplen, '\0');
        frame[12] = char(version == 6 ? 0x86 : 0x08);
        frame[13] = char(version == 6 ? 0xdd : 0x00);
        memcpy(frame.data() + 14, packet.constData(), size_t(ipLen));

        qint64 micros = wdTimestampToUnixMicros(addr.Timestamp);
        if (micros <= 0)
            micros = QDateTime::currentMSecsSinceEpoch() * 1000LL;

        struct pcap_pkthdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.ts.tv_sec = long(micros / 1000000LL);
        hdr.ts.tv_usec = long(micros % 1000000LL);
        hdr.caplen = bpf_u_int32(caplen);
        hdr.len = bpf_u_int32(caplen);
        pcap_dump(reinterpret_cast<u_char *>(dumper), &hdr,
                  reinterpret_cast<const u_char *>(frame.constData()));

        m_written++;
        m_total++;
        index++;

        QDateTime ts = QDateTime::fromSecsSinceEpoch(qint64(hdr.ts.tv_sec))
                           .addMSecs(hdr.ts.tv_usec / 1000);
        PacketRecord rec;
        parseLinkFrame(reinterpret_cast<const unsigned char *>(frame.constData()),
                       caplen, caplen, LinkEthernet, index, ts, rec, stats, &flowState);
        m_session.inspect(rec, flowState);
        if (rec.service=="Miracast") ++stats.n_miracast;
        resolver.resolve(rec);
        batch.append(std::move(rec));

        if (batch.size() >= 200 || flushTimer.elapsed() >= 50) {
            emit batchCaptured(batch, stats);
            batch.clear();
            flushTimer.restart();
        }
    }

    if (!batch.isEmpty())
        emit batchCaptured(batch, stats);

    m_wdHandle.store(nullptr);
    g_wdShutdown.store(nullptr);
    pClose(h);
    pcap_dump_close(dumper);
    pcap_close(dead);
    FreeLibrary(mod);
#else
    m_error = QStringLiteral("WinDivert 抓包仅支持 Windows");
#endif
}
