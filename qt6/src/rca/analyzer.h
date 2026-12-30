#pragma once
#include "packetcore.h"
#include <deque>
#include <bitset>

namespace rca {
// Keep the template and values separate so existing findings can change language.
struct Message {
    const char *source;
    QStringList arguments;
    Message(const char *text) : source(text) {}
    Message &arg(qint64 value) { arguments.append(QString::number(value)); return *this; }
};
struct Finding {
    int row, previous;
    QString protocol;
    const char *title;
    Message observation;
    const char *advice;
    int related = -1;
    int anchor = -1;
};
struct RtpStream {
    int latest=-1;
    qint64 packets=0, jumps=0, pauses=0;
    QString codec;
    std::deque<int> recentRows;
    qint64 expected=0, missing=0, duplicates=0, reordered=0;
    quint16 highest=0;
    std::bitset<4096> holes, seen;
    qint64 arrival=-1, frameStart=-1, frameEnd=-1, frames=0;
    quint32 stamp=0;
    int pt=-1, rate=0;
    bool video=false;
    double jitter=-1;
    void observe(const RtpPacketData &rtp,qint64 now);
    double fps() const {
        return frames>=2 && frameEnd>frameStart ? (frames-1)*1000.0/(frameEnd-frameStart) : -1;
    }
};
class Analyzer {
    QHash<QString,int> streamIds;
    QVector<RtpStream> media;
    qint64 mediaPackets=0;
    bool mediaCapped=false;
    struct Sample {
        int row = -1;
        qint64 time = 0;
        quint32 sequence = 0;
        int anchor = -1;
    };
    struct DataSegment {
        Sample sent;
        quint32 length;
        size_t fingerprint;
        bool repeated = false;
    };
    struct Direction {
        std::deque<DataSegment> data;
        Sample symptom, high, ack;
        quint16 window = 0;
        int duplicates = 0;
        struct Gap { quint32 start, end; int row; };
        std::deque<Gap> gaps;
    };
    QHash<QString, Direction> directions;
    std::deque<int> delays;
    qint64 repeats = 0, pauses = 0, samples = 0;
    QHash<QString, Sample> pending;
    std::deque<Finding> events;
    int cursor = 0;
    qint64 hits = 0;
public:
    const QVector<RtpStream> &streams() const { return media; }
    qint64 rtpPackets() const { return mediaPackets; }
    bool streamsCapped() const { return mediaCapped; }
    void append(const PacketRecord &packet);
    const std::deque<int> &rtt() const { return delays; }
    qint64 rttCount() const { return samples; }
    qint64 retransmissions() const { return repeats; }
    qint64 videoGaps() const { return pauses; }
    int processed() const { return cursor; }
    qint64 count() const { return hits; }
    const std::deque<Finding> &recent() const { return events; }
};
}
