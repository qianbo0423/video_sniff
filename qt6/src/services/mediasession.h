#pragma once
#include "rtspsession.h"
#include "protocolcatalog.h"

struct SdpTrack {
    QString address, control, kind;
    bool udp = false;
    quint16 port = 0, rtcp = 0;
    quint32 ssrc = 0;
    QHash<int,QString> codecs;
};
QVector<SdpTrack> readTracks(const QString &body, const QString &fallback);

// All state belongs to one live capture or one offline file.
class MediaSession {
    struct Dialog {
        bool gb = false;
        qint64 last = 0;
        QString inviteSeq;
        QVector<SdpTrack> offer, answer;
    };
    QHash<QString,Dialog> calls;
    qint64 lastSweep = 0;
    RtspSession rtsp;
    bool sip(PacketRecord &r, const QByteArray &payload);
public:
    bool inspect(PacketRecord &record, const ParseState &state, RtspScope scope = RtspScope::None,
                 const catalog::Selector &selector = {});
};
