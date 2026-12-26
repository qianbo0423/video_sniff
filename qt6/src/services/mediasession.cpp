#include "mediasession.h"
#include "protocols.h"
#include "mediastream.h"
#include <QRegularExpression>

QVector<SdpTrack> readTracks(const QString &body, const QString &fallback)
{
    QVector<SdpTrack> tracks;
    QString address = fallback;
    SdpTrack *t = nullptr;
    for (const auto &raw : body.split('\n')) {
        const auto line = raw.simplified();
        if (line.startsWith("c=")) {
            const auto ip = line.section(' ',2,2).section('/',0,0);
            if (t) t->address = ip;
            else address = ip;
        } else if (line.startsWith("m=")) {
            if (tracks.size() >= 64) break;
            tracks.append(SdpTrack{});
            t = &tracks.last();
            t->address = address;
            t->kind = line.mid(2).section(' ',0,0);
            const auto profile = line.section(' ',2,2).toUpper();
            t->udp = profile == "RTP/AVP" || profile == "RTP/AVPF";
            t->port = line.section(' ',1,1).section('/',0,0).toUShort();
            t->rtcp = t->port && t->port < 65535 ? t->port+1 : 0;
        } else if (t && line.startsWith("a=control:")) {
            t->control = line.mid(10);
        } else if (t && line.startsWith("a=rtpmap:")) {
            bool ok = false;
            const int pt = line.mid(9).section(' ',0,0).toInt(&ok);
            if (ok && pt >= 0 && pt <= 127)
                t->codecs[pt] = media::normalizedCodec(line.section(' ',1,1).section('/',0,0));
        } else if (t && line.startsWith("a=rtcp:")) {
            t->rtcp = line.mid(7).section(' ',0,0).toUShort();
        } else if (t && line == "a=rtcp-mux") {
            t->rtcp = t->port;
        } else if (t && line.startsWith("y=")) {
            t->ssrc = line.mid(2).toUInt();
        }
    }
    return tracks;
}

bool MediaSession::sip(PacketRecord &r, const QByteArray &payload)
{
    const auto now = r.timestamp.toMSecsSinceEpoch();
    if (now - lastSweep >= 1000) {
        lastSweep = now;
        for (auto it=calls.begin();it!=calls.end();)
            if (now-it->last>120000) it=calls.erase(it);
            else ++it;
    }
    if (r.proto == "SIP") {
        const auto msg = proto::parseTextMessage(payload);
        QString id = proto::headerValue(msg,"Call-ID");
        if (id.isEmpty()) id = proto::headerValue(msg,"i");
        if (!msg.valid || id.isEmpty()) return false;
        const auto cseq = proto::headerValue(msg,"CSeq").simplified();
        const bool invite = msg.startLine.startsWith("INVITE ");
        const bool reply = msg.startLine.startsWith("SIP/2.0 ");
        const bool sdp = catalog::Selector{"SIP","SDP"}.matches(r);
        const auto content = proto::headerValue(msg,"Content-Type").toLower();
        static const QRegularExpression y("(?m)^y=[0-9]{10}\\s*$");
        const bool marked = content.contains("manscdp+xml") || content.contains("mansrtsp")
            || (sdp && y.match(msg.body).hasMatch())
            || proto::headerValue(msg,"User-Agent").contains("GB28181",Qt::CaseInsensitive);
        if (!calls.contains(id) && !invite && !marked) return false;
        if (calls.size()>=4096 && !calls.contains(id)) return false;
        auto &d = calls[id];
        d.last = now;
        d.gb |= marked;
        if (invite && cseq != d.inviteSeq) {
            d.inviteSeq = cseq;
            d.offer = sdp ? readTracks(msg.body,r.srcIp) : QVector<SdpTrack>{};
            d.answer.clear();
        } else if (reply && !cseq.isEmpty() && cseq == d.inviteSeq) {
            const int status = msg.startLine.section(' ',1,1).toInt();
            if (status>=200 && status<300 && sdp) d.answer = readTracks(msg.body,r.srcIp);
            if (status>=300) { d.offer.clear(); d.answer.clear(); }
        }
        const bool result = d.gb;
        if (msg.startLine.startsWith("BYE ") || msg.startLine.startsWith("CANCEL ")) {
            d.offer.clear();
            d.answer.clear();
        }
        if (reply && (cseq.endsWith(" BYE") || cseq.endsWith(" CANCEL"))) calls.remove(id);
        return result;
    }
    if (r.transport!="UDP" || (r.proto!="RTP" && r.proto!="RTCP")) return false;
    const bool control = r.proto=="RTCP";
    for (auto &d:calls) {
        for (int i=0;i<qMin(d.offer.size(),d.answer.size());++i) {
            const auto &a=d.offer[i], &b=d.answer[i];
            if (!a.udp || !b.udp || !a.port || !b.port || a.kind!=b.kind) continue;
            const int ap=control?a.rtcp:a.port, bp=control?b.rtcp:b.port;
            const bool forward=r.srcIp==a.address && r.srcPort==ap && r.dstIp==b.address && r.dstPort==bp;
            const bool reverse=r.srcIp==b.address && r.srcPort==bp && r.dstIp==a.address && r.dstPort==ap;
            if (!forward && !reverse) continue;
            const auto expected = b.ssrc ? b.ssrc : a.ssrc;
            if (!control && d.gb && expected && r.rtp.ssrc!=expected) continue;
            if (!control && !b.codecs.isEmpty() && !b.codecs.contains(r.rtp.pt)) continue;
            if (!control) r.rtp.codec=b.codecs.value(r.rtp.pt,a.codecs.value(r.rtp.pt));
            d.last=now;
            return d.gb && catalog::related("GB28181").contains(r.proto);
        }
    }
    return false;
}

bool MediaSession::inspect(PacketRecord &r, const ParseState &state, RtspScope scope,
                           const catalog::Selector &selector)
{
    const bool gb = sip(r, r.transport=="TCP" ? state.tcpPayload : state.sipPayload);
    bool wfd = false;
    const bool linked = !gb && rtsp.matches(r,state.tcpPayload,scope==RtspScope::None ? RtspScope::Session : scope,
                                     &r.rtp.codec,&wfd);
    if (gb) r.service = "GB28181";
    else if (linked && wfd) {
        r.service = "Miracast";
        if (r.proto=="RTSP") {
            DetailGroup group{"Miracast / Wi-Fi Display",{},"WFD"};
            for (const auto &line : state.tcpPayload.left(16384).split('\n')) {
                if (line.trimmed().toLower().startsWith("wfd_"))
                    group.lines << QString::fromUtf8(line.trimmed().left(256));
            }
            r.details.append(group);
        }
    } else if (linked) r.service = "RTSP";
    static const auto psHeader = QByteArray::fromHex("000001ba");
    if (r.rtp.valid && r.rtp.codec.isEmpty() && r.rtp.payload.startsWith(psHeader))
        r.rtp.codec="PS";
    if (!r.rtp.codec.isEmpty() && r.rtp.valid) {
        if (!r.details.isEmpty())
            r.details.last().children.append(DetailGroup{r.rtp.codec,{},r.rtp.codec});
        r.info.prepend(r.rtp.codec+" · ");
    }
    if (selector.parent=="GB28181") return selector.matches(r);
    return (scope==RtspScope::None || linked) && selector.matches(r);
}
