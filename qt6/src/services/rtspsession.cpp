#include "protocolcatalog.h"
#include "mediasession.h"
#include "rtspsession.h"
#include "protocols.h"
#include <QRegularExpression>

namespace {
void pairValue(const QString &transport, const QString &key, int &first, int &second)
{
    const auto m = QRegularExpression("(?:^|;)\\s*" + key + "\\s*=\\s*(\\d+)(?:-(\\d+))?(?:;|$)").match(transport);
    if (!m.hasMatch()) return;
    first = m.captured(1).toInt();
    second = m.captured(2).isEmpty() ? first + 1 : m.captured(2).toInt();
}
bool wanted(RtspScope scope, const QString &kind)
{
    return scope == RtspScope::Session || (scope == RtspScope::Video && kind == "video")
        || (scope == RtspScope::Audio && kind == "audio");
}
}

bool RtspSession::matches(const PacketRecord &r, const QByteArray &payload, RtspScope scope, QString *codec, bool *wfd)
{
    if (scope == RtspScope::None) return true;
    const auto now = r.timestamp.toMSecsSinceEpoch();
    if (now - lastSweep >= 1000) {
        lastSweep = now;
        for (auto it = connections.begin(); it != connections.end();)
            if (now - it->last > 120000) it = connections.erase(it);
            else ++it;
    }
    if (r.transport == "UDP") {
        if (scope == RtspScope::Signaling || !catalog::related("RTSP").contains(r.proto)) return false;
        for (auto &c : connections) {
            const bool down = r.srcIp == c.server && r.dstIp == c.client;
            const bool up = r.srcIp == c.client && r.dstIp == c.server;
            if (!down && !up) continue;
            for (const auto &t : std::as_const(c.tracks)) {
                const int client = r.proto == "RTP" ? t.client : t.clientControl;
                const int server = r.proto == "RTP" ? t.server : t.serverControl;
                if (client < 1 || !wanted(scope,t.kind)) continue;
                if ((down && r.dstPort == client && (server < 0 || r.srcPort == server)) ||
                    (up && r.srcPort == client && (server < 0 || r.dstPort == server))) {
                    if (wfd) *wfd = c.wfd;
                    if (codec && r.rtp.valid) *codec = t.codecs.value(r.rtp.pt);
                    c.last = now;
                    return true;
                }
            }
        }
        return false;
    }
    if (r.transport != "TCP" || payload.isEmpty()) return false;
    const QString a = r.srcIp + ":" + QString::number(r.srcPort);
    const QString b = r.dstIp + ":" + QString::number(r.dstPort);
    const QString key = a < b ? a+"|"+b : b+"|"+a;
    if (proto::looksLikeRtsp(payload)) {
        const auto msg = proto::parseTextMessage(payload);
        const bool response = msg.startLine.startsWith("RTSP/");
        if (connections.size() >= 4096 && !connections.contains(key)) return false;
        auto &c = connections[key];
        c.last = now;
        const auto lower = payload.left(16384).toLower();
        if (lower.contains("org.wfa.wfd1.0") || lower.contains("wfd_video_formats")
            || lower.contains("wfd_audio_codecs") || lower.contains("wfd_client_rtp_ports")
            || lower.contains("wfd_trigger_method") || lower.contains("wfd_presentation_url")
            || lower.contains("/wfd1.0/"))
            c.wfd = true;
        if (wfd) *wfd = c.wfd;
        // WFD allows RTSP requests in either direction. Only SETUP establishes media roles.
        if (c.client.isEmpty() || msg.startLine.startsWith("SETUP ")) {
            c.client = response ? r.dstIp : r.srcIp;
            c.server = response ? r.srcIp : r.dstIp;
        }
        const QString seq = proto::headerValue(msg,"CSeq");
        const QString session = proto::headerValue(msg,"Session").section(';',0,0).trimmed();
        const QString transport = proto::headerValue(msg,"Transport").toLower();
        for (const auto &description : readTracks(msg.body,c.server)) {
            if (description.control.isEmpty() || c.descriptions.size()>=128) continue;
            auto &track = c.descriptions[description.control];
            track.kind = description.kind;
            track.codecs = description.codecs;
        }
        const bool setup = msg.startLine.startsWith("SETUP ");
        if (setup || (response && c.pending.contains(seq))) {
            Track t = setup ? Track{} : c.pending.take(seq);
            if (setup) {
                const QString url = msg.startLine.section(' ',1,1);
                for (auto it=c.descriptions.cbegin();it!=c.descriptions.cend();++it)
                    if (url == it.key() || url.endsWith("/"+it.key())) t = it.value();
            }
            if (!session.isEmpty()) t.session = session;
            pairValue(transport,"client_port",t.client,t.clientControl);
            pairValue(transport,"server_port",t.server,t.serverControl);
            pairValue(transport,"interleaved",t.channel,t.controlChannel);
            if (setup) {
                if (c.pending.size()<128) c.pending[seq] = t;
            } else if (msg.startLine.section(' ',1,1).startsWith('2') && c.tracks.size()<128) {
                c.tracks.append(t);
            }
        }
        if (msg.startLine.startsWith("TEARDOWN ")) {
            c.tracks.removeIf([&](const Track &t){ return session.isEmpty() || t.session == session; });
            c.pending.clear();
        }
        return scope == RtspScope::Session || scope == RtspScope::Signaling;
    }
    if (r.proto == "RTSP" && catalog::Selector{"RTSP", "SDP"}.matches(r))
        return scope == RtspScope::Session || scope == RtspScope::Signaling;
    auto it = connections.find(key);
    if (it == connections.end() || scope == RtspScope::Signaling) return false;
    auto &c = it.value();
    const int dir = a < b ? 0 : 1;
    int pos = 0;
    bool keep = false;
    while (pos < payload.size()) {
        if (!c.remaining[dir]) {
            if (payload.size()-pos < 4 || payload[pos] != '$') break;
            const int channel = quint8(payload[pos+1]);
            const Track *track = nullptr;
            for (const auto &t : std::as_const(c.tracks))
                if (t.channel == channel || t.controlChannel == channel) { track = &t; break; }
            if (!track) break;
            const auto &related = catalog::related("RTSP");
            if (!related.contains(channel == track->channel ? "RTP" : "RTCP")) break;
            if (codec && pos==0 && r.rtp.valid && channel==track->channel)
                *codec = track->codecs.value(r.rtp.pt);
            c.fragmentKind[dir] = track->kind;
            c.remaining[dir] = quint8(payload[pos+2])*256 + quint8(payload[pos+3]);
            pos += 4;
        }
        const int used = qMin(c.remaining[dir],int(payload.size())-pos);
        c.remaining[dir] -= used;
        pos += used;
        keep |= wanted(scope,c.fragmentKind[dir]);
    }
    if (keep && wfd) *wfd = c.wfd;
    if (keep) c.last = now;
    return keep;
}
