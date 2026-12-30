#include "analyzer.h"
#include "followstream.h"
#include <QtEndian>

namespace rca {
void RtpStream::observe(const RtpPacketData &r,qint64 now)
{
    const quint16 delta=quint16(r.seq-highest);
    const bool restart=!expected || (arrival>=0 && now-arrival>=10000)
        || (delta>=3000 && delta<=65536-seen.size());
    if (restart) {
        holes.reset();
        seen.reset();
        ++expected;
    } else if (delta && delta<3000) {
        expected+=delta;
        missing+=delta-1;
        seen<<=delta;
        holes<<=delta;
        for (int n=1;n<delta;++n) holes.set(n);
    } else {
        const quint16 back=quint16(highest-r.seq);
        if (seen.test(back)) ++duplicates;
        else {
            ++reordered;
            seen.set(back);
            if (holes.test(back)) { holes.reset(back); --missing; }
        }
        return;
    }
    highest=r.seq;
    seen.set(0);
    if (pt!=r.pt) codec.clear();
    const bool reset=restart || pt!=r.pt || now<arrival || (!r.codec.isEmpty() && r.codec!=codec);
    if (!r.codec.isEmpty()) codec=r.codec;
    pt=r.pt;
    if (reset) {
        const auto kind=codec.toUpper().remove('.');
        video=kind=="H264" || kind=="H265" || kind=="HEVC" || kind=="VP8" ||
              kind=="VP9" || kind=="JPEG" || pt==26 || pt==31 || pt==32 || pt==34;
        rate=video || pt==33 || kind=="PS" || kind=="MP2T" ? 90000 :
             kind=="OPUS"?48000 : pt==10 || pt==11?44100 :
             pt==0 || pt==8 || pt==9 || pt==18 || kind=="PCMA" || kind=="PCMU"?8000:0;
        jitter=-1;
        frames=0;
        frameStart=frameEnd=-1;
    }
    if (now>=0) {
        if (!reset && arrival>=0 && rate) {
            const double variation=qAbs(double(now-arrival)-qint32(r.timestamp-stamp)*1000.0/rate);
            jitter=qMax(0.,jitter);
            jitter+=(variation-jitter)/16.;
        }
        // Count one observed video timestamp per access unit, not one per fragment.
        if (video && (!frames || stamp!=r.timestamp)) {
            if (!frames) frameStart=now;
            frameEnd=now;
            ++frames;
        }
    }
    arrival=now;
    stamp=r.timestamp;
}

void Analyzer::append(const PacketRecord &p)
{
    const int row = cursor++;
    if (p.srcIp.isEmpty() || p.dstIp.isEmpty()) return;
    const auto now = p.timestamp.isValid() ? p.timestamp.toMSecsSinceEpoch() : -1;
    auto report = [&](QString protocol, const char *title, Message observation, const char *advice, int previous = -1) {
        ++hits;
        if (events.size() == 500) events.pop_front();
        events.push_back({row, previous, protocol, title, observation, advice});
    };
    const auto src = p.srcIp + "/" + QString::number(p.srcPort);
    const auto dst = p.dstIp + "/" + QString::number(p.dstPort);
    const auto forward = src + ">" + dst;
    const auto reverse = dst + ">" + src;
    auto remember = [&](const QString &key, quint32 seq) {
        if (pending.size() >= 32768 && !pending.contains(key))
            pending.erase(pending.begin());
        pending.insert(key, {row, now, seq});
    };
    if (p.rtp.valid) {
        const auto key = "R" + p.transport + "/" + forward + "/" + QString::number(p.rtp.ssrc);
        ++mediaPackets;
        int id=streamIds.value(key,-1);
        if (id<0 && media.size()<4096) {
            id=media.size();
            streamIds.insert(key,id);
            media.emplaceBack();
        }
        RtpStream *stream=id<0?nullptr:&media[id];
        if (stream) {
            ++stream->packets;
            stream->latest=row;
            if (stream->recentRows.size()==100) stream->recentRows.pop_front();
            stream->recentRows.push_back(row);
            stream->observe(p.rtp,now);
        } else mediaCapped=true;
        const auto last = pending.value(key);
        const quint16 delta = quint16(p.rtp.seq - last.sequence);
        if (last.row >= 0 && now >= last.time && now - last.time < 10000) {
            if (!delta || delta > 65436) return; // duplicate or late arrival
            const auto gap = now - last.time;
            const auto codec = gap >= 500 ? p.rtp.codec.toUpper().remove('.') : QString();
            if (last.time >= 0 && gap >= 500 && delta < 3000 &&
                (codec == "H264" || codec == "H265" || codec == "HEVC" || codec == "PS" || p.rtp.pt == 33)) {
                ++pauses;
                if (stream) ++stream->pauses;
                report("RTP", QT_TRANSLATE_NOOP("RCA", "视频到包停顿"), Message(QT_TRANSLATE_NOOP("RCA", "SSRC %1 · 相邻到包间隔 %2 ms，序号 %3 → %4"))
                       .arg(p.rtp.ssrc).arg(gap).arg(last.sequence).arg(p.rtp.seq),
                       QT_TRANSLATE_NOOP("RCA", "存在卡顿风险。核对源端帧率、暂停操作、抓包遗漏及播放器缓冲。"), last.row);
            }
            if (delta > 1 && delta < 3000) {
                if (stream) ++stream->jumps;
                report("RTP", QT_TRANSLATE_NOOP("RCA", "序号跳变"), Message(QT_TRANSLATE_NOOP("RCA", "SSRC %1 · %2 → %3，跳过 %4 个序号"))
                       .arg(p.rtp.ssrc).arg(last.sequence).arg(p.rtp.seq).arg(delta - 1),
                       QT_TRANSLATE_NOOP("RCA", "检查后续包是否补齐，并核对采集端丢包计数。乱序和抓包遗漏也会造成跳变。"), last.row);
            }
        }
        remember(key, p.rtp.seq);
        return;
    }
    if (p.transport != "TCP" && !(p.transport == "UDP" && (p.srcPort == 53 || p.dstPort == 53))) return;
    follow::L4Info segment;
    if (!follow::extractL4(p.raw, p.linkType, segment)) return;
    const auto &data = segment.payload;
    auto delay = [&](const Sample &request, int threshold, QString protocol, const char *title, const char *advice) {
        const auto ms = now - request.time;
        if (request.row >= 0 && request.time >= 0 && ms >= threshold && ms <= 60000)
            report(protocol, title, Message(QT_TRANSLATE_NOOP("RCA", "抓包点观测间隔 %1 ms，阈值 %2 ms")).arg(ms).arg(threshold),
                   advice, request.row);
    };
    if (!segment.isTcp) {
        if (data.size() < 12) return;
        const auto flags = qFromBigEndian<quint16>(data.constData() + 2);
        if (flags & 0x7800) return;
        const auto id = "/" + QString::fromLatin1(data.left(2).toHex());
        if (!(flags & 0x8000)) {
            if (p.dstPort == 53) remember("D" + forward + id, 0);
        } else if (p.srcPort == 53) {
            const auto query = pending.take("D" + reverse + id);
            delay(query, 200, "DNS", QT_TRANSLATE_NOOP("RCA", "解析响应慢"), QT_TRANSLATE_NOOP("RCA", "对比其他域名的响应时间，检查解析器负载和上游链路。"));
            if (flags & 15)
                report("DNS", QT_TRANSLATE_NOOP("RCA", "解析返回错误"), Message("DNS RCODE = %1").arg(flags & 15),
                       QT_TRANSLATE_NOOP("RCA", "核对查询名和响应码。NXDOMAIN（3）表示域名不存在，可能是正常结果。"), query.row);
        }
        return;
    }
    if (segment.rst || (segment.syn && !segment.ack)) {
        directions.remove(forward);
        directions.remove(reverse);
        pending.remove("H" + reverse);
    }
    if (segment.rst) {
        pending.remove("H" + forward);
        pending.remove("H" + reverse);
        pending.remove("S" + reverse);
        pending.remove("S" + forward);
        report("TCP", QT_TRANSLATE_NOOP("RCA", "连接复位"), QT_TRANSLATE_NOOP("RCA", "观测到 RST 标志"), QT_TRANSLATE_NOOP("RCA", "检查复位前的请求和连接状态，核对发送端日志。主动关闭也可能产生 RST。"));
        return;
    }
    if (segment.syn) {
        if (!segment.ack) {
            pending.remove("H" + forward);
            const auto last = pending.value("S" + forward);
            const bool retry = last.row >= 0 && last.sequence == segment.seq && now >= last.time && now - last.time <= 60000;
            if (retry)
                report("TCP", QT_TRANSLATE_NOOP("RCA", "重复 SYN"), QT_TRANSLATE_NOOP("RCA", "同方向连接请求序号相同"), QT_TRANSLATE_NOOP("RCA", "检查是否缺少 SYN-ACK，排除重复采集后再判断重传。"), last.row);
            const int anchor = retry ? last.anchor : row;
            if (retry) events.back().anchor=anchor;
            remember("S" + forward, segment.seq);
            pending["S" + forward].anchor=anchor;
        } else {
            const auto key = "S" + reverse;
            if (pending.value(key).sequence + 1u == segment.ackNumber)
                delay(pending.take(key), 300, "TCP", QT_TRANSLATE_NOOP("RCA", "建连响应慢"), QT_TRANSLATE_NOOP("RCA", "观测区间为 SYN 到 SYN-ACK，检查路径时延和服务端响应。"));
        }
        return;
    }
    // Match cumulative ACKs to exact segment ends, including sequence wrap.
    // A repeated segment makes the timing of that ACK ambiguous.
    if (segment.ack) {
        auto it = directions.find(reverse);
        if (it != directions.end()) {
            auto &outstanding = it->data;
            qint64 elapsed = -1;
            bool ambiguous = false;
            for (auto entry = outstanding.begin(); entry != outstanding.end();) {
                const quint32 end = entry->sent.sequence + entry->length;
                if (quint32(segment.ackNumber - end) >= 0x80000000u) {
                    ++entry;
                    continue;
                }
                ambiguous |= entry->repeated;
                if (segment.ackNumber == end && entry->sent.time >= 0)
                    elapsed = now - entry->sent.time;
                entry = outstanding.erase(entry);
            }
            const bool pure = data.isEmpty() && segment.window && !segment.fin && now>=0;
            const auto prior = it->ack;
            if (pure && !outstanding.empty() && prior.row>=0 && prior.sequence==segment.ackNumber
                && prior.time<=now && now-prior.time<=3000 && it->window==segment.window) {
                ++it->duplicates;
                report("TCP", QT_TRANSLATE_NOOP("RCA","重复 ACK"),
                    Message(QT_TRANSLATE_NOOP("RCA","ACK %1 · 连续重复 %2 次，仍有未确认数据")).arg(segment.ackNumber).arg(it->duplicates),
                    QT_TRANSLATE_NOOP("RCA","检查反向数据的序号缺口、乱序和重复采集。"),prior.row);
                events.back().anchor=prior.anchor;
                it->symptom={row,now};
            } else it->duplicates=0;
            it->ack={pure?row:-1,now,segment.ackNumber,it->duplicates?prior.anchor:row};
            it->window=segment.window;
            if (!ambiguous && elapsed >= 0 && elapsed <= 60000) {
                if (delays.size() == 120) delays.pop_front();
                delays.push_back(int(elapsed));
                ++samples;
            }
        }
    }
    const bool zero = segment.ack && !segment.window;
    bool repeated = false;
    if (zero || !data.isEmpty()) {
        if (directions.size() >= 4096 && !directions.contains(forward))
            directions.erase(directions.begin());
        auto &flow = directions[forward];
        if (zero) {
            report("TCP", QT_TRANSLATE_NOOP("RCA", "接收窗口为零"), QT_TRANSLATE_NOOP("RCA", "ACK 报文通告窗口为 0"), QT_TRANSLATE_NOOP("RCA", "发送此报文的端点暂时无法接收更多数据。检查应用读取速度和缓冲区占用。"));
            flow.symptom = {row, now};
        }
        if (!data.isEmpty()) {
            const auto fingerprint = qHash(data);
            for (auto &entry : flow.data) {
                if (entry.sent.sequence != segment.seq || entry.length != data.size()
                    || entry.fingerprint != fingerprint || entry.sent.time < 0
                    || now < entry.sent.time || now - entry.sent.time > 60000) continue;
                entry.repeated = repeated = true;
                ++repeats;
                flow.symptom = {row, now};
                const bool fast = flow.duplicates>=3 && flow.ack.sequence==segment.seq
                    && now>=flow.ack.time && now-flow.ack.time<=1000 && entry.sent.row<flow.ack.anchor;
                report("TCP", fast ? QT_TRANSLATE_NOOP("RCA","疑似快速重传") : QT_TRANSLATE_NOOP("RCA", "疑似数据重传"), Message(QT_TRANSLATE_NOOP("RCA", "SEQ %1 · %2 字节，间隔 %3 ms，负载指纹一致"))
                       .arg(segment.seq).arg(data.size()).arg(now - entry.sent.time),
                       QT_TRANSLATE_NOOP("RCA", "未见覆盖该段的确认。检查反向 ACK、链路丢包和镜像重复采集。"), entry.sent.row);
                events.back().anchor=entry.sent.row;
                if (fast) {
                    events.back().related=flow.ack.row;
                    flow.duplicates=0;
                }
                break;
            }
            if (!repeated) {
                // Compare sequence numbers modulo 2^32. Only report late data inside a known hole.
                const quint32 end=segment.seq+quint32(data.size());
                if (flow.high.row<0 || now<flow.high.time || now-flow.high.time>60000) {
                    flow.gaps.clear();
                    flow.high={row,now,end};
                } else {
                    const auto expected=flow.high.sequence;
                    if (qint32(segment.seq-expected)>0) {
                        report("TCP",QT_TRANSLATE_NOOP("RCA","数据序号缺口"),
                            Message(QT_TRANSLATE_NOOP("RCA","预期 SEQ %1，实际 %2，缺口 %3 字节")).arg(expected).arg(segment.seq).arg(quint32(segment.seq-expected)),
                            QT_TRANSLATE_NOOP("RCA","检查后续补包和抓包遗漏，缺口本身不能证明丢包。"),flow.high.row);
                        if (flow.gaps.size()==32) flow.gaps.pop_front();
                        flow.gaps.push_back({expected,segment.seq,row});
                        flow.symptom={row,now};
                    }
                    for (auto gap=flow.gaps.begin();gap!=flow.gaps.end();++gap) {
                        if (qint32(segment.seq-gap->start)<0 || qint32(end-gap->end)>0
                            || qint32(segment.seq-gap->end)>=0) continue;
                        report("TCP",QT_TRANSLATE_NOOP("RCA","缺口补包"),
                            Message(QT_TRANSLATE_NOOP("RCA","SEQ %1 · %2 字节落在先前缺口内")).arg(segment.seq).arg(data.size()),
                            QT_TRANSLATE_NOOP("RCA","可能是乱序或重传。关联报文可查看首次发现缺口的位置。"),gap->row);
                        const auto old=*gap;
                        flow.gaps.erase(gap);
                        if (old.start!=segment.seq) flow.gaps.push_back({old.start,segment.seq,old.row});
                        if (old.end!=end) flow.gaps.push_back({end,old.end,old.row});
                        if (flow.gaps.size()>32) flow.gaps.pop_front();
                        break;
                    }
                    if (qint32(end-expected)>0) flow.high={row,now,end};
                }
                if (flow.data.size() == 64) flow.data.pop_front();
                flow.data.push_back({{row,now,segment.seq},quint32(data.size()),fingerprint});
            }
        }
    }
    if (repeated) return;
    if (p.proto != "HTTP" && !p.parsedHttp) return;
    if (data.startsWith("HTTP/1.") && data.size() >= 12) {
        const int code = data.mid(9, 3).toInt();
        if (code < 200 || code > 599) return;
        const auto request = pending.take("H" + reverse);
        const auto initial = hits;
        delay(request, 1000, "HTTP", QT_TRANSLATE_NOOP("RCA", "响应等待过长"), QT_TRANSLATE_NOOP("RCA", "从请求行到响应状态行，包含上传和网络传输时间。结合服务端日志核对耗时。"));
        if (code >= 500)
            report("HTTP", QT_TRANSLATE_NOOP("RCA", "服务端错误"), Message("HTTP %1").arg(code), QT_TRANSLATE_NOOP("RCA", "检查网关和上游服务日志，核对同一请求的处理结果。"), request.row);
        if (hits > initial && request.row >= 0 && request.time >= 0 && now >= request.time
            && now - request.time <= 60000) {
            Sample evidence;
            for (const auto &key : {forward, reverse}) {
                const auto it = directions.constFind(key);
                if (it != directions.cend() && it->symptom.row >= request.row &&
                    it->symptom.row > evidence.row && it->symptom.time >= request.time &&
                    it->symptom.time <= now) evidence = it->symptom;
            }
            if (evidence.row >= 0) {
                for (auto i = hits - initial; i > 0; --i) {
                    auto &event = events[events.size() - i];
                    event.related = evidence.row;
                }
            }
        }
    } else if (data.left(8192).split('\n').value(0).contains(" HTTP/1.")) {
        remember("H" + forward, segment.seq);
    }
}
}
