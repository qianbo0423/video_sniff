#include "protocols.h"

#include <QDateTime>
#include <QTimeZone>

namespace proto {

namespace {

QString rtpPayloadTypeName(quint8 pt)
{
    switch (pt) {
    case 0: return QStringLiteral("PCMU（G.711 μ-law）");
    case 3: return QStringLiteral("GSM");
    case 4: return QStringLiteral("G723");
    case 5: return QStringLiteral("DVI4");
    case 6: return QStringLiteral("DVI4");
    case 7: return QStringLiteral("LPC");
    case 8: return QStringLiteral("PCMA（G.711 A-law）");
    case 9: return QStringLiteral("G722");
    case 10: return QStringLiteral("L16（立体声）");
    case 11: return QStringLiteral("L16（单声道）");
    case 12: return QStringLiteral("QCELP");
    case 13: return QStringLiteral("CN（舒适噪声）");
    case 14: return QStringLiteral("MPA（MPEG Audio）");
    case 15: return QStringLiteral("G728");
    case 16: return QStringLiteral("DVI4");
    case 17: return QStringLiteral("DVI4");
    case 18: return QStringLiteral("G729");
    case 25: return QStringLiteral("CelB");
    case 26: return QStringLiteral("JPEG");
    case 28: return QStringLiteral("nv");
    case 31: return QStringLiteral("H261");
    case 32: return QStringLiteral("MPV（MPEG Video）");
    case 33: return QStringLiteral("MP2T（MPEG-TS）");
    case 34: return QStringLiteral("H263");
    default:
        if (pt >= 96)
            return QStringLiteral("动态负载（由 SDP 定义，常见 H.264/H.265/AAC/Opus 等）");
        if (pt >= 64)
            return QStringLiteral("保留 / 动态负载");
        return QStringLiteral("未分配");
    }
}

QString rtpPayloadTypeShort(quint8 pt)
{
    switch (pt) {
    case 0: return QStringLiteral("PCMU");
    case 3: return QStringLiteral("GSM");
    case 4: return QStringLiteral("G723");
    case 8: return QStringLiteral("PCMA");
    case 9: return QStringLiteral("G722");
    case 14: return QStringLiteral("MPA");
    case 18: return QStringLiteral("G729");
    case 26: return QStringLiteral("JPEG");
    case 31: return QStringLiteral("H261");
    case 32: return QStringLiteral("MPV");
    case 33: return QStringLiteral("MP2T");
    case 34: return QStringLiteral("H263");
    default:
        if (pt >= 96)
            return QStringLiteral("动态");
        return QStringLiteral("PT%1").arg(pt);
    }
}

QString rtcpTypeName(quint8 pt)
{
    switch (pt) {
    case 200: return QStringLiteral("SR（发送者报告）");
    case 201: return QStringLiteral("RR（接收者报告）");
    case 202: return QStringLiteral("SDES（源描述）");
    case 203: return QStringLiteral("BYE（离开）");
    case 204: return QStringLiteral("APP（应用自定义）");
    case 205: return QStringLiteral("RTPFB（传输层反馈）");
    case 206: return QStringLiteral("PSFB（负载相关反馈）");
    case 207: return QStringLiteral("XR（扩展报告）");
    default: return QStringLiteral("未知类型 %1").arg(pt);
    }
}

QString rtcpShortName(quint8 pt)
{
    switch (pt) {
    case 200: return QStringLiteral("SR");
    case 201: return QStringLiteral("RR");
    case 202: return QStringLiteral("SDES");
    case 203: return QStringLiteral("BYE");
    case 204: return QStringLiteral("APP");
    case 205: return QStringLiteral("RTPFB");
    case 206: return QStringLiteral("PSFB");
    case 207: return QStringLiteral("XR");
    default: return QStringLiteral("RTCP-%1").arg(pt);
    }
}

QString ntpText(quint32 sec, quint32 frac)
{
    if (sec > 2208988800u) {
        const qint64 msecs = qint64(sec - 2208988800u) * 1000
                             + qint64((double(frac) * 1000.0) / 4294967296.0);
        return QDateTime::fromMSecsSinceEpoch(msecs, QTimeZone::UTC).toLocalTime()
            .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
    }
    return QStringLiteral("0x%1.%2").arg(sec, 8, 16, QChar('0')).arg(frac, 8, 16, QChar('0'));
}

void appendReportBlocks(QStringList &lines, const unsigned char *d, int blockOffset,
                        int count, int availableBlocks)
{
    const int n = qMin(qMin(count, availableBlocks), 8);
    for (int i = 0; i < n; ++i) {
        const unsigned char *b = d + blockOffset + i * 24;
        const double loss = double(b[4]) * 100.0 / 256.0;
        const quint32 cumLost = (quint32(b[5]) << 16) | (quint32(b[6]) << 8) | quint32(b[7]);
        lines << QStringLiteral("  报告块 %1: SSRC=0x%2 丢包率=%3% 累计丢包=%4 最高序列=%5 抖动=%6 LSR=0x%7 DLSR=%8")
                     .arg(i + 1)
                     .arg(hex32(be32(b)))
                     .arg(loss, 0, 'f', 2)
                     .arg(cumLost)
                     .arg(be32(b + 8))
                     .arg(be32(b + 12))
                     .arg(hex32(be32(b + 16)))
                     .arg(be32(b + 20));
    }
    if (count > n)
        lines << QStringLiteral("  …其余 %1 个报告块未显示").arg(count - n);
}

} // namespace

bool rtpExcludedPort(quint16 port)
{
    // Well-known UDP services that are never plain RTP. Keeps the RTP heuristic
    // from misclassifying DNS/SSDP/mDNS/STUN/QUIC/SIP/WS-Discovery traffic.
    switch (port) {
    case 53: case 67: case 68: case 69: case 123: case 137: case 138:
    case 161: case 162: case 443: case 500: case 514: case 1900:
    case 3478: case 3702: case 4500: case 5060: case 5061: case 5349:
    case 5353: case 5355:
        return true;
    default:
        return false;
    }
}

bool rtcpChainValid(const unsigned char *d, int len)
{
    if (!d || len < 8)
        return false;
    int off = 0;
    int count = 0;
    while (off < len && count < 16) {
        if (off + 8 > len)
            return false;
        if ((d[off] >> 6) != 2)
            return false;
        const quint8 pt = d[off + 1];
        if (pt < 200 || pt > 207)
            return false;
        const int total = (int(be16(d + off + 2)) + 1) * 4;
        if (total < 8 || off + total > len)
            return false;
        if (d[off] & 0x20) { // padding bit
            const int pad = d[off + total - 1];
            if (pad == 0 || pad > total - 4)
                return false;
        }
        off += total;
        ++count;
    }
    return off == len;
}

bool rtpHeaderValid(const unsigned char *d, int len, bool strict,
                    int *hdrOut, int *payloadOut, int *padOut)
{
    if (!d || len < 12)
        return false;
    if ((d[0] >> 6) != 2)
        return false;

    const int cc = d[0] & 0x0F;
    const bool hasExt = (d[0] & 0x10) != 0;
    const bool hasPad = (d[0] & 0x20) != 0;

    int hdr = 12 + cc * 4;
    if (hdr > len)
        return false;
    if (hasExt) {
        if (hdr + 4 > len)
            return false;
        const int words = be16(d + hdr + 2);
        hdr += 4 + words * 4;
        if (hdr > len)
            return false;
    }
    int padLen = 0;
    if (hasPad) {
        if (hdr >= len)
            return false;
        padLen = d[len - 1];
        if (padLen == 0 || hdr + padLen > len)
            return false;
    }

    if (strict) {
        const quint8 b1 = d[1];
        // M=1 and PT 64..95 is the RTCP packet-type range (RFC 5761 mux).
        if (b1 >= 192 && b1 <= 223)
            return false;
        const quint8 pt = b1 & 0x7F;
        // RTP static payload types are 0..34; dynamic ones are 96..127.
        // 35..95 are unassigned/reserved, accepting them causes too many false hits.
        if (!(pt <= 34 || pt >= 96))
            return false;
    }

    if (hdrOut) *hdrOut = hdr;
    if (payloadOut) *payloadOut = len - hdr - padLen;
    if (padOut) *padOut = padLen;
    return true;
}

bool rtpPayloadStrongEvidence(const unsigned char *p, int len)
{
    if (!p || len <= 0)
        return false;

    // ---- MPEG-2 PS pack / system header start code ----
    if (len >= 4 && p[0] == 0 && p[1] == 0 && p[2] == 1
        && (p[3] == 0xBA || p[3] == 0xBB))
        return true;

    // ---- AAC: ADTS / LOAS / RFC 3640 AU headers ----
    if (len >= 4) {
        const quint8 a0 = p[0];
        const quint8 a1 = p[1];
        if (a0 == 0xFF && (a1 & 0xF6) == 0xF0)
            return true;
        if (a0 == 0x56 && (a1 & 0xE0) == 0xE0)
            return true;
        const int hdrBits = (int(a0) << 8) | int(a1);
        if (hdrBits > 0 && (hdrBits % 16) == 0) {
            const int hdrBytes = hdrBits / 8;
            const int n = hdrBits / 16;
            if (n > 0 && 2 + hdrBytes <= len) {
                int sum = 0;
                bool ok = true;
                for (int i = 0; i < n; ++i) {
                    const int off = 2 + i * 2;
                    if (off + 2 > len) { ok = false; break; }
                    const int au = (int(p[off]) << 8) | int(p[off + 1]);
                    const int size = (au >> 3) & 0x1FFF;
                    if (size <= 0) { ok = false; break; }
                    sum += size;
                    if (2 + hdrBytes + sum > len) { ok = false; break; }
                }
                if (ok && sum == len - 2 - hdrBytes)
                    return true;
            }
        }
    }

    // ---- H.264: single IDR / SPS, STAP-A, FU-A start ----
    if ((p[0] & 0x80) == 0) {
        const int type = p[0] & 0x1F;
        if (p[0] == 0x65)
            return true;
        if (p[0] == 0x67 && len >= 4) {
            static const quint8 kProfiles[] = {44, 66, 77, 83, 86, 88, 100, 110, 118,
                                               122, 128, 134, 135, 138, 139, 244};
            for (quint8 prof : kProfiles) {
                if (p[1] == prof && p[3] != 0)
                    return true;
            }
        }
        if (p[0] == 0x78 && type == 24 && len >= 5) {
            const int nalLen = (int(p[1]) << 8) | int(p[2]);
            if (nalLen > 0 && 3 + nalLen <= len) {
                const int inner = p[3] & 0x1F;
                if (inner >= 1 && inner <= 23)
                    return true;
            }
        }
        if (p[0] == 0x7C && type == 28 && len >= 2) {
            const quint8 fh = p[1];
            const int inner = fh & 0x1F;
            if ((fh & 0xC0) == 0x80
                && (inner == 5 || inner == 7 || inner == 8))
                return true;
        }
    }

    // ---- H.265: VPS/SPS/PPS/IRAP (layer 0), AP, FU start ----
    if ((p[0] & 0x80) == 0 && len >= 2) {
        const int type = (p[0] >> 1) & 0x3F;
        const int layer = (p[1] >> 3) & 0x1F;
        const int tid = p[1] & 0x07;
        if (layer == 0 && tid != 0
            && (type == 32 || type == 33 || type == 34 || type == 19 || type == 20
                || type == 21 || type == 39))
            return true;
        if (p[0] == 0x60 && type == 48 && layer == 0 && tid != 0 && len >= 6) {
            const int nalLen = (int(p[2]) << 8) | int(p[3]);
            if (nalLen >= 2 && 4 + nalLen <= len) {
                const int inner = (p[4] >> 1) & 0x3F;
                if (inner <= 47)
                    return true;
            }
        }
        if (p[0] == 0x62 && type == 49 && layer == 0 && tid != 0 && len >= 3) {
            const quint8 fh = p[2];
            const int inner = fh & 0x3F;
            if ((fh & 0xC0) == 0x80
                && (inner == 19 || inner == 20 || inner == 21 || inner == 32
                    || inner == 33 || inner == 34 || inner == 39))
                return true;
        }
    }

    return false;
}

bool tryParseRtcp(const unsigned char *d, int len, PacketRecord &rec, PktCount &stats,
                  const QString &infoPrefix)
{
    if (!rtcpChainValid(d, len))
        return false;

    QStringList typeNames;
    QString firstSsrc;
    QString cname;
    int off = 0;
    int guard = 0;

    while (off + 4 <= len && guard < 32) {
        ++guard;
        const unsigned char *h = d + off;
        const quint8 b0 = h[0];
        const quint8 pt = h[1];
        const int sc = b0 & 0x1F;
        const int total = (int(be16(h + 2)) + 1) * 4;
        const int end = off + total;

        typeNames << rtcpShortName(pt);
        DetailGroup g;
        g.protocol = typeNames.last();
        g.title = QStringLiteral("RTCP %1").arg(rtcpTypeName(pt));
        g.lines << QStringLiteral("版本: %1，填充(P): %2，报告/源计数: %3，长度: %4 字节")
                       .arg(b0 >> 6)
                       .arg((b0 & 0x20) ? QStringLiteral("是") : QStringLiteral("否"))
                       .arg(sc)
                       .arg(total);

        switch (pt) {
        case 200: { // SR
            if (total >= 28) {
                const quint32 ssrc = be32(h + 4);
                const quint32 ntpSec = be32(h + 8);
                const quint32 ntpFrac = be32(h + 12);
                const quint32 rtpTs = be32(h + 16);
                const quint32 pktCnt = be32(h + 20);
                const quint32 octCnt = be32(h + 24);
                if (firstSsrc.isEmpty())
                    firstSsrc = hex32(ssrc);
                g.lines << QStringLiteral("发送方 SSRC: 0x%1").arg(hex32(ssrc))
                        << QStringLiteral("NTP 时间戳: %1").arg(ntpText(ntpSec, ntpFrac))
                        << QStringLiteral("RTP 时间戳: %1").arg(rtpTs)
                        << QStringLiteral("发送包数: %1").arg(pktCnt)
                        << QStringLiteral("发送字节数: %1").arg(octCnt)
                        << QStringLiteral("报告块数: %1").arg(sc);
                appendReportBlocks(g.lines, d, off + 28, sc, (total - 28) / 24);
            } else {
                g.lines << QStringLiteral("SR 长度不足（%1 字节），无法解析发送者信息").arg(total);
            }
            break;
        }
        case 201: { // RR
            if (total >= 8) {
                const quint32 ssrc = be32(h + 4);
                if (firstSsrc.isEmpty())
                    firstSsrc = hex32(ssrc);
                g.lines << QStringLiteral("报告方 SSRC: 0x%1").arg(hex32(ssrc))
                        << QStringLiteral("报告块数: %1").arg(sc);
                appendReportBlocks(g.lines, d, off + 8, sc, (total - 8) / 24);
            } else {
                g.lines << QStringLiteral("RR 长度不足（%1 字节）").arg(total);
            }
            break;
        }
        case 202: { // SDES
            int pos = off + 4;
            int chunks = 0;
            while (pos + 4 <= end) {
                const quint32 ssrc = be32(d + pos);
                pos += 4;
                QStringList items;
                while (pos < end) {
                    const quint8 it = d[pos];
                    if (it == 0) { // END
                        ++pos;
                        break;
                    }
                    if (pos + 2 > end)
                        break;
                    const quint8 ilen = d[pos + 1];
                    pos += 2;
                    if (pos + ilen > end)
                        break;
                    const QString val = QString::fromUtf8(reinterpret_cast<const char *>(d + pos), ilen);
                    pos += ilen;
                    QString label;
                    switch (it) {
                    case 1: label = QStringLiteral("CNAME"); if (cname.isEmpty()) cname = val; break;
                    case 2: label = QStringLiteral("NAME"); break;
                    case 3: label = QStringLiteral("EMAIL"); break;
                    case 4: label = QStringLiteral("PHONE"); break;
                    case 5: label = QStringLiteral("LOC"); break;
                    case 6: label = QStringLiteral("TOOL"); break;
                    case 7: label = QStringLiteral("NOTE"); break;
                    case 8: label = QStringLiteral("PRIV"); break;
                    default: label = QStringLiteral("项 %1").arg(it); break;
                    }
                    items << QStringLiteral("%1=%2").arg(label, val);
                }
                g.lines << QStringLiteral("  块 SSRC=0x%1: %2")
                               .arg(hex32(ssrc), items.isEmpty() ? QStringLiteral("（无条目）") : items.join(QStringLiteral("; ")));
                ++chunks;
                if (chunks >= 12)
                    break;
            }
            if (chunks == 0)
                g.lines << QStringLiteral("未包含有效的 SDES 块");
            break;
        }
        case 203: { // BYE
            const int nSsrc = qMin(sc, (total - 4) / 4);
            QStringList ssrcList;
            int pos = off + 4;
            for (int i = 0; i < nSsrc; ++i) {
                ssrcList << QStringLiteral("0x%1").arg(hex32(be32(d + pos)));
                pos += 4;
            }
            if (!ssrcList.isEmpty() && firstSsrc.isEmpty())
                firstSsrc = ssrcList.first().mid(2);
            g.lines << QStringLiteral("离开的 SSRC: %1")
                           .arg(ssrcList.isEmpty() ? QStringLiteral("（无）") : ssrcList.join(QStringLiteral(", ")));
            if (pos < end) {
                const int rlen = qMin(int(d[pos]), end - pos - 1);
                const QString reason = QString::fromUtf8(reinterpret_cast<const char *>(d + pos + 1), qMax(0, rlen));
                if (!reason.isEmpty())
                    g.lines << QStringLiteral("原因: %1").arg(reason);
            }
            break;
        }
        case 204: { // APP
            if (total >= 12) {
                const quint32 ssrc = be32(h + 4);
                if (firstSsrc.isEmpty())
                    firstSsrc = hex32(ssrc);
                QByteArray name(reinterpret_cast<const char *>(h + 8), 4);
                const int dlen = total - 12;
                g.lines << QStringLiteral("SSRC: 0x%1").arg(hex32(ssrc))
                        << QStringLiteral("名称: %1").arg(QString::fromLatin1(name).trimmed());
                if (dlen > 0) {
                    const int shown = qMin(dlen, 32);
                    QString hex;
                    for (int i = 0; i < shown; ++i)
                        hex += QStringLiteral("%1 ").arg(d[off + 12 + i], 2, 16, QChar('0')).toUpper();
                    g.lines << QStringLiteral("应用数据（%1 字节）: %2%3")
                                   .arg(dlen).arg(hex, dlen > shown ? QStringLiteral("…") : QString());
                }
            }
            break;
        }
        case 205: { // RTPFB
            if (total >= 12) {
                const quint32 sender = be32(h + 4);
                const quint32 media = be32(h + 8);
                if (firstSsrc.isEmpty())
                    firstSsrc = hex32(sender);
                const int fmt = b0 & 0x1F;
                QString fmtName = QStringLiteral("FMT=%1").arg(fmt);
                if (fmt == 1) fmtName = QStringLiteral("Generic NACK（通用否定确认）");
                else if (fmt == 15) fmtName = QStringLiteral("AFB / REMB（带宽估计）");
                g.lines << QStringLiteral("发送方 SSRC: 0x%1").arg(hex32(sender))
                        << QStringLiteral("媒体源 SSRC: 0x%1").arg(hex32(media))
                        << QStringLiteral("反馈类型: %1").arg(fmtName);
                if (fmt == 1) {
                    QStringList lost;
                    int pos = off + 12;
                    while (pos + 4 <= end && lost.size() < 64) {
                        const quint16 pid = be16(d + pos);
                        const quint16 blp = be16(d + pos + 2);
                        lost << QString::number(pid);
                        for (int bit = 0; bit < 16; ++bit) {
                            if (blp & (1u << bit))
                                lost << QString::number((pid + bit + 1) & 0xFFFF);
                        }
                        pos += 4;
                    }
                    if (!lost.isEmpty())
                        g.lines << QStringLiteral("请求重传的包序号: %1").arg(lost.join(QStringLiteral(", ")));
                } else if (fmt == 15) {
                    const int dlen = total - 12;
                    if (dlen >= 13 && end - off >= 25 && QByteArray(reinterpret_cast<const char *>(h + 12), 4) == "REMB") {
                        const int nSsrc = h[16];
                        const int exp = h[17];
                        const quint32 mantissa = (quint32(h[18]) << 16) | (quint32(h[19]) << 8) | quint32(h[20]);
                        const quint64 bitrate = quint64(mantissa) << exp;
                        g.lines << QStringLiteral("REMB 总带宽: %1 kbps（指数=%2，尾数=%3，SSRC 数=%4）")
                                       .arg(bitrate / 1000).arg(exp).arg(mantissa).arg(nSsrc);
                        int pos = off + 21;
                        QStringList list;
                        for (int i = 0; i < nSsrc && pos + 4 <= end; ++i, pos += 4)
                            list << QStringLiteral("0x%1").arg(hex32(be32(d + pos)));
                        if (!list.isEmpty())
                            g.lines << QStringLiteral("REMB 目标 SSRC: %1").arg(list.join(QStringLiteral(", ")));
                    } else if (dlen > 0) {
                        const int n = qMin(dlen, 32);
                        QString hex;
                        for (int i = 0; i < n; ++i)
                            hex += QStringLiteral("%1 ").arg(h[12 + i], 2, 16, QChar('0')).toUpper();
                        g.lines << QStringLiteral("反馈数据（%1 字节）: %2%3")
                                       .arg(dlen).arg(hex, dlen > n ? QStringLiteral("…") : QString());
                    }
                }
            }
            break;
        }
        case 206: { // PSFB
            if (total >= 12) {
                const quint32 sender = be32(h + 4);
                const quint32 media = be32(h + 8);
                if (firstSsrc.isEmpty())
                    firstSsrc = hex32(sender);
                const int fmt = b0 & 0x1F;
                QString fmtName = QStringLiteral("FMT=%1").arg(fmt);
                switch (fmt) {
                case 1: fmtName = QStringLiteral("PLI（图像丢失指示，请求关键帧）"); break;
                case 2: fmtName = QStringLiteral("SLI（切片丢失指示）"); break;
                case 3: fmtName = QStringLiteral("RPSI（参考图像选择指示）"); break;
                case 4: fmtName = QStringLiteral("FIR（全帧内请求）"); break;
                case 15: fmtName = QStringLiteral("AFB（应用层反馈）"); break;
                default: break;
                }
                g.lines << QStringLiteral("发送方 SSRC: 0x%1").arg(hex32(sender))
                        << QStringLiteral("媒体源 SSRC: 0x%1").arg(hex32(media))
                        << QStringLiteral("反馈类型: %1").arg(fmtName);
                if (fmt == 4) {
                    int pos = off + 12;
                    int n = 0;
                    while (pos + 8 <= end && n < 8) {
                        g.lines << QStringLiteral("  FIR 条目: 目标 SSRC=0x%1，序列号=%2")
                                       .arg(hex32(be32(d + pos))).arg(d[pos + 4]);
                        pos += 8;
                        ++n;
                    }
                } else if (end - off > 12) {
                    const int dlen = total - 12;
                    const int n = qMin(dlen, 24);
                    QString hex;
                    for (int i = 0; i < n; ++i)
                        hex += QStringLiteral("%1 ").arg(h[12 + i], 2, 16, QChar('0')).toUpper();
                    g.lines << QStringLiteral("反馈数据（%1 字节）: %2%3")
                                   .arg(dlen).arg(hex, dlen > n ? QStringLiteral("…") : QString());
                }
            }
            break;
        }
        case 207: { // XR
            if (total >= 8) {
                const quint32 ssrc = be32(h + 4);
                if (firstSsrc.isEmpty())
                    firstSsrc = hex32(ssrc);
                g.lines << QStringLiteral("发送方 SSRC: 0x%1").arg(hex32(ssrc));
                int pos = off + 8;
                int blocks = 0;
                while (pos + 4 <= end && blocks < 12) {
                    const quint8 bt = d[pos];
                    const int blen = (int(be16(d + pos + 2)) + 1) * 4;
                    if (blen < 4 || pos + blen > end)
                        break;
                    QString btName = QStringLiteral("块类型 %1").arg(bt);
                    switch (bt) {
                    case 1: btName = QStringLiteral("LRLE（丢包游程长度）"); break;
                    case 2: btName = QStringLiteral("DRLE（重复包游程长度）"); break;
                    case 3: btName = QStringLiteral("PRT（包接收时间）"); break;
                    case 4: btName = QStringLiteral("DLRR（接收者参考时间）"); break;
                    case 5: btName = QStringLiteral("SSRR（统计摘要）"); break;
                    case 6: btName = QStringLiteral("VM（VoIP 度量）"); break;
                    default: break;
                    }
                    g.lines << QStringLiteral("  %1，长度 %2 字节").arg(btName).arg(blen);
                    pos += blen;
                    ++blocks;
                }
            }
            break;
        }
        default:
            g.lines << QStringLiteral("未解析的 RTCP 类型 %1").arg(pt);
            break;
        }

        rec.details.append(g);
        off = end;
    }

    rec.proto = QStringLiteral("RTCP");
    ++stats.n_rtcp;

    QString info = infoPrefix + typeNames.join(QStringLiteral(" + "));
    if (!firstSsrc.isEmpty())
        info += QStringLiteral("  SSRC=0x") + firstSsrc;
    if (!cname.isEmpty())
        info += QStringLiteral("  CNAME=") + truncateForInfo(cname, 48);
    rec.info = info;
    return true;
}

bool tryParseRtp(const unsigned char *d, int len, quint16 sport, quint16 dport, bool relaxed,
                 PacketRecord &rec, PktCount &stats, const QString &infoPrefix)
{
    const bool strict = !relaxed;
    int hdr = 0;
    int payloadLen = 0;
    int padLen = 0;
    if (!rtpHeaderValid(d, len, strict, &hdr, &payloadLen, &padLen))
        return false;
    if (strict && (rtpExcludedPort(sport) || rtpExcludedPort(dport)))
        return false;

    const quint8 b0 = d[0];
    const quint8 b1 = d[1];
    const int cc = b0 & 0x0F;
    const bool hasPad = (b0 & 0x20) != 0;
    const bool hasExt = (b0 & 0x10) != 0;
    const bool marker = (b1 & 0x80) != 0;
    const quint8 pt = b1 & 0x7F;
    const quint16 seq = be16(d + 2);
    const quint32 ts = be32(d + 4);
    const quint32 ssrc = be32(d + 8);

    DetailGroup g;
    g.title = QStringLiteral("RTP");
    g.lines << QStringLiteral("版本: %1").arg(b0 >> 6)
            << QStringLiteral("填充 (P): %1，扩展 (X): %2，CSRC 数: %3")
                   .arg(hasPad ? QStringLiteral("是") : QStringLiteral("否"))
                   .arg(hasExt ? QStringLiteral("是") : QStringLiteral("否"))
                   .arg(cc)
            << QStringLiteral("标记 (M): %1").arg(marker ? QStringLiteral("是（重要事件，如帧结束）") : QStringLiteral("否"))
            << QStringLiteral("负载类型 (PT): %1 - %2").arg(pt).arg(rtpPayloadTypeName(pt))
            << QStringLiteral("序列号: %1").arg(seq)
            << QStringLiteral("时间戳 (RTP): %1").arg(ts)
            << QStringLiteral("同步源 SSRC: 0x%1").arg(hex32(ssrc));

    if (cc > 0) {
        QStringList csrc;
        for (int i = 0; i < cc; ++i)
            csrc << QStringLiteral("0x%1").arg(hex32(be32(d + 12 + i * 4)));
        g.lines << QStringLiteral("CSRC 列表: %1").arg(csrc.join(QStringLiteral(", ")));
    }
    if (hasExt) {
        const int base = 12 + cc * 4;
        const quint16 profile = be16(d + base);
        const quint16 words = be16(d + base + 2);
        g.lines << QStringLiteral("扩展头: Profile=0x%1，长度=%2 字节")
                       .arg(hex16(profile)).arg(int(words) * 4);
    }
    if (hasPad && padLen > 0)
        g.lines << QStringLiteral("填充字节数: %1").arg(padLen);
    g.lines << QStringLiteral("头部长度: %1 字节").arg(hdr)
            << QStringLiteral("负载长度: %1 字节").arg(qMax(0, payloadLen));
    if (pt >= 96 && strict)
        g.lines << QStringLiteral("说明: 动态负载类型的具体编码由 RTSP/SIP 的 SDP（a=rtpmap）协商");

    rec.details.append(g);
    rec.proto = QStringLiteral("RTP");
    ++stats.n_rtp;

    QString info = infoPrefix + QStringLiteral("PT=%1(%2)%3 seq=%4 ts=%5 SSRC=0x%6")
                                  .arg(pt)
                                  .arg(rtpPayloadTypeShort(pt))
                                  .arg(marker ? QStringLiteral(" M") : QString())
                                  .arg(seq)
                                  .arg(ts)
                                  .arg(hex32(ssrc));
    rec.info = info;
    rec.rtp.valid = true;
    rec.rtp.pt = pt;
    rec.rtp.marker = marker;
    rec.rtp.seq = seq;
    rec.rtp.timestamp = ts;
    rec.rtp.ssrc = ssrc;
    if (payloadLen > 0)
        rec.rtp.payload = QByteArray(reinterpret_cast<const char *>(d + hdr), payloadLen);
    return true;
}

} // namespace proto
