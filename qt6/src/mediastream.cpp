#include "mediastream.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QMap>
#include <QSet>

namespace media {

namespace {

enum CodecIndex { CodecPS = 0, CodecH264 = 1, CodecH265 = 2, CodecAAC = 3, CodecCount = 4 };

QString codecName(int c)
{
    switch (c) {
    case CodecPS:   return QStringLiteral("PS");
    case CodecH264: return QStringLiteral("H264");
    case CodecH265: return QStringLiteral("H265");
    case CodecAAC:  return QStringLiteral("AAC");
    default:        return QString();
    }
}

int codecFromToken(const QString &token)
{
    const QString t = token.toUpper();
    if (t == QLatin1String("H264") || t == QLatin1String("H.264"))
        return CodecH264;
    if (t == QLatin1String("H265") || t == QLatin1String("H.265") || t == QLatin1String("HEVC"))
        return CodecH265;
    if (t == QLatin1String("PS") || t == QLatin1String("MP2P") || t == QLatin1String("MPEG-PS")
        || t == QLatin1String("MPEGPS") || t == QLatin1String("MPEG2-PS"))
        return CodecPS;
    if (t == QLatin1String("AAC") || t == QLatin1String("MPEG4-GENERIC")
        || t == QLatin1String("MPEG4GENERIC") || t == QLatin1String("AAC-LATM")
        || t == QLatin1String("MP4A-LATM"))
        return CodecAAC;
    return -1;
}

QString streamKey(const PacketRecord &r)
{
    QString k;
    k += r.transport.isEmpty() ? r.proto : r.transport;
    k += QLatin1Char('|');
    k += r.srcIp + QLatin1Char(':') + QString::number(r.srcPort);
    k += QLatin1Char('>');
    k += r.dstIp + QLatin1Char(':') + QString::number(r.dstPort);
    k += QLatin1Char('|');
    k += QString::number(r.rtp.ssrc);
    return k;
}

bool isTokenChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
           || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
}

void collectSdpHints(const QVector<PacketRecord> &records, QHash<int, int> &hints,
                     QHash<int, int> *clockRates = nullptr,
                     QHash<int, QVector<QByteArray>> *paramSets = nullptr)
{
    for (const PacketRecord &r : records) {
        if (r.raw.size() < 16)
            continue;
        if (r.proto != QLatin1String("RTSP") && r.proto != QLatin1String("SIP")
            && r.proto != QLatin1String("HTTP") && r.proto != QLatin1String("ONVIF")
            && r.proto != QLatin1String("DLNA")) {
            continue;
        }
        const QByteArray &raw = r.raw;
        int pos = 0;
        while ((pos = raw.indexOf("a=rtpmap:", pos)) >= 0) {
            int i = pos + 9;
            const int ds = i;
            while (i < raw.size() && raw.at(i) >= '0' && raw.at(i) <= '9')
                ++i;
            if (i == ds) { pos = i; continue; }
            const int pt = raw.mid(ds, i - ds).toInt();
            while (i < raw.size() && (raw.at(i) == ' ' || raw.at(i) == '\t'))
                ++i;
            const int cs = i;
            while (i < raw.size() && isTokenChar(raw.at(i)))
                ++i;
            const QString token = QString::fromLatin1(raw.mid(cs, i - cs));
            const int c = codecFromToken(token);
            if (pt >= 0 && pt <= 127 && c >= 0)
                hints.insert(pt, c);
            if (clockRates && i < raw.size() && raw.at(i) == '/') {
                ++i;
                const int rs = i;
                while (i < raw.size() && raw.at(i) >= '0' && raw.at(i) <= '9')
                    ++i;
                if (i > rs) {
                    const int rate = raw.mid(rs, i - rs).toInt();
                    if (rate > 0)
                        clockRates->insert(pt, rate);
                }
            }
            pos = qMax(i, pos + 1);
        }
        if (!paramSets || !raw.contains("a=fmtp:"))
            continue;
        int fp = 0;
        while ((fp = raw.indexOf("a=fmtp:", fp)) >= 0) {
            int i = fp + 7;
            const int ds = i;
            while (i < raw.size() && raw.at(i) >= '0' && raw.at(i) <= '9')
                ++i;
            if (i == ds) { fp = i; continue; }
            const int pt = raw.mid(ds, i - ds).toInt();
            int lineEnd = i;
            while (lineEnd < raw.size() && raw.at(lineEnd) != '\r'
                   && raw.at(lineEnd) != '\n')
                ++lineEnd;
            const QByteArray line = raw.mid(i, lineEnd - i);
            auto appendBase64 = [&](const QByteArray &token) {
                const QByteArray cleaned = token.trimmed();
                if (cleaned.isEmpty())
                    return;
                const QByteArray nal = QByteArray::fromBase64(cleaned);
                if (!nal.isEmpty())
                    (*paramSets)[pt].append(nal);
            };
            if (line.contains("sprop-parameter-sets=")) {
                const int key = line.indexOf("sprop-parameter-sets=")
                                + int(qstrlen("sprop-parameter-sets="));
                int end = key;
                while (end < line.size() && line.at(end) != ';'
                       && line.at(end) != ' ' && line.at(end) != '\t'
                       && line.at(end) != '\r' && line.at(end) != '\n')
                    ++end;
                const QByteArray value = line.mid(key, end - key);
                const QList<QByteArray> parts = value.split(',');
                for (const QByteArray &part : parts)
                    appendBase64(part);
            } else {
                for (const char *name : {"sprop-vps=", "sprop-sps=", "sprop-pps="}) {
                    const int keyPos = line.indexOf(name);
                    if (keyPos < 0)
                        continue;
                    int begin = keyPos + int(qstrlen(name));
                    int end = begin;
                    while (end < line.size() && line.at(end) != ';'
                           && line.at(end) != ' ' && line.at(end) != '\t'
                           && line.at(end) != '\r' && line.at(end) != '\n')
                        ++end;
                    appendBase64(line.mid(begin, end - begin));
                }
            }
            fp = qMax(lineEnd, fp + 7);
        }
    }
}

bool rfc3640Valid(const QByteArray &p)
{
    if (p.size() < 4)
        return false;
    const int hdrBits = (int(quint8(p.at(0))) << 8) | int(quint8(p.at(1)));
    if (hdrBits <= 0 || (hdrBits % 16) != 0)
        return false;
    const int hdrBytes = hdrBits / 8;
    if (2 + hdrBytes > p.size())
        return false;
    const int n = hdrBits / 16;
    int sum = 0;
    for (int i = 0; i < n; ++i) {
        const int off = 2 + i * 2;
        const int au = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
        const int size = (au >> 3) & 0x1FFF;
        if (size <= 0)
            return false;
        sum += size;
    }
    return sum == p.size() - 2 - hdrBytes;
}

int scorePs(const QByteArray &p)
{
    if (p.size() < 4)
        return 0;
    if (p.at(0) != 0 || p.at(1) != 0 || p.at(2) != 1)
        return 0;
    const quint8 b3 = quint8(p.at(3));
    if (b3 == 0xBA || b3 == 0xBB)
        return 5;
    if (b3 == 0xBC || b3 == 0xBD || b3 == 0xBE || b3 == 0xBF)
        return 3;
    if (b3 >= 0xC0)
        return 1;
    return 0;
}

int scoreH264(const QByteArray &p)
{
    if (p.isEmpty())
        return 0;
    const quint8 b0 = quint8(p.at(0));
    if (b0 & 0x80)
        return 0;
    const int type = b0 & 0x1F;
    if (type == 24) { // STAP-A
        if (p.size() >= 5) {
            const int len = (int(quint8(p.at(1))) << 8) | int(quint8(p.at(2)));
            if (len > 0 && len + 3 <= p.size()) {
                const int inner = quint8(p.at(3)) & 0x1F;
                if (inner >= 1 && inner <= 23)
                    return 3;
            }
        }
        return 1;
    }
    if (type == 28) { // FU-A
        if (p.size() >= 2) {
            const int inner = quint8(p.at(1)) & 0x1F;
            if (inner >= 1 && inner <= 23)
                return 3;
        }
        return 0;
    }
    if (type == 25 || type == 29)
        return 1;
    if (type >= 1 && type <= 23) {
        if (type == 1 || type == 5 || type == 6 || type == 7 || type == 8 || type == 9)
            return 2;
        return 1;
    }
    return 0;
}

int scoreH265(const QByteArray &p)
{
    if (p.size() < 2)
        return 0;
    const quint8 b0 = quint8(p.at(0));
    if (b0 & 0x80)
        return 0;
    const int type = (b0 >> 1) & 0x3F;
    const int tid = quint8(p.at(1)) & 0x07;
    if (type == 48) { // AP
        if (p.size() >= 6) {
            const int len = (int(quint8(p.at(2))) << 8) | int(quint8(p.at(3)));
            if (len >= 2 && len + 4 <= p.size()) {
                const int inner = (quint8(p.at(4)) >> 1) & 0x3F;
                if (inner <= 47)
                    return 3;
            }
        }
        return 1;
    }
    if (type == 49) { // FU
        if (p.size() >= 3) {
            const int inner = quint8(p.at(2)) & 0x3F;
            if (inner <= 47)
                return 3;
        }
        return 0;
    }
    if (type == 32 || type == 33 || type == 34 || type == 19 || type == 20
        || type == 21 || type == 39) {
        return tid ? 3 : 2;
    }
    if (type <= 47)
        return tid ? 1 : 0;
    return 0;
}

int scoreAac(const QByteArray &p)
{
    if (p.size() < 4)
        return 0;
    const quint8 b0 = quint8(p.at(0));
    const quint8 b1 = quint8(p.at(1));
    if (b0 == 0xFF && (b1 & 0xF6) == 0xF0) // ADTS
        return 4;
    if (b0 == 0x56 && (b1 & 0xE0) == 0xE0) // LOAS/LATM
        return 4;
    if (rfc3640Valid(p))
        return 4;
    return 0;
}

void writeAnnexB(QFile &f, const char *data, int len)
{
    static const char sc[4] = {0, 0, 0, 1};
    f.write(sc, 4);
    if (len > 0)
        f.write(data, len);
}

void writeAdts(QFile &f, const char *data, int len)
{
    if (len <= 0)
        return;
    const int frameLen = len + 7;
    const int profile = 1;      // AAC-LC (object type 2)
    const int sfIndex = 4;      // 44100 Hz
    const int chanCfg = 2;      // stereo
    unsigned char h[7];
    h[0] = 0xFF;
    h[1] = 0xF1;
    h[2] = quint8(((profile & 0x03) << 6) | ((sfIndex & 0x0F) << 2) | ((chanCfg >> 2) & 0x01));
    h[3] = quint8(((chanCfg & 0x03) << 6) | ((frameLen >> 11) & 0x03));
    h[4] = quint8((frameLen >> 3) & 0xFF);
    h[5] = quint8(((frameLen & 0x07) << 5) | 0x1F);
    h[6] = 0xFC;
    f.write(reinterpret_cast<const char *>(h), 7);
    f.write(data, len);
}

bool h264ParamPayload(const QByteArray &p)
{
    if (p.isEmpty())
        return false;
    const quint8 b0 = quint8(p.at(0));
    const int type = b0 & 0x1F;
    if (type == 6 || type == 7 || type == 8)
        return true;
    if (type == 24) {
        int off = 1;
        bool hasParam = false;
        while (off + 2 <= p.size()) {
            const int len = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
            if (len <= 0 || off + 2 + len > p.size())
                break;
            const int inner = quint8(p.at(off + 2)) & 0x1F;
            if (inner == 6 || inner == 7 || inner == 8)
                hasParam = true;
            else
                return false;
            off += 2 + len;
        }
        return hasParam;
    }
    return false;
}

bool h264StartPayload(const QByteArray &p)
{
    if (p.isEmpty())
        return false;
    const int type = quint8(p.at(0)) & 0x1F;
    if (type >= 1 && type <= 23)
        return true;
    if (type == 24)
        return p.size() >= 3;
    if (type == 28)
        return p.size() >= 2 && (quint8(p.at(1)) & 0x80);
    return false;
}

bool h264KeyframePayload(const QByteArray &p)
{
    if (p.isEmpty())
        return false;
    const int type = quint8(p.at(0)) & 0x1F;
    if (type == 5)
        return true;
    if (type == 24) {
        int off = 1;
        while (off + 2 <= p.size()) {
            const int len = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
            if (len <= 0 || off + 2 + len > p.size())
                break;
            if ((quint8(p.at(off + 2)) & 0x1F) == 5)
                return true;
            off += 2 + len;
        }
        return false;
    }
    if (type == 28 && p.size() >= 2) {
        const quint8 fh = quint8(p.at(1));
        return (fh & 0x80) && ((fh & 0x1F) == 5);
    }
    return false;
}

bool h265ParamPayload(const QByteArray &p)
{
    if (p.size() < 2)
        return false;
    const int type = (quint8(p.at(0)) >> 1) & 0x3F;
    if (type == 32 || type == 33 || type == 34 || type == 35 || type == 39)
        return true;
    if (type == 48) {
        int off = 2;
        bool hasParam = false;
        while (off + 2 <= p.size()) {
            const int len = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
            if (len < 2 || off + 2 + len > p.size())
                break;
            const int inner = (quint8(p.at(off + 2)) >> 1) & 0x3F;
            if (inner == 32 || inner == 33 || inner == 34 || inner == 39)
                hasParam = true;
            else
                return false;
            off += 2 + len;
        }
        return hasParam;
    }
    return false;
}

bool h265StartPayload(const QByteArray &p)
{
    if (p.size() < 2)
        return false;
    const int type = (quint8(p.at(0)) >> 1) & 0x3F;
    if (type <= 47)
        return true;
    if (type == 48)
        return p.size() >= 4;
    if (type == 49)
        return p.size() >= 3 && (quint8(p.at(2)) & 0x80);
    return false;
}

bool h265KeyframePayload(const QByteArray &p)
{
    if (p.size() < 2)
        return false;
    const int type = (quint8(p.at(0)) >> 1) & 0x3F;
    if (type == 19 || type == 20 || type == 21)
        return true;
    if (type == 48) {
        int off = 2;
        while (off + 2 <= p.size()) {
            const int len = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
            if (len < 2 || off + 2 + len > p.size())
                break;
            const int inner = (quint8(p.at(off + 2)) >> 1) & 0x3F;
            if (inner == 19 || inner == 20 || inner == 21)
                return true;
            off += 2 + len;
        }
        return false;
    }
    if (type == 49 && p.size() >= 3) {
        const quint8 fh = quint8(p.at(2));
        const int inner = fh & 0x3F;
        return (fh & 0x80) && (inner == 19 || inner == 20 || inner == 21);
    }
    return false;
}

// Find the first packet of the first decodable keyframe (with any parameter
// sets that precede it). Without a keyframe, start at the first complete NAL
// instead of emitting leading continuation fragments before any start code.
int findVideoStart(const QVector<const PacketRecord *> &pkts, bool h265)
{
    const auto keyFn = h265 ? h265KeyframePayload : h264KeyframePayload;
    const auto startFn = h265 ? h265StartPayload : h264StartPayload;
    const auto paramFn = h265 ? h265ParamPayload : h264ParamPayload;

    int keyIdx = -1;
    for (int i = 0; i < pkts.size(); ++i) {
        if (keyFn(pkts.at(i)->rtp.payload)) {
            keyIdx = i;
            break;
        }
    }
    if (keyIdx < 0) {
        for (int i = 0; i < pkts.size(); ++i) {
            if (startFn(pkts.at(i)->rtp.payload))
                return i;
        }
        return -1;
    }

    const quint32 ts = pkts.at(keyIdx)->rtp.timestamp;
    int start = keyIdx;
    while (start > 0 && pkts.at(start - 1)->rtp.timestamp == ts)
        --start;
    while (start > 0 && paramFn(pkts.at(start - 1)->rtp.payload))
        --start;
    return start;
}

QString uniquePath(const QString &dir, const QString &base, const QString &ext)
{
    QString candidate = QDir(dir).filePath(base + QLatin1Char('.') + ext);
    int n = 1;
    while (QFileInfo::exists(candidate)) {
        ++n;
        candidate = QDir(dir).filePath(base + QLatin1Char('_') + QString::number(n)
                                       + QLatin1Char('.') + ext);
    }
    return candidate;
}

struct BitReader {
    const QByteArray &d;
    int pos = 0;
    bool ok = true;

    explicit BitReader(const QByteArray &data) : d(data) {}

    quint32 bit()
    {
        if (pos >= d.size() * 8) {
            ok = false;
            return 0;
        }
        const quint8 b = quint8(d.at(pos >> 3));
        const quint32 v = (b >> (7 - (pos & 7))) & 1u;
        ++pos;
        return v;
    }

    quint32 bits(int n)
    {
        quint32 v = 0;
        for (int i = 0; i < n; ++i)
            v = (v << 1) | bit();
        return v;
    }

    void skip(int n)
    {
        for (int i = 0; i < n; ++i)
            bit();
    }

    quint32 ue()
    {
        int zeros = 0;
        while (bit() == 0) {
            if (!ok)
                return 0;
            if (++zeros > 31) {
                ok = false;
                return 0;
            }
        }
        if (!ok)
            return 0;
        if (zeros == 0)
            return 0;
        const quint32 info = bits(zeros);
        return ((1u << zeros) - 1u) + info;
    }

    qint32 se()
    {
        const quint32 v = ue();
        if (v & 1u)
            return qint32((v + 1u) / 2u);
        return -qint32(v / 2u);
    }
};

QByteArray rbspFromNal(const QByteArray &nal, int headerBytes)
{
    QByteArray out;
    if (nal.size() <= headerBytes)
        return out;
    out.reserve(nal.size() - headerBytes);
    int zeros = 0;
    for (int i = headerBytes; i < nal.size(); ++i) {
        const quint8 b = quint8(nal.at(i));
        if (zeros >= 2 && b == 3) {
            zeros = 0;
            continue;
        }
        out.append(char(b));
        if (b == 0)
            ++zeros;
        else
            zeros = 0;
    }
    return out;
}

bool parseH264Sps(const QByteArray &nal, int *width, int *height, double *fps)
{
    if (nal.size() < 4)
        return false;
    const QByteArray rbsp = rbspFromNal(nal, 1);
    BitReader br(rbsp);
    const int profile = int(br.bits(8));
    br.skip(8); // constraint flags + reserved
    br.skip(8); // level_idc
    br.ue();    // seq_parameter_set_id

    int chromaFormatIdc = 1;
    bool separateColourPlane = false;
    if (profile == 100 || profile == 110 || profile == 122 || profile == 244
        || profile == 44 || profile == 83 || profile == 86 || profile == 118
        || profile == 128 || profile == 138 || profile == 139 || profile == 134
        || profile == 135) {
        chromaFormatIdc = int(br.ue());
        if (chromaFormatIdc == 3)
            separateColourPlane = br.bit() != 0;
        br.ue(); // bit_depth_luma_minus8
        br.ue(); // bit_depth_chroma_minus8
        br.skip(1); // qpprime_y_zero_transform_bypass_flag
        if (br.bit()) { // seq_scaling_matrix_present_flag
            const int count = chromaFormatIdc != 3 ? 8 : 12;
            for (int i = 0; i < count; ++i) {
                if (!br.bit())
                    continue;
                const int size = i < 6 ? 16 : 64;
                int lastScale = 8;
                int nextScale = 8;
                for (int j = 0; j < size; ++j) {
                    if (nextScale != 0) {
                        const qint32 delta = br.se();
                        nextScale = (lastScale + delta + 256) % 256;
                    }
                    if (nextScale != 0)
                        lastScale = nextScale;
                }
            }
        }
    }
    br.ue(); // log2_max_frame_num_minus4
    const int pocType = int(br.ue());
    if (pocType == 0) {
        br.ue();
    } else if (pocType == 1) {
        br.skip(1);
        br.se();
        br.se();
        const int n = int(br.ue());
        for (int i = 0; i < n; ++i)
            br.se();
    }
    br.ue(); // max_num_ref_frames
    br.skip(1); // gaps_in_frame_num_value_allowed_flag
    const int widthMbs = int(br.ue()) + 1;
    const int heightMapUnits = int(br.ue()) + 1;
    const bool frameMbsOnly = br.bit() != 0;
    if (!frameMbsOnly)
        br.skip(1);
    br.skip(1); // direct_8x8_inference_flag
    int cropLeft = 0, cropRight = 0, cropTop = 0, cropBottom = 0;
    if (br.bit()) {
        cropLeft = int(br.ue());
        cropRight = int(br.ue());
        cropTop = int(br.ue());
        cropBottom = int(br.ue());
    }
    double parsedFps = 0.0;
    if (br.bit()) { // vui_parameters_present_flag
        if (br.bit()) { // aspect_ratio_info_present_flag
            const int arIdc = int(br.bits(8));
            if (arIdc == 255) {
                br.skip(16);
                br.skip(16);
            }
        }
        if (br.bit()) // overscan_info_present_flag
            br.skip(1);
        if (br.bit()) { // video_signal_type_present_flag
            br.skip(3);
            br.skip(1);
            if (br.bit()) // colour_description_present_flag
                br.skip(24);
        }
        if (br.bit()) { // chroma_loc_info_present_flag
            br.ue();
            br.ue();
        }
        if (br.bit()) { // timing_info_present_flag
            const quint32 numUnits = br.bits(32);
            const quint32 timeScale = br.bits(32);
            br.skip(1); // fixed_frame_rate_flag
            if (numUnits > 0 && timeScale > 0)
                parsedFps = double(timeScale) / (2.0 * double(numUnits));
        }
    }
    if (!br.ok)
        return false;

    const int chromaArrayType = separateColourPlane ? 0 : chromaFormatIdc;
    const int subWidthC = (chromaFormatIdc == 1 || chromaFormatIdc == 2) ? 2 : 1;
    const int subHeightC = (chromaFormatIdc == 1) ? 2 : 1;
    const int frameFactor = frameMbsOnly ? 1 : 2;
    const int cropUnitX = (chromaArrayType == 0) ? 1 : subWidthC;
    const int cropUnitY = (chromaArrayType == 0) ? frameFactor : subHeightC * frameFactor;
    const int w = widthMbs * 16 - (cropLeft + cropRight) * cropUnitX;
    const int h = frameFactor * heightMapUnits * 16 - (cropTop + cropBottom) * cropUnitY;
    if (w <= 0 || h <= 0)
        return false;
    if (width)
        *width = w;
    if (height)
        *height = h;
    if (fps)
        *fps = parsedFps;
    return true;
}

bool parseH265Sps(const QByteArray &nal, int *width, int *height)
{
    if (nal.size() < 4)
        return false;
    const QByteArray rbsp = rbspFromNal(nal, 2);
    BitReader br(rbsp);
    br.skip(4); // sps_video_parameter_set_id
    const int maxSubLayersMinus1 = int(br.bits(3));
    br.skip(1); // sps_temporal_id_nesting_flag
    // profile_tier_level(1, maxSubLayersMinus1)
    br.skip(2 + 1 + 5 + 32 + 48 + 8);
    bool profilePresent[8] = {};
    bool levelPresent[8] = {};
    for (int i = 0; i < maxSubLayersMinus1 && i < 8; ++i) {
        profilePresent[i] = br.bit() != 0;
        levelPresent[i] = br.bit() != 0;
    }
    if (maxSubLayersMinus1 > 0) {
        for (int i = maxSubLayersMinus1; i < 8; ++i)
            br.skip(2);
    }
    for (int i = 0; i < maxSubLayersMinus1 && i < 8; ++i) {
        if (profilePresent[i])
            br.skip(88);
        if (levelPresent[i])
            br.skip(8);
    }
    br.ue(); // sps_seq_parameter_set_id
    const int chromaFormatIdc = int(br.ue());
    if (chromaFormatIdc == 3)
        br.skip(1); // separate_colour_plane_flag
    int w = int(br.ue());
    int h = int(br.ue());
    if (br.bit()) { // conformance_window_flag
        const int left = int(br.ue());
        const int right = int(br.ue());
        const int top = int(br.ue());
        const int bottom = int(br.ue());
        const int subW = (chromaFormatIdc == 1 || chromaFormatIdc == 2) ? 2 : 1;
        const int subH = (chromaFormatIdc == 1) ? 2 : 1;
        w -= (left + right) * subW;
        h -= (top + bottom) * subH;
    }
    if (!br.ok || w <= 0 || h <= 0)
        return false;
    if (width)
        *width = w;
    if (height)
        *height = h;
    return true;
}

bool h265ParamType(int type)
{
    return type == 32 || type == 33 || type == 34 || type == 39;
}

bool isParamType(int type, bool h265)
{
    return h265 ? h265ParamType(type) : (type == 7 || type == 8);
}

bool isVclType(int type, bool h265)
{
    return h265 ? (type >= 0 && type <= 31) : (type >= 1 && type <= 5);
}

bool isKeyType(int type, bool h265)
{
    return h265 ? (type == 19 || type == 20 || type == 21) : (type == 5);
}

QVector<int> requiredParamTypes(bool h265)
{
    if (h265)
        return {32, 33, 34};
    return {7, 8};
}

QVector<QByteArray> depacketizeH264Group(const QVector<const PacketRecord *> &group)
{
    QVector<QByteArray> nals;
    QByteArray fu;
    bool fuActive = false;
    for (const PacketRecord *pr : group) {
        const QByteArray &p = pr->rtp.payload;
        if (p.isEmpty())
            continue;
        const quint8 b0 = quint8(p.at(0));
        const int type = b0 & 0x1F;
        if (type >= 1 && type <= 23) {
            nals.append(p);
            fuActive = false;
        } else if (type == 24) {
            int off = 1;
            while (off + 2 <= p.size()) {
                const int len = (int(quint8(p.at(off))) << 8)
                                | int(quint8(p.at(off + 1)));
                if (len <= 0 || off + 2 + len > p.size())
                    break;
                nals.append(p.mid(off + 2, len));
                off += 2 + len;
            }
            fuActive = false;
        } else if (type == 28 && p.size() >= 2) {
            const quint8 fh = quint8(p.at(1));
            const int ftype = fh & 0x1F;
            if (fh & 0x80) {
                const unsigned char nal = quint8((b0 & 0xE0) | (ftype & 0x1F));
                fu.clear();
                fu.append(char(nal));
                if (p.size() > 2)
                    fu.append(p.constData() + 2, p.size() - 2);
                fuActive = true;
                if (fh & 0x40) {
                    nals.append(fu);
                    fu.clear();
                    fuActive = false;
                }
            } else if (fuActive) {
                if (p.size() > 2)
                    fu.append(p.constData() + 2, p.size() - 2);
                if (fh & 0x40) {
                    nals.append(fu);
                    fu.clear();
                    fuActive = false;
                }
            }
        }
    }
    if (fuActive && !fu.isEmpty())
        nals.append(fu); // incomplete trailing NAL: keep only if well formed
    return nals;
}

QVector<QByteArray> depacketizeH265Group(const QVector<const PacketRecord *> &group)
{
    QVector<QByteArray> nals;
    QByteArray fu;
    bool fuActive = false;
    for (const PacketRecord *pr : group) {
        const QByteArray &p = pr->rtp.payload;
        if (p.size() < 2)
            continue;
        const quint8 b0 = quint8(p.at(0));
        const int type = (b0 >> 1) & 0x3F;
        if (type <= 47) {
            nals.append(p);
            fuActive = false;
        } else if (type == 48) {
            int off = 2;
            while (off + 2 <= p.size()) {
                const int len = (int(quint8(p.at(off))) << 8)
                                | int(quint8(p.at(off + 1)));
                if (len < 2 || off + 2 + len > p.size())
                    break;
                nals.append(p.mid(off + 2, len));
                off += 2 + len;
            }
            fuActive = false;
        } else if (type == 49 && p.size() >= 3) {
            const quint8 fh = quint8(p.at(2));
            const int ftype = fh & 0x3F;
            if (fh & 0x80) {
                unsigned char hdr[2];
                hdr[0] = quint8((b0 & 0x81) | ((ftype & 0x3F) << 1));
                hdr[1] = quint8(p.at(1));
                fu.clear();
                fu.append(reinterpret_cast<const char *>(hdr), 2);
                if (p.size() > 3)
                    fu.append(p.constData() + 3, p.size() - 3);
                fuActive = true;
                if (fh & 0x40) {
                    nals.append(fu);
                    fu.clear();
                    fuActive = false;
                }
            } else if (fuActive) {
                if (p.size() > 3)
                    fu.append(p.constData() + 3, p.size() - 3);
                if (fh & 0x40) {
                    nals.append(fu);
                    fu.clear();
                    fuActive = false;
                }
            }
        }
    }
    if (fuActive && !fu.isEmpty())
        nals.append(fu);
    return nals;
}

QByteArray buildSequenceHeader(const QMap<int, QByteArray> &byType, bool h265)
{
    static const char sc[4] = {0, 0, 0, 1};
    QByteArray out;
    for (int t : requiredParamTypes(h265)) {
        if (!byType.contains(t))
            continue;
        out.append(sc, 4);
        out.append(byType.value(t));
    }
    return out;
}

QVector<VideoAccessUnit> buildVideoAccessUnitsImpl(const QVector<PacketRecord> &records,
                                                   const StreamInfo &info,
                                                   bool h265,
                                                   QByteArray *sequenceHeader,
                                                   int *outWidth,
                                                   int *outHeight,
                                                   int *outFrameDurationMs,
                                                   QString *error)
{
    QHash<int, int> hints;
    QHash<int, int> clockRates;
    QHash<int, QVector<QByteArray>> sdpParamSets;
    collectSdpHints(records, hints, &clockRates, &sdpParamSets);

    QMap<int, QByteArray> params;
    for (const QByteArray &nal : sdpParamSets.value(int(info.pt))) {
        if (nal.isEmpty())
            continue;
        const int type = h265 ? ((quint8(nal.at(0)) >> 1) & 0x3F)
                              : (quint8(nal.at(0)) & 0x1F);
        if (isParamType(type, h265))
            params.insert(type, nal);
    }

    QVector<const PacketRecord *> pkts;
    for (const PacketRecord &r : records) {
        if (r.rtp.valid && !r.rtp.payload.isEmpty() && streamKey(r) == info.key)
            pkts.append(&r);
    }

    struct TempAu {
        QByteArray data;
        qint64 captureMs = 0;
        quint32 rtpTs = 0;
        bool keyframe = false;
    };
    QVector<TempAu> aus;
    QMap<int, QByteArray> startParams;
    bool haveStartParams = false;

    int i = 0;
    while (i < pkts.size()) {
        const quint32 ts = pkts.at(i)->rtp.timestamp;
        QVector<const PacketRecord *> group;
        int j = i;
        while (j < pkts.size() && pkts.at(j)->rtp.timestamp == ts) {
            group.append(pkts.at(j));
            const bool marker = pkts.at(j)->rtp.marker;
            ++j;
            if (marker)
                break;
        }
        i = j;
        if (group.isEmpty())
            continue;

        const QVector<QByteArray> nals =
            h265 ? depacketizeH265Group(group) : depacketizeH264Group(group);
        if (nals.isEmpty())
            continue;

        bool hasVcl = false;
        bool key = false;
        QSet<int> groupParams;
        for (const QByteArray &nal : nals) {
            if (nal.isEmpty())
                continue;
            const int type = h265 ? ((quint8(nal.at(0)) >> 1) & 0x3F)
                                  : (quint8(nal.at(0)) & 0x1F);
            if (isParamType(type, h265)) {
                params.insert(type, nal);
                groupParams.insert(type);
            }
            if (isVclType(type, h265)) {
                hasVcl = true;
                if (isKeyType(type, h265))
                    key = true;
            }
        }
        if (!hasVcl)
            continue;

        static const char sc[4] = {0, 0, 0, 1};
        QByteArray data;
        if (key) {
            for (int t : requiredParamTypes(h265)) {
                if (!groupParams.contains(t) && params.contains(t)) {
                    data.append(sc, 4);
                    data.append(params.value(t));
                }
            }
        }
        for (const QByteArray &nal : nals) {
            if (nal.isEmpty())
                continue;
            data.append(sc, 4);
            data.append(nal);
        }

        TempAu au;
        au.data = data;
        au.rtpTs = ts;
        au.captureMs = group.first()->timestamp.toMSecsSinceEpoch();
        au.keyframe = key;
        if (key && !haveStartParams) {
            startParams = params;
            haveStartParams = true;
        }
        aus.append(au);
    }

    int startIdx = -1;
    for (int k = 0; k < aus.size(); ++k) {
        if (aus.at(k).keyframe) {
            startIdx = k;
            break;
        }
    }
    if (startIdx < 0) {
        if (error)
            *error = QStringLiteral("未找到可解码的 %1 关键帧").arg(info.codec);
        return {};
    }

    // If the first keyframe was captured before any SPS/PPS arrived, prepend
    // the parameter sets seen later in the stream.
    bool startHasAllParams = true;
    if (!haveStartParams)
        startHasAllParams = false;
    for (int t : requiredParamTypes(h265)) {
        if (!startParams.contains(t))
            startHasAllParams = false;
    }
    if (!startHasAllParams) {
        static const char sc[4] = {0, 0, 0, 1};
        QByteArray &d = aus[startIdx].data;
        for (int t : requiredParamTypes(h265)) {
            if (startParams.contains(t))
                continue;
            if (!params.contains(t))
                continue;
            QByteArray prefix;
            prefix.append(sc, 4);
            prefix.append(params.value(t));
            d.prepend(prefix);
        }
        startParams = params;
    }

    int width = 0, height = 0;
    double spsFps = 0.0;
    if (h265) {
        if (startParams.contains(33))
            parseH265Sps(startParams.value(33), &width, &height);
    } else {
        if (startParams.contains(7))
            parseH264Sps(startParams.value(7), &width, &height, &spsFps);
    }
    if (outWidth)
        *outWidth = width;
    if (outHeight)
        *outHeight = height;
    if (sequenceHeader)
        *sequenceHeader = buildSequenceHeader(startParams, h265);

    const int n = aus.size() - startIdx;
    QVector<qint64> rtpPts(n, 0);
    QVector<qint64> capPts(n, 0);
    const int clock = clockRates.value(int(info.pt), 90000);
    const quint32 firstTs = aus.at(startIdx).rtpTs;
    const qint64 firstCap = aus.at(startIdx).captureMs;
    bool anyRtp = false;
    bool anyCap = false;
    qint64 minRtp = 0;
    qint64 maxRtp = 0;
    for (int k = 0; k < n; ++k) {
        const TempAu &au = aus.at(startIdx + k);
        // RTP timestamps are presentation times. With B-frames they arrive in
        // decode order and are therefore not monotonic; unwrap the 32-bit RTP
        // clock with a signed delta and keep the real (possibly decreasing)
        // presentation times instead of clamping them.
        const qint64 relTicks = qint64(qint32(quint32(au.rtpTs - firstTs)));
        rtpPts[k] = clock > 0 ? relTicks * 1000 / clock : 0;
        if (k == 0 || rtpPts[k] < minRtp)
            minRtp = rtpPts[k];
        if (k == 0 || rtpPts[k] > maxRtp)
            maxRtp = rtpPts[k];
        capPts[k] = qMax<qint64>(0, au.captureMs - firstCap);
        if (k > 0 && capPts[k] < capPts[k - 1])
            capPts[k] = capPts[k - 1];
        if (capPts[k] > 0)
            anyCap = true;
    }
    const qint64 rtpSpan = maxRtp - minRtp;
    for (int k = 0; k < n; ++k) {
        rtpPts[k] -= minRtp;
        if (rtpPts[k] > 0)
            anyRtp = true;
    }

    int frameDur = 33;
    if (spsFps >= 1.0 && spsFps <= 120.0)
        frameDur = qMax(1, int(qRound(1000.0 / spsFps)));

    QVector<VideoAccessUnit> out;
    out.reserve(n);
    const bool useRtp = anyRtp;
    const bool useCap = !useRtp && anyCap;
    qint64 lastPts = 0;
    for (int k = 0; k < n; ++k) {
        VideoAccessUnit au;
        au.data = aus.at(startIdx + k).data;
        au.keyframe = aus.at(startIdx + k).keyframe;
        if (useRtp)
            au.ptsMs = rtpPts[k];
        else if (useCap)
            au.ptsMs = capPts[k];
        else
            au.ptsMs = qint64(k) * frameDur;
        if (au.ptsMs > lastPts)
            lastPts = au.ptsMs;
        out.append(au);
    }

    if (outFrameDurationMs) {
        if (spsFps >= 1.0 && spsFps <= 120.0) {
            *outFrameDurationMs = frameDur;
        } else if (n > 1 && lastPts > 0) {
            const qint64 avg = lastPts / (n - 1);
            *outFrameDurationMs = int(qBound<qint64>(5, avg, 1000LL));
        } else {
            *outFrameDurationMs = frameDur;
        }
    }
    return out;
}

} // namespace

QString normalizedCodec(const QString &token)
{
    return codecName(codecFromToken(token));
}

QVector<StreamInfo> analyze(const QVector<PacketRecord> &records)
{
    QHash<int, int> hints;
    collectSdpHints(records, hints);

    struct Acc {
        StreamInfo info;
        int negotiated = -1;
        int score[CodecCount] = {0, 0, 0, 0};
    };
    QVector<Acc> accs;
    QHash<QString, int> indexByKey;

    for (const PacketRecord &r : records) {
        if (!r.rtp.valid)
            continue;
        const QString key = streamKey(r);
        int idx = indexByKey.value(key, -1);
        if (idx < 0) {
            Acc a;
            a.info.key = key;
            a.info.transport = r.transport.isEmpty() ? QStringLiteral("RTP") : r.transport;
            a.info.srcIp = r.srcIp;
            a.info.dstIp = r.dstIp;
            a.info.srcPort = r.srcPort;
            a.info.dstPort = r.dstPort;
            a.info.ssrc = r.rtp.ssrc;
            a.info.pt = r.rtp.pt;
            idx = accs.size();
            accs.append(a);
            indexByKey.insert(key, idx);
        }
        Acc &a = accs[idx];
        if (!r.rtp.codec.isEmpty()) a.negotiated = codecFromToken(r.rtp.codec);
        a.info.packets++;
        a.info.bytes += r.rtp.payload.size();
        const QByteArray &p = r.rtp.payload;
        if (p.isEmpty())
            continue;
        a.score[CodecPS] += scorePs(p);
        a.score[CodecH264] += scoreH264(p);
        a.score[CodecH265] += scoreH265(p);
        a.score[CodecAAC] += scoreAac(p);
    }

    QVector<StreamInfo> out;
    out.reserve(accs.size());
    for (Acc &a : accs) {
        const int hint = hints.value(int(a.info.pt), -1);
        const int rawScore[CodecCount] = {a.score[0], a.score[1], a.score[2], a.score[3]};
        if (hint >= 0)
            a.score[hint] += 6;
        int best = -1;
        for (int c = 0; c < CodecCount; ++c) {
            if (a.score[c] > 0 && (best < 0 || a.score[c] > a.score[best]))
                best = c;
        }
        if (a.negotiated >= 0) best = a.negotiated;
        if (best >= 0) {
            a.info.codec = codecName(best);
            if (a.negotiated >= 0) a.info.basis = QStringLiteral("会话协商或 PS 包头");
            else if (hint == best)
                a.info.basis = rawScore[best] > 0 ? QStringLiteral("SDP+负载") : QStringLiteral("SDP");
            else
                a.info.basis = QStringLiteral("RTP负载");
        } else {
            a.info.codec.clear();
            a.info.basis = QStringLiteral("未识别");
        }
        out.append(a.info);
    }
    return out;
}

QString exportStream(const QVector<PacketRecord> &records, const StreamInfo &info, const QString &dir,
                     QString *outPath)
{
    QString ext;
    if (info.codec == QLatin1String("PS"))        ext = QStringLiteral("ps");
    else if (info.codec == QLatin1String("H264")) ext = QStringLiteral("h264");
    else if (info.codec == QLatin1String("H265")) ext = QStringLiteral("h265");
    else if (info.codec == QLatin1String("AAC"))  ext = QStringLiteral("aac");
    else return QStringLiteral("未识别的编码类型，无法导出");

    if (!QDir().mkpath(dir))
        return QStringLiteral("无法创建导出目录：%1").arg(dir);

    const QString base = QStringLiteral("rtp_%1_%2")
                             .arg(info.ssrc, 8, 16, QChar('0'))
                             .arg(info.codec.toLower());
    const QString path = uniquePath(dir, base, ext);
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly))
        return QStringLiteral("无法创建文件：%1 (%2)").arg(path, f.errorString());

    bool ok = true;
    QString failMsg;

    if (info.codec == QLatin1String("PS")) {
        for (const PacketRecord &r : records) {
            if (!r.rtp.valid || r.rtp.payload.isEmpty())
                continue;
            if (streamKey(r) != info.key)
                continue;
            if (f.write(r.rtp.payload) != r.rtp.payload.size()) {
                ok = false;
                break;
            }
        }
    } else if (info.codec == QLatin1String("H264")) {
        QVector<const PacketRecord *> pkts;
        for (const PacketRecord &r : records) {
            if (r.rtp.valid && !r.rtp.payload.isEmpty() && streamKey(r) == info.key)
                pkts.append(&r);
        }
        const int start = findVideoStart(pkts, false);
        if (start < 0) {
            ok = false;
            failMsg = QStringLiteral("未找到可播放的 H.264 关键帧或完整 NAL 单元");
        } else {
            bool fuActive = false;
            for (int i = start; i < pkts.size(); ++i) {
                const QByteArray &p = pkts.at(i)->rtp.payload;
                const quint8 b0 = quint8(p.at(0));
                const int type = b0 & 0x1F;
                if (type >= 1 && type <= 23) {
                    writeAnnexB(f, p.constData(), p.size());
                    fuActive = false;
                } else if (type == 24) {
                    int off = 1;
                    while (off + 2 <= p.size()) {
                        const int len = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
                        if (len <= 0 || off + 2 + len > p.size())
                            break;
                        writeAnnexB(f, p.constData() + off + 2, len);
                        off += 2 + len;
                    }
                    fuActive = false;
                } else if (type == 28 && p.size() >= 2) {
                    const quint8 fh = quint8(p.at(1));
                    const int ftype = fh & 0x1F;
                    if (fh & 0x80) {
                        const unsigned char nal = quint8((b0 & 0xE0) | (ftype & 0x1F));
                        writeAnnexB(f, reinterpret_cast<const char *>(&nal), 1);
                        fuActive = true;
                    }
                    if (fuActive && p.size() > 2)
                        f.write(p.constData() + 2, p.size() - 2);
                    if (fuActive && (fh & 0x40))
                        fuActive = false;
                }
            }
        }
    } else if (info.codec == QLatin1String("H265")) {
        QVector<const PacketRecord *> pkts;
        for (const PacketRecord &r : records) {
            if (r.rtp.valid && !r.rtp.payload.isEmpty() && streamKey(r) == info.key)
                pkts.append(&r);
        }
        const int start = findVideoStart(pkts, true);
        if (start < 0) {
            ok = false;
            failMsg = QStringLiteral("未找到可播放的 H.265 关键帧或完整 NAL 单元");
        } else {
            bool fuActive = false;
            for (int i = start; i < pkts.size(); ++i) {
                const QByteArray &p = pkts.at(i)->rtp.payload;
                if (p.size() < 2)
                    continue;
                const quint8 b0 = quint8(p.at(0));
                const int type = (b0 >> 1) & 0x3F;
                if (type <= 47) {
                    writeAnnexB(f, p.constData(), p.size());
                    fuActive = false;
                } else if (type == 48) {
                    int off = 2;
                    while (off + 2 <= p.size()) {
                        const int len = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
                        if (len <= 0 || off + 2 + len > p.size())
                            break;
                        writeAnnexB(f, p.constData() + off + 2, len);
                        off += 2 + len;
                    }
                    fuActive = false;
                } else if (type == 49 && p.size() >= 3) {
                    const quint8 fh = quint8(p.at(2));
                    const int ftype = fh & 0x3F;
                    if (fh & 0x80) {
                        unsigned char h[2];
                        h[0] = quint8((b0 & 0x81) | ((ftype & 0x3F) << 1));
                        h[1] = quint8(p.at(1));
                        writeAnnexB(f, reinterpret_cast<const char *>(h), 2);
                        fuActive = true;
                    }
                    if (fuActive && p.size() > 3)
                        f.write(p.constData() + 3, p.size() - 3);
                    if (fuActive && (fh & 0x40))
                        fuActive = false;
                }
            }
        }
    } else if (info.codec == QLatin1String("AAC")) {
        for (const PacketRecord &r : records) {
            if (!r.rtp.valid || r.rtp.payload.isEmpty() || streamKey(r) != info.key)
                continue;
            const QByteArray &p = r.rtp.payload;
            if (p.size() < 2)
                continue;
            const quint8 b0 = quint8(p.at(0));
            const quint8 b1 = quint8(p.at(1));
            if (b0 == 0xFF && (b1 & 0xF6) == 0xF0) { // already ADTS
                f.write(p);
                continue;
            }
            if (b0 == 0x56 && (b1 & 0xE0) == 0xE0) { // LOAS/LATM raw
                f.write(p);
                continue;
            }
            if (!rfc3640Valid(p))
                continue;
            const int hdrBits = (int(b0) << 8) | int(b1);
            const int hdrBytes = hdrBits / 8;
            const int n = hdrBits / 16;
            const int dataOff = 2 + hdrBytes;
            int dataPos = dataOff;
            for (int i = 0; i < n; ++i) {
                const int off = 2 + i * 2;
                const int au = (int(quint8(p.at(off))) << 8) | int(quint8(p.at(off + 1)));
                const int size = (au >> 3) & 0x1FFF;
                if (size <= 0 || dataPos + size > p.size())
                    break;
                writeAdts(f, p.constData() + dataPos, size);
                dataPos += size;
            }
        }
    }

    if (f.error() != QFileDevice::NoError)
        ok = false;
    f.close();
    if (!ok) {
        QFile::remove(path);
        if (!failMsg.isEmpty())
            return failMsg;
        return QStringLiteral("写入文件失败：%1").arg(path);
    }
    if (outPath)
        *outPath = path;
    return QString();
}

QVector<VideoAccessUnit> buildVideoAccessUnits(const QVector<PacketRecord> &records,
                                               const StreamInfo &info,
                                               QByteArray *sequenceHeader,
                                               int *width,
                                               int *height,
                                               int *frameDurationMs,
                                               QString *error)
{
    if (error)
        error->clear();
    const bool h265 = info.codec == QLatin1String("H265");
    if (info.codec != QLatin1String("H264") && !h265) {
        if (error)
            *error = QStringLiteral("仅支持 H.264 / H.265 视频流的直接解码播放");
        return {};
    }
    if (sequenceHeader)
        sequenceHeader->clear();
    if (width)
        *width = 0;
    if (height)
        *height = 0;
    if (frameDurationMs)
        *frameDurationMs = 33;
    return buildVideoAccessUnitsImpl(records, info, h265, sequenceHeader, width, height,
                                     frameDurationMs, error);
}

} // namespace media
