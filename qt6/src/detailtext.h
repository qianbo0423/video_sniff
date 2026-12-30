#pragma once
#include <algorithm>
#include <QHash>
#include <QCoreApplication>
#include <QStringList>

namespace detailtext {
// Decode only generated header text. Application payloads and user input stay verbatim.
inline bool english()
{
    return QCoreApplication::translate("Sniff","协议详情")=="Protocol Details";
}
inline QString header(QString value)
{
    // SDES and BYE may carry arbitrary UTF-8 names or reasons.
    if (value.startsWith("  块 SSRC=")) return "  Chunk SSRC="+value.mid(QString("  块 SSRC=").size());
    if (value.startsWith("原因: ")) return "Reason: "+value.mid(4);
    if (value.startsWith("名称: ")) return "Name: "+value.mid(4);
    static const QHash<QString,QString> words={
        {"离开的 SSRC","Departing SSRC"},
        {"未包含有效的 SDES 块","No valid SDES chunks"},
        {"未解析的 RTCP 类型","Unparsed RTCP type"},
        {"未知类型","Unknown type"},
        {"协议 ","Protocol "},
        {"动态负载（由 SDP 定义，常见 H.264/H.265/AAC/Opus 等）","Dynamic payload (defined by SDP, e.g. H.264/H.265/AAC/Opus)"},
        {"动态负载类型的具体编码由 RTSP/SIP 的 SDP（a=rtpmap）协商","Dynamic payload codecs are negotiated via RTSP/SIP SDP (a=rtpmap)"},
        {"是（重要事件，如帧结束）","Yes (significant event, e.g. end of frame)"},
        {"回环/NULL 封装","loopback/NULL encapsulation"},
        {"保留 / 动态负载","Reserved / Dynamic payload"},
        {"请求重传的包序号","Requested sequence numbers"},
        {"CSRC 列表","CSRC list"},
        {"标志/片偏移","Flags/Fragment offset"},
        {"目的 MAC","Destination MAC"},
        {"CSRC 数","CSRC count"},
        {"有效载荷长度","Payload length"},
        {"硬件地址长度","Hardware address length"},
        {"协议地址长度","Protocol address length"},
        {"负载相关反馈","Payload-specific feedback"},
        {"报告/源计数","Report/source count"},
        {"通用否定确认","Generic negative acknowledgment"},
        {"图像丢失指示","Picture loss indication"},
        {"大端地址族","big-endian address family"},
        {"首部校验和","Header checksum"},
        {"目的 IP","Destination IP"},
        {"源 MAC","Source MAC"},
        {"填充字节数","Padding bytes"},
        {"发送者报告","Sender report"},
        {"接收者报告","Receiver report"},
        {"应用自定义","Application-defined"},
        {"传输层反馈","Transport layer feedback"},
        {"发送字节数","Bytes sent"},
        {"请求关键帧","Request keyframe"},
        {"全帧内请求","Full intra request"},
        {"链路类型","Link type"},
        {"以太网帧","Ethernet frame"},
        {"首部长度","Header length"},
        {"服务类型","Type of service"},
        {"生存时间","Time to live"},
        {"上层协议","Protocol"},
        {"源 IP","Source IP"},
        {"负载类型","Payload type"},
        {"头部长度","Header length"},
        {"负载长度","Payload length"},
        {"舒适噪声","comfort noise"},
        {"目的端口","Destination port"},
        {"窗口大小","Window size"},
        {"紧急指针","Urgent pointer"},
        {"流量类别","Traffic class"},
        {"下一首部","Next header"},
        {"跳数限制","Hop limit"},
        {"目的地址","Destination address"},
        {"扩展首部","Extension header"},
        {"分片首部","Fragment header"},
        {"硬件类型","Hardware type"},
        {"协议类型","Protocol type"},
        {"扩展报告","Extended report"},
        {"报告块数","Report blocks"},
        {"累计丢包","Cumulative loss"},
        {"最高序列","Highest sequence"},
        {"发送包数","Packets sent"},
        {"反馈类型","Feedback type"},
        {"反馈数据","Feedback data"},
        {"带宽估计","Bandwidth estimate"},
        {"回环帧","Loopback frame"},
        {"地址族","Address family"},
        {"帧长度","Frame length"},
        {"总长度","Total length"},
        {"标识符","Identifier"},
        {"校验和","Checksum"},
        {"扩展头","Extension header"},
        {"序列号","Sequence number"},
        {"时间戳","Timestamp"},
        {"同步源","Synchronization source"},
        {"未分配","Unassigned"},
        {"立体声","stereo"},
        {"单声道","mono"},
        {"源端口","Source port"},
        {"确认号","Acknowledgment number"},
        {"标志位","Flags"},
        {"流标签","Flow label"},
        {"源地址","Source address"},
        {"片偏移","Fragment offset"},
        {"操作码","Opcode"},
        {"发送方","Sender"},
        {"源描述","Source description"},
        {"报告块","Report block"},
        {"丢包率","Loss fraction"},
        {"报告方","Reporter"},
        {"媒体源","Media source"},
        {"捕获","captured"},
        {"字节","bytes"},
        {"版本","Version"},
        {"标识","Identification"},
        {"填充","Padding"},
        {"扩展","Extension"},
        {"标记","Marker"},
        {"说明","Note"},
        {"序号","Sequence number"},
        {"选项","Options"},
        {"长度","Length"},
        {"类型","Type"},
        {"代码","Code"},
        {"标志","Flag"},
        {"目标","Target"},
        {"请求","Request"},
        {"应答","Reply"},
        {"离开","Goodbye"},
        {"抖动","Jitter"},
        {"条目","Entry"},
        {"名称","Name"},
        {"原因","Reason"},
        {"是","Yes"},
        {"否","No"},
        {"，",", "},
        {"（"," ("},
        {"）",")"},
    };
    static const QStringList keys=[] {
        auto result=words.keys();
        std::sort(result.begin(),result.end(),[](const QString &a,const QString &b){return a.size()>b.size();});
        return result;
    }();
    for (const auto &key:keys) value.replace(key,words.value(key));
    return value;
}
inline QString filterSummary(QString value)
{
    if (!english()) return value;
    static const QHash<QString,QString> suffixes={
        {"（列表筛选，文件保存候选流量）"," (display filter, saves candidate traffic)"},
        {"（只筛选列表）"," (display only)"},
        {"（仅保存匹配包）"," (saves matching packets only)"},
        {"（仅保存匹配报文）"," (saves matching packets only)"},
        {"（仅筛选列表，文件保存候选包）"," (display filter, saves candidate packets)"},
        {"（仅筛选列表，文件保留候选包）"," (display filter, retains candidate packets)"}
    };
    for (auto it=suffixes.cbegin();it!=suffixes.cend();++it)
        if (value.endsWith(it.key())) return value.chopped(it.key().size())+it.value();
    return value;
}
}
