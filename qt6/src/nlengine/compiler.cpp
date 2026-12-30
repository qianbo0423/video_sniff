#include "nlengine.h"
#include "mediastream.h"
#include <QRegularExpression>
#include <QHash>

QStringList groundedLabels(const QString &text, QString &remaining);
namespace {
const QHash<QString,QString> bpfTerms={
    {"tcp","tcp"},{"udp","udp"},{"arp","arp"},{"icmp","icmp"},
    {"broadcast","ether broadcast"},{"multicast","(ip multicast or ip6 multicast)"},
    {"printer","(tcp port 515 or tcp port 631 or tcp port 9100)"},
    {"dns","port 53"},{"ssdp","udp port 1900"}
};
bool matchesTag(const QString &tag,const PacketRecord &r)
{
    if(tag=="video") return r.proto=="RTSP" || catalog::related("RTSP").contains(r.proto);
    if(tag=="send") return r.direction==PacketRecord::Outgoing || r.direction==PacketRecord::Local;
    if(tag=="receive") return r.direction==PacketRecord::Incoming;
    if(tag=="wechat") return QStringList{"wechat","weixin"}.contains(r.processName.section('.',0,0).toLower());
    if(tag=="browser") return QStringList{"chrome","firefox","msedge","chromium","firefox-bin"}.contains(r.processName.section('.',0,0).toLower());
    if(tag=="https" && r.proto=="TLS") return true;
    return r.proto.compare(tag,Qt::CaseInsensitive)==0;
}
}
bool nl::Plan::matches(const PacketRecord &r) const
{
    if (!endpoint.isEmpty() && r.srcIp != endpoint && r.dstIp != endpoint) return false;
    if (!selector.matches(r)) return false;
    if (displayOnly && !r.serviceMatch) return false;
    if(!process.isEmpty() && r.processName.compare(process,Qt::CaseInsensitive)) return false;
    for(const auto &s:exclude) if(matchesTag(s,r)) return false;
    bool protocol=false, found=false;
    for(const auto &s:include) {
        if(s=="wechat" || s=="browser" || s=="send" || s=="receive") {
            if(!matchesTag(s,r)) return false;
        } else {
            protocol=true;
            found|=matchesTag(s,r);
        }
    }
    return !protocol || found;
}

namespace {
const QRegularExpression englishCommand(
    R"(^(?:please\s+)?(capture|collect|show|display|filter|exclude|ignore)\s+(?:only\s+)?)",
    QRegularExpression::CaseInsensitiveOption);
const QRegularExpression chineseText("[一-鿿]");
}

bool nl::isNaturalLanguage(const QString &input)
{
    return input.contains(chineseText) || englishCommand.match(input.trimmed()).hasMatch();
}

nl::Plan nl::compile(QString input)
{
    Plan plan;
    auto fail=[](QString message){ Plan p; p.error=message; return p; };
    QString text=input.trimmed().toLower();
    if(text.size()>128) return fail("过滤条件请限制在 128 个字符以内");
    QStringList terms,positive,negative;
    static const QRegularExpression ip(R"((?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.]))");
    auto address=ip.match(text);
    if(address.hasMatch()) {
        for(const auto &part:address.captured().split('.'))
            if(part.toUInt()>255 || QString::number(part.toUInt())!=part)
                return fail("IPv4 地址无效");
        terms<<"host "+address.captured();
        text.remove(address.capturedStart(),address.capturedLength());
    }
    const auto command = englishCommand.match(text);
    const bool english = command.hasMatch() && !text.contains(chineseText);
    if (english) {
        const QString verb = command.captured(1);
        const bool display = verb=="show" || verb=="display" || verb=="filter";
        const bool exclude = verb=="exclude" || verb=="ignore";
        QString body = text.mid(command.capturedEnd()).simplified();
        if (body.contains(QRegularExpression(R"(\b(?:camera|webcam|tv)\b)")) && !address.hasMatch())
            return fail("Specify the device IPv4 address.");
        // Reuse the catalog and RTSP session parser for structured requests.
        static const QRegularExpression structured(
            R"(^(rtsp|onvif|soap|dlna|upnp|miracast|ssdp|ws-discovery)(?: (session|signaling|audio|video|soap|ssdp|discovery))?(?: packets| traffic)?$)");
        const auto m = structured.match(body);
        if (!exclude && m.hasMatch()) {
            static const QHash<QString,QString> detail = {
                {"session","会话"},{"signaling","信令"},{"audio","音频"},
                {"video","视频"},{"discovery","发现"}};
            text = (display ? QStringLiteral("只看") : QStringLiteral("抓")) + m.captured(1)
                + detail.value(m.captured(2),m.captured(2));
        } else {
            body.replace(QRegularExpression(R"(\b(?:excluding|except|exclude|without|ignore)\b)"),"排除");
            if (body.contains("排除") && address.hasMatch())
                return fail("Use BPF for combined address and exclusion filters.");
            text = (exclude ? QStringLiteral("排除") : QString()) + body;
        }
    }
    static const QRegularExpression serviceSyntax(
        R"(^(?:帮我|请|我要)?(抓取|抓|采集|捕获|只看|查看|显示|看)\s*(?:所有的?|全部的?)?\s*(onvif|soap|dlna|upnp|miracast|wi-?fi\s*display|wfd|无线投屏|无线显示|投屏|ws-?discovery|ssdp)\s*的?\s*(soap|ssdp|ws-?discovery|发现|信令|rtsp|rtp|rtcp)?\s*(?:协议|数据包|数据|包|流量|会话)?$)");
    const auto request=serviceSyntax.match(text.trimmed());
    if (request.hasMatch()) {
        QString parent=request.captured(2).toUpper();
        if (parent=="UPNP") parent="UPnP";
        if (parent=="WSDISCOVERY") parent="WS-Discovery";
        if (parent=="WS-DISCOVERY") parent="WS-Discovery";
        if (parent=="MIRACAST" || parent=="WFD" || parent.startsWith("WI") || parent=="无线显示")
            parent="Miracast";
        if (parent=="投屏" || parent=="无线投屏") parent="Cast";
        QString child=request.captured(3).toUpper();
        if (child=="信令") child="RTSP";
        if (child=="发现") child=(parent=="DLNA" || parent=="UPnP") ? "SSDP" : "WS-Discovery";
        if (child.startsWith("WS")) child="WS-Discovery";
        if (!child.isEmpty() && !catalog::children(parent).contains(child)
            && !catalog::related(parent).contains(child))
            return fail("该业务不含指定子协议，请检查过滤条件");
        if (parent=="Cast" && !child.isEmpty()) return fail("请指定 DLNA 或 Miracast");
        plan.selector={parent,child.isEmpty()?QStringLiteral("session"):child};
        plan.displayOnly=QStringList{"只看","查看","显示","看"}.contains(request.captured(1));
        if (parent=="SSDP" && !plan.displayOnly) terms<<"udp port 1900";
        else terms<<"(tcp or udp)";
        plan.bpf=terms.join(" and ");
        plan.summary=input+(plan.displayOnly?"（只筛选列表）":"（仅保存匹配包）");
        return plan;
    }
    static const QRegularExpression mediaSyntax(
        R"(^(?:帮我|请|我要)?(抓取|抓|采集|捕获|只看|查看|显示|看)\s*(?:(gb\s*28181|国标(?:28181)?|rtp)\s*的?\s*)?(h\.?26[45]|hevc|aac|ps|sip|sdp|rtcp|rtp|信令|完整会话|会话)?(?:数据包|数据|包|流量|码流)?$)");
    const auto match = mediaSyntax.match(text.trimmed());
    if (match.hasMatch()) {
        const QString service = match.captured(2);
        const QString target = match.captured(3);
        const bool gb = service.startsWith("gb") || service.startsWith("国标");
        const QString codec = media::normalizedCodec(target);
        if (gb || !codec.isEmpty()) {
            QString child = target.toUpper();
            if (target.isEmpty() || target.endsWith("会话")) child = "session";
            if (target == "信令") child = "SIP";
            if (!codec.isEmpty()) child = codec;
            if (gb && child!="session" && child!="SDP" && !catalog::children("GB28181").contains(child)
                && !catalog::related("GB28181").contains(child))
                return fail("国标会话可按 SIP、SDP、RTP、RTCP 或 PS 筛选");
            if (!gb && !catalog::children("RTP").contains(codec))
                return fail("协议库中没有该 RTP 编码");
            plan.selector = {gb ? QStringLiteral("GB28181") : QStringLiteral("RTP"), child};
            plan.displayOnly = QStringList{"只看","查看","显示","看"}.contains(match.captured(1));
            terms << "(tcp or udp)";
            plan.bpf = terms.join(" and ");
            plan.summary = input + (plan.displayOnly ? "（只筛选列表）" : "（仅保存匹配包）");
            return plan;
        }
    }
    // Explicit protocol names are resolved against the catalog, independently of model vocabulary.
    static const QRegularExpression childSyntax = [] {
        QStringList names;
        for (const auto &name : catalog::children("RTCP"))
            names << QRegularExpression::escape(name.toLower());
        return QRegularExpression(
            QStringLiteral(R"(^(?:请|帮我)?(只看|查看|显示|看|抓取|抓|采集|捕获)\s*(?:(?:([a-z][a-z0-9]+)\s*的?\s*)?(sdp)|rtcp\s*的?\s*(%1))(?:报文|数据包|包)?$)")
                .arg(names.join('|')));
    }();
    auto child = childSyntax.match(text.trimmed());
    if (child.hasMatch()) {
        QString parent = child.captured(4).isEmpty() ? child.captured(2).toUpper() : QStringLiteral("RTCP");
        QString name = (child.captured(3) + child.captured(4)).toUpper();
        const auto parents = catalog::parents(name);
        if (parents.isEmpty() || (!parent.isEmpty() && !parents.contains(parent)))
            return fail("协议库中没有该父子关系，请检查协议名");
        if (name != "SDP" && parent != "RTCP")
            return fail("请指定 RTCP 子类型，例如只看 RTCP SR");
        plan.selector = {parent, name};
        plan.displayOnly = QStringList{"只看","查看","显示","看"}.contains(child.captured(1));
        QStringList transports;
        for (const auto &carrier : parents) {
            if (!parent.isEmpty() && parent != carrier) continue;
            for (const auto &layer : catalog::transports(carrier))
                if (!transports.contains(layer.toLower())) transports << layer.toLower();
        }
        if (transports.isEmpty()) return fail("协议库中缺少传输层定义");
        terms << "(" + transports.join(" or ") + ")";
        plan.bpf = terms.join(" and ");
        plan.summary = input + (plan.displayOnly ? "（仅筛选列表，文件保存候选包）" : "（仅保存匹配报文）");
        return plan;
    }
    if (text.contains("rtsp") && !text.contains(QRegularExpression("^(排除|不要|不看|忽略|过滤掉|去掉|不抓|不显示)"))) {
        const auto tags = infer(text);
        static const QRegularExpression syntax(
            R"(^(?:帮我|请|我要|能不能)?(只看|查看|显示|看|抓取|抓|采集|捕获)\s*(?:摄像头|摄像机|电视)?\s*(?:的)?rtsp\s*(?:的)?(完整会话|会话|全部|信令|控制报文|音频|声音|视频流|视频)?(?:数据包|数据|包|流量)?$)");
        auto m = syntax.match(text.trimmed());
        if (!m.hasMatch() || !tags.contains("rtsp"))
            return fail("请明确 RTSP 范围，例如抓 RTSP 或只看 RTSP 信令");
        if (!address.hasMatch() && text.contains(QRegularExpression("摄像头|摄像机|电视")))
            return fail("请补充设备 IPv4 地址");
        plan.displayOnly = QStringList{"只看","查看","显示","看"}.contains(m.captured(1));
        const auto detail = m.captured(2);
        plan.scope = detail.startsWith("视频") ? RtspScope::Video
                   : detail=="音频" || detail=="声音" ? RtspScope::Audio
                   : detail=="信令" || detail=="控制报文" ? RtspScope::Signaling
                   : RtspScope::Session;
        terms << "(tcp or udp)";
        plan.bpf = terms.join(" and ");
        plan.summary = input + (plan.displayOnly ? "（仅筛选列表，文件保留候选包）"
            : plan.scope == RtspScope::Session ? QString("（RTSP + 关联 %1）").arg(catalog::related("RTSP").join("/")) : "（仅保存匹配包）");
        return plan;
    }
    static const QRegularExpression port(R"((?:端口|port)\s*([0-9]+)|([0-9]+)\s*端口)");
    auto pm=port.match(text);
    if(pm.hasMatch()) {
        QString number=pm.captured(1)+pm.captured(2);
        if(!number.toUInt() || number.toUInt()>65535) return fail("端口应在 1 到 65535 之间");
        terms<<"port "+QString::number(number.toUInt());
        text.remove(pm.capturedStart(),pm.capturedLength());
    }
    auto proc=QRegularExpression(R"([a-z0-9_-]+\.exe\b)").match(text);
    if(proc.hasMatch()) {
        plan.process=proc.captured();
        text.remove(proc.capturedStart(),proc.capturedLength());
    }
    if(text.contains(QRegularExpression("[0-9.]|音频|除了|但是只|不包括|非|/|:")))
        return fail("暂不支持该条件，请检查地址、端口或换用原生 BPF");
    auto reverse=QRegularExpression("^(?:不要|排除|不看|忽略|过滤掉|去掉|不抓|不显示)(.+?)(?:只看|只抓|只要)(.+)$").match(text);
    if(reverse.hasMatch() && terms.isEmpty() && plan.process.isEmpty())
        text=reverse.captured(2)+"排除"+reverse.captured(1);
    auto parts=text.split(QRegularExpression("不要|排除|不看|忽略|过滤掉|去掉|不抓|不显示"));
    if(parts.size()>1 && (!terms.isEmpty() || !plan.process.isEmpty())
        && input.indexOf(QRegularExpression("不要|排除|不看|忽略|过滤掉|去掉|不抓|不显示")) <
            input.lastIndexOf(QRegularExpression("[0-9]|[.]exe")))
        return fail("暂不支持排除地址、端口或进程名");
    for(int i=0;i<parts.size();++i) {
        QString part=parts[i].simplified();
        if(!i && part.isEmpty()) continue;
        if(i && part.contains(QRegularExpression("只看|只抓|只要"))) return fail("请将包含条件写在排除条件前面");
        if(part.size()>40) return fail("单个条件过长，请简化描述");
        QString remaining;
        auto labels=groundedLabels(part,remaining);
        if (english) {
            remaining.remove(QRegularExpression(R"(\b(?:all|the|only|packets?|traffic|data|on|from|for|and|or|streams?)\b)"));
            if (!remaining.simplified().isEmpty())
                return fail("Unknown filter. Try 'capture video' or a BPF expression.");
        }
        remaining.remove(QRegularExpression("帮忙|帮我|抓取|抓|只看|查看|只要|显示|看看|看一下|看|筛选|过滤出|分析|我想要|我要|保留|找出|采集|相关|协议|报文|通信|网络|设备|进程|那台|这台|客厅|卧室|那边|上的|一下|给我|请|把|的|包|流量|数据|所有|全部|只|仅|或是|或者|或|以及|并且|和|与|、|，|,|\\s"));
        if(!remaining.isEmpty() || (i && labels.isEmpty())) return fail("未识别条件，请输入具体协议、设备地址或进程");
        for(const auto &tag:labels) {
            if(tag=="tv" || tag=="camera") {
                if(i || !address.hasMatch()) return fail("请在原输入框补充设备 IPv4 地址，例如「抓电视 192.168.0.25 的包」");
                continue;
            }
            if(bpfTerms.contains(tag)) (i?negative:positive)<<bpfTerms.value(tag);
            else (i?plan.exclude:plan.include)<<tag;
        }
    }
    if(plan.include.contains("send") && plan.include.contains("receive"))
        return fail("发送和接收请分开指定，双向流量请省略方向");
    if(plan.include.contains("wechat") && plan.include.contains("browser"))
        return fail("请一次指定一个进程类别");
    if(!positive.isEmpty() && !plan.include.isEmpty() && text.contains(QRegularExpression("或者|和|、|或")))
        return fail("请分开指定采集协议和显示条件");
    if(positive.size()>1 && !plan.include.isEmpty()) return fail("请简化协议组合，避免歧义");
    if(!positive.isEmpty()) terms<<"("+positive.join(" or ")+")";
    if(!negative.isEmpty()) terms<<"not ("+negative.join(" or ")+")";
    if(terms.isEmpty() && !plan.hasView()) return fail("无法识别，请输入过滤条件或 BPF");
    if(terms.isEmpty()) terms<<(plan.include.isEmpty() && plan.process.isEmpty() ? "greater 0" : "(tcp or udp)");
    plan.bpf=terms.join(" and ");
    plan.summary=input;
    if(plan.hasView()) plan.summary+="（列表筛选，文件保存候选流量）";
    return plan;
}
