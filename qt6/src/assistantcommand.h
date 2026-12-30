#pragma once
#include <QRegularExpression>
#include <QString>

namespace assistant {
enum class Action { Ask, Start, Stop, Filter, Open, Media, State, Unsupported };
struct Command {
    Action action;
    QString value{};
};

inline Command parse(QString input)
{
    input = input.simplified().toUpper();
    input.remove(QRegularExpression(R"([。！!]+$)"));
    input.remove(QRegularExpression(R"(^(?:请帮我|帮我|请|麻烦你|麻烦)\s*)"));
    if (input=="停止抓包" || input=="停止采集" || input=="STOP CAPTURE")
        return {Action::Stop};
    if (input=="开始抓包" || input=="开始采集" || input=="START CAPTURE")
        return {Action::Start};
    static const QRegularExpression start(
        R"(^(?:(?:开始\s*)?(?:抓取|抓|采集|捕获)(?:一下)?\s*|(?:START )?CAPTURE )([A-Z][A-Z0-9]*)(?:\s*(?:的)?(?:数据包|包|流量|PACKETS|TRAFFIC))?$)");
    auto match = start.match(input);
    if (match.hasMatch()) {
        const QString protocol = match.captured(1);
        if (protocol=="UDP" || protocol=="TCP" || protocol=="ICMP" || protocol=="ARP"
            || protocol=="RTSP" || protocol=="ONVIF" || protocol=="GB28181" || protocol=="SIP")
            return {Action::Start, protocol};
        return {Action::Unsupported, protocol};
    }
    if (input=="OPEN FILE") return {Action::Open};
    if (input=="OPEN MEDIA STREAMS") return {Action::Media};
    if (input=="STATUS" || input=="PROTOCOL STATS") return {Action::State};
    static const QRegularExpression display(
        R"(^(?:只看|只显示|显示|筛选|过滤|切换到|SHOW |FILTER )\s*([A-Z0-9]+|全部|所有)(?:\s*(?:数据包|包))?$)");
    match = display.match(input);
    if (match.hasMatch()) return {Action::Filter, match.captured(1)};
    if (input=="清除筛选" || input=="恢复全部" || input=="取消筛选")
        return {Action::Filter, "ALL"};
    if (input=="打开文件" || input=="打开抓包文件" || input=="打开PCAP" || input=="打开 PCAP")
        return {Action::Open};
    if (input=="打开媒体流" || input=="查看媒体流" || input=="播放视频" || input=="媒体流")
        return {Action::Media};
    if (input=="当前状态" || input=="查看状态" || input=="协议统计" || input=="统计协议"
        || input=="当前有多少包" || input=="当前有多少包？")
        return {Action::State};
    return {Action::Ask};
}
} // namespace assistant
