#include "intent.h"
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

namespace {
QJsonObject readModel()
{
    QFile file(":/intents.json");
    if (!file.open(QIODevice::ReadOnly))
        return {};
    return QJsonDocument::fromJson(file.readAll()).object();
}

QString classify(const QString &text)
{
    static const auto model = readModel();
    QSet<QString> features;
    for (int n = 2; n <= 4; ++n)
        for (int i = 0; i + n <= text.size(); ++i)
            features.insert(text.mid(i, n));
    QString best;
    double maximum = 0;
    for (auto it = model.begin(); it != model.end(); ++it) {
        const auto weights = it.value().toObject();
        double score = 0;
        for (const auto &f : features)
            score += weights.value(f).toDouble();
        if (score > maximum) {
            best = it.key();
            maximum = score;
        }
    }
    return best;
}
}

CapturePlan IntentDialogState::reply(const QString &input)
{
    CapturePlan plan;
    QString text = input.trimmed().toLower();
    if (text == "重置" || text == "清空") {
        host.clear();
        topic.clear();
        waitingForTv = false;
        plan.question = "已重置。想抓什么流量？";
        return plan;
    }
    static const QRegularExpression address(R"((?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.]))");
    auto match = address.match(text);
    QString ip = match.captured();
    if (!ip.isEmpty()) {
        text.remove(match.capturedStart(), match.capturedLength());
        for (auto part : ip.split('.')) {
            if (part.toUInt() > 255 || QString::number(part.toUInt()) != part) {
                plan.question = "IPv4 地址无效，请重新输入。";
                return plan;
            }
        }
    }
    QString intent = classify(text);
    if (ip.isEmpty() && intent.isEmpty()) {
        plan.question = "请说明要抓视频、打印机、DLNA 还是电视，或输入设备 IPv4 地址。";
        return plan;
    }
    if (text.contains(QRegularExpression("[0-9]\\.|\\.[0-9]|排除|不要|不抓|不看|去掉|忽略|除了|端口|:|/"))) {
        plan.question = "暂不支持这组组合条件。请一次选择一种业务，可附一个 IPv4 地址。";
        return plan;
    }
    const bool tv = text.contains("电视") || text.contains("机顶盒") || intent == "tv";
    if (tv) {
        QString detail = text;
        detail.remove("电视机").remove("电视").remove("机顶盒");
        const auto sub = classify(detail);
        intent = sub == "video" || sub == "dlna" ? sub : "tv";
    }
    if (text.contains(QRegularExpression("打印|印表机|printer"))
        && text.contains(QRegularExpression("视频|电视|投屏|dlna"))) {
        plan.question = "这句话里有多种业务，请先选择一种。";
        return plan;
    }
    if (!ip.isEmpty())
        host = ip;
    if (!intent.isEmpty())
        topic = intent;
    waitingForTv = (tv || waitingForTv) && host.isEmpty();
    if (waitingForTv) {
        plan.question = "电视的 IPv4 地址是多少？例如 192.168.0.25。";
        return plan;
    }
    QStringList terms;
    if (!host.isEmpty())
        terms << "host " + host;
    if (topic == "printer") {
        terms << "(tcp port 631 or tcp port 515 or tcp port 9100)";
        plan.explanation = "按常用打印端口 IPP、LPD、RAW 筛选，不能覆盖设备的全部通信。";
    } else if (topic == "video" || topic == "dlna") {
        terms << "(tcp or udp)";
        plan.view = topic == "video" ? CapturePlan::Video : CapturePlan::Dlna;
        plan.explanation = plan.view == CapturePlan::Video
            ? "列表显示 RTP、RTCP、RTSP 候选流量，可能包含音频，无法识别所有加密视频。"
            : "列表显示解析器识别出的 DLNA 和 SSDP 流量。";
        plan.explanation += "文件会保存匹配的全部 TCP 和 UDP 包。";
    } else {
        plan.explanation = "抓取该地址的可见流量。";
    }
    if (!host.isEmpty())
        plan.explanation.prepend("设备 " + host + "。");
    plan.bpf = terms.join(" and ");
    return plan;
}
