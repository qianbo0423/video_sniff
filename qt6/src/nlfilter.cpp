#include "nlfilter.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QTimer>

namespace {

struct ProtocolTerm {
    QStringList keywords;    // any of these (case-insensitive) selects this entry
    QString term;            // BPF term, may contain " or "
    bool multiPort = false;  // term has alternatives; exclude needs parentheses
};

const ProtocolTerm kProtocols[] = {
    {QStringList() << "ssdp" << "upnp",          QStringLiteral("udp port 1900")},
    {QStringList() << "mdns",                    QStringLiteral("udp port 5353")},
    {QStringList() << "dhcp",                    QStringLiteral("udp port 67 or udp port 68"), true},
    {QStringList() << "dns",                     QStringLiteral("udp port 53")},
    {QStringList() << "ntp",                     QStringLiteral("udp port 123")},
    {QStringList() << "snmp",                    QStringLiteral("udp port 161")},
    {QStringList() << "http" << "网页" << "web",  QStringLiteral("tcp port 80")},
    {QStringList() << "https" << "tls" << "ssl",  QStringLiteral("tcp port 443")},
    {QStringList() << "rtsp" << "摄像头" << "监控", QStringLiteral("tcp port 554")},
    {QStringList() << "sip",                     QStringLiteral("port 5060")},
    {QStringList() << "onvif",                   QStringLiteral("tcp port 80 or tcp port 8899"), true},
    {QStringList() << "dlna" << "投屏",           QStringLiteral("udp port 1900")},
    {QStringList() << "arp",                     QStringLiteral("arp")},
    {QStringList() << "icmpv6" << "icmp6",        QStringLiteral("icmp6")},
    {QStringList() << "icmp" << "ping",          QStringLiteral("icmp")},
    {QStringList() << "tcp",                     QStringLiteral("tcp")},
    {QStringList() << "udp",                     QStringLiteral("udp")},
};

QStringList exclusionWords = {
    QStringLiteral("排除"), QStringLiteral("过滤掉"), QStringLiteral("去掉"),
    QStringLiteral("不要"), QStringLiteral("不看"), QStringLiteral("忽略"),
    QStringLiteral("去除"), QStringLiteral("exclude"),
};

QStringList includeWords = {
    QStringLiteral("只看"), QStringLiteral("只要"), QStringLiteral("仅"),
    QStringLiteral("过滤出"), QStringLiteral("筛选"), QStringLiteral("只抓"),
};

// Port references like "554端口" / "端口 8080" / "port 8080".
QRegularExpression portRe(QStringLiteral("(?:port|端口)\\s*([0-9]{1,5})|([0-9]{2,5})\\s*端口"));
QRegularExpression ipRe(QStringLiteral("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"));

QString wrapTerm(const QString &term, bool exclude)
{
    return (exclude && term.contains(QStringLiteral(" or ")))
               ? QStringLiteral("(%1)").arg(term)
               : term;
}

} // namespace

bool AiFilterRunner::tryRules(const QString &inputIn, QString *bpf)
{
    const QString input = inputIn.trimmed();
    if (input.isEmpty())
        return false;
    const QString lower = input.toLower();

    QStringList includes, excludes;
    for (const ProtocolTerm &p : kProtocols) {
        for (const QString &kw : p.keywords) {
            const auto token = QRegularExpression(
                "(?<![a-z0-9])" + QRegularExpression::escape(kw.toLower()) + "(?![a-z0-9])").match(lower);
            if (!token.hasMatch())
                continue;
            // Decide include vs exclude by the nearest exclusion word before
            // the keyword ("不看ssdp"), defaulting to include.
            const int pos = token.capturedStart();
            const QString before = lower.left(pos);
            bool excluded = false;
            for (const QString &w : exclusionWords) {
                const int wPos = before.lastIndexOf(w.toLower());
                if (wPos >= 0 && before.size() - wPos - w.size() <= 4) {
                    excluded = true;
                    break;
                }
            }
            (excluded ? excludes : includes) << wrapTerm(p.term, excluded);
            break;
        }
    }

    // Raw port / IP mentions become plain BPF terms.
    QRegularExpressionMatchIterator it = portRe.globalMatch(input);
    while (it.hasNext()) {
        const QRegularExpressionMatch m = it.next();
        const QString port = m.captured(1).isEmpty() ? m.captured(2) : m.captured(1);
        includes << QStringLiteral("port %1").arg(port);
    }
    it = ipRe.globalMatch(input);
    while (it.hasNext())
        includes << QStringLiteral("host %1").arg(it.next().captured(0));

    if (includes.isEmpty() && excludes.isEmpty())
        return false;

    QStringList parts;
    if (!includes.isEmpty())
        parts << (includes.size() == 1 ? includes.first()
                                       : QStringLiteral("(%1)").arg(includes.join(QStringLiteral(" or "))));
    if (!excludes.isEmpty())
        parts << QStringLiteral("not (%1)").arg(excludes.join(QStringLiteral(" or ")));
    if (bpf)
        *bpf = parts.join(QStringLiteral(" and "));
    return true;
}

bool AiFilterRunner::modelAvailable()
{
    QFileInfo cli(QDir(QCoreApplication::applicationDirPath())
                      .filePath(QStringLiteral("llama-completion.exe")));
    if (!cli.exists())
        return false;
    QDir modelsDir(QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("models")));
    if (!modelsDir.entryInfoList({QStringLiteral("*.gguf")}, QDir::Files).isEmpty())
        return true;
    // Fallback: repository layout during development (H:\sniff\models).
    QDir repoModels(QStringLiteral("models"));
    return !repoModels.entryInfoList({QStringLiteral("*.gguf")}, QDir::Files).isEmpty();
}

AiFilterRunner::AiFilterRunner(QObject *parent)
    : QObject(parent)
    , m_proc(nullptr)
{
}

void AiFilterRunner::run(const QString &input)
{
    // 1. Rules first: instant and deterministic.
    QString ruleBpf;
    if (tryRules(input, &ruleBpf)) {
        emit done(ruleBpf, QString());
        return;
    }

    // 2. Model fallback.
    QString error;
    if (!modelAvailable()) {
        error = QStringLiteral("没有匹配的规则，也未找到本地模型（需要程序目录下的 "
                               "llama-completion.exe 和 models/*.gguf）");
        emit done(QString(), error);
        return;
    }

    const QString exe = QDir(QCoreApplication::applicationDirPath())
                            .filePath(QStringLiteral("llama-completion.exe"));
    QString modelPath;
    for (const QString &base : {QCoreApplication::applicationDirPath(), QStringLiteral(".")}) {
        QDir modelsDir(QDir(base).filePath(QStringLiteral("models")));
        const auto files = modelsDir.entryInfoList({QStringLiteral("*.gguf")}, QDir::Files);
        if (!files.isEmpty()) {
            modelPath = files.first().absoluteFilePath();
            break;
        }
    }

    static const char *kSystemPrompt =
        "你是抓包过滤器助手。把需求转成一条BPF表达式。BPF语法示例（必须严格模仿这种写法）：\n"
        "只看https流量 → tcp port 443\n"
        "排除ssdp和arp → not (udp port 1900 or arp)\n"
        "打印机和文件共享 → (tcp port 9100 or tcp port 445)\n"
        "某个IP的https → (host 192.168.1.100) and (tcp port 443)\n"
        "参考: SSDP/UPnP=udp port 1900, mDNS=udp port 5353, HTTPS=tcp port 443, "
        "HTTP=tcp port 80, RTSP/摄像头=tcp port 554, DNS=udp port 53, "
        "SMB/文件共享=tcp port 445, 打印机=tcp port 9100。\n"
        "只输出表达式本身，一行。";

    // Reset in case of a re-entry while a previous run is somehow alive.
    if (m_proc) {
        m_proc->kill();
        m_proc->deleteLater();
        m_proc = nullptr;
    }

    m_proc = new QProcess(this);
    m_proc->setWorkingDirectory(QCoreApplication::applicationDirPath());
    const QStringList args = {
        QStringLiteral("-m"), modelPath,
        QStringLiteral("--chat-template"), QStringLiteral("chatml"),
        QStringLiteral("-cnv"), QStringLiteral("-st"),
        QStringLiteral("-sys"), QString::fromUtf8(kSystemPrompt),
        QStringLiteral("-p"), input,
        QStringLiteral("-n"), QStringLiteral("100"),
        QStringLiteral("--temp"), QStringLiteral("0.1"),
        QStringLiteral("--color"), QStringLiteral("off"),
    };
    connect(m_proc, &QProcess::errorOccurred, this, [this](QProcess::ProcessError) {
        if (!m_proc)
            return;
        emit done(QString(), QStringLiteral("模型进程启动失败：%1").arg(m_proc->errorString()));
        m_proc->deleteLater();
        m_proc = nullptr;
    });
    connect(m_proc, &QProcess::finished, this,
            [this](int code, QProcess::ExitStatus) {
        const QString out = QString::fromUtf8(m_proc->readAllStandardOutput());
        const QString errText = QString::fromUtf8(m_proc->readAllStandardError());
        m_proc->deleteLater();
        m_proc = nullptr;
        if (code != 0) {
            emit done(QString(), QStringLiteral("模型推理失败（退出码 %1）：%2")
                                     .arg(code)
                                     .arg(errText.section(QLatin1Char('\n'), -2, -2)));
            return;
        }
        // Single-turn conversation output ends with the assistant answer.
        // Take everything after the last "assistant" marker, then strip code
        // fences and chatter.
        QString answer = out.section(QStringLiteral("assistant"), -1);
        answer.remove(QStringLiteral("[end of text]"));
        answer.remove(QRegularExpression(QStringLiteral("[`\\\"“”']")));
        static const QRegularExpression bpfLike(
            QStringLiteral("^(?:[a-zA-Z0-9_.:()]+|and|or|not|port|host|net|src|dst|tcp|udp|icmp6?|arp)(\\s+(?:[a-zA-Z0-9_.:()]+|and|or|not|port|host|net|src|dst))*$"),
            QRegularExpression::CaseInsensitiveOption);
        QString bpf;
        for (const QString &l : answer.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            const QString t = l.trimmed();
            // Accept only lines that look like a BPF expression (single term
            // or terms joined by and/or), skipping model chatter.
            if (t.isEmpty())
                continue;
            if (!bpfLike.match(t).hasMatch())
                continue;
            if (!t.contains(QStringLiteral("port"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("host"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("net"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("tcp"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("udp"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("icmp"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("arp"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("src"), Qt::CaseInsensitive)
                && !t.contains(QStringLiteral("dst"), Qt::CaseInsensitive))
                continue;
            bpf = t;
            break;
        }
        if (bpf.isEmpty())
            emit done(QString(), QStringLiteral("模型未能生成有效的过滤表达式，请换个说法"));
        else
            emit done(bpf, QString());
    });

    m_proc->start(exe, args);
    QTimer::singleShot(60000, this, [this]() {
        if (m_proc && m_proc->state() == QProcess::Running) {
            m_proc->kill();
            emit done(QString(), QStringLiteral("模型推理超时（60 秒），请换个说法或直接手写 BPF"));
        }
    });
}
