#include "securitywindow.h"
#include "monitor.h"
#include <vector>
#include <QDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPushButton>
#include <QStackedWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QCoreApplication>
#include <QHostAddress>
#include <QProgressBar>
#include <QRegularExpression>
#include <QMetaObject>
#include <QPointer>
#include <QCheckBox>
#include <QMessageBox>

namespace security {
namespace {
QString label(const char *text) { return QCoreApplication::translate("Sniff", text); }
QString sizeText(quint64 bytes)
{
    const QLocale locale(QCoreApplication::translate("Sniff", "zh_CN"));
    return locale.formattedDataSize(bytes, 1);
}

class TrafficChart : public QWidget {
public:
    const Monitor &monitor;
    explicit TrafficChart(const Monitor &data) : monitor(data) { setFixedHeight(118); }
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.fillRect(rect(), QColor("#121d2b"));
        const auto &traffic = monitor.traffic;
        if (traffic.isEmpty()) {
            p.setPen(QColor("#8295ad"));
            p.drawText(rect(),Qt::AlignCenter,label("请先抓包或打开文件"));
            return;
        }
        quint64 peak = 1;
        for (auto value : traffic) peak = qMax(peak, value);
        const auto end = traffic.lastKey();
        const qreal step = (width() - 32.) / Monitor::seconds;
        p.setPen(QColor("#2b3c50"));
        for (int y : {14, 51, 88}) p.drawLine(16, y, width()-16, y);
        for (int i = 0; i < Monitor::seconds; ++i) {
            const auto time = end - Monitor::seconds + 1 + i;
            const auto value = traffic.value(time);
            const qreal h = value ? qMax(2., 74. * value / peak) : 0.;
            p.fillRect(QRectF(16 + step*i, 88-h, step-2, h), QColor("#41d8be"));
        }
        p.setPen(QColor("#a3b4ca"));
        auto stamp = [](qint64 t) { return QDateTime::fromSecsSinceEpoch(t).toString("HH:mm:ss"); };
        p.drawText(16, 108, stamp(end - Monitor::seconds + 1));
        p.drawText(rect().adjusted(0,0,-16,-6), Qt::AlignBottom | Qt::AlignRight, stamp(end));
        p.drawText(rect().adjusted(0,0,0,-6), Qt::AlignBottom | Qt::AlignHCenter,
                   label("峰值 %1/s").arg(sizeText(peak)));
    }
};

}

class SecurityWindow final : public WorkspaceWindow {
    Monitor data;
    QTimer timer;
    QMap<QPair<QString, Rule>, QTreeWidgetItem *> eventRows;
    QHash<QString, QTreeWidgetItem *> assetRows;
public:
    SecurityWindow(QWidget *parent, const QVector<PacketRecord> &records,
                   std::function<void(Selection)> navigate);
};

SecurityWindow::SecurityWindow(QWidget *parent, const QVector<PacketRecord> &records,
                               std::function<void(Selection)> navigate)
    : WorkspaceWindow("security", {1160,760})
{
    std::vector<std::function<void()>> captions;
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(24,20,24,20);
    root->setSpacing(14);
    auto *header = new QHBoxLayout;
    root->addLayout(header);
    auto *title = new QLabel;
    title->setObjectName("brand");
    header->addWidget(title);
    auto *status = new QLabel;
    header->addStretch();
    status->setStyleSheet("color:#65ebd6;background:#143936;padding:8px 12px;border-radius:6px;font-weight:600");
    header->addWidget(status);
    auto *back = new QPushButton;
    header->addWidget(back);
    QObject::connect(back, &QPushButton::clicked, this, [parent] { WorkspaceWindow::focusWindow(parent); });

    auto *cards = new QHBoxLayout;
    root->addLayout(cards);
    auto card = [=, &captions](const char *name, QString color) {
        auto *frame = new QFrame;
        frame->setObjectName("panel");
        auto *layout = new QVBoxLayout(frame);
        auto *caption = new QLabel;
        captions.push_back([caption,name]{ caption->setText(label(name)); });
        caption->setStyleSheet("color:#a3b4ca;font-size:12px");
        layout->addWidget(caption);
        auto *value = new QLabel("0");
        value->setStyleSheet("font-size:22px;font-weight:bold;color:" + color);
        layout->addWidget(value);
        frame->setMinimumHeight(82);
        cards->addWidget(frame, 1);
        return value;
    };
    auto *hosts = card("已观察 IP", "#41dec1");
    auto *packets = card("数据包", "#dae7f7");
    auto *volume = card("总流量", "#79bcff");
    auto *alerts = card("事件分组", "#ffbf76");
    auto *chartTitle = new QLabel;
    chartTitle->setObjectName("heading");
    root->addWidget(chartTitle);
    auto *chart = new TrafficChart(data);
    root->addWidget(chart);

    auto *tools = new QHBoxLayout;
    root->addLayout(tools);
    auto *eventsButton = new QPushButton;
    auto *assetsButton = new QPushButton;
    for (auto *button : {eventsButton, assetsButton}) {
        tools->addWidget(button);
        button->setCheckable(true);
        button->setAutoExclusive(true);
        button->setStyleSheet("QPushButton:checked {background:#143936;border-color:#36bfa9;color:#65ebd6;}");
    }
    eventsButton->setChecked(true);
    tools->addStretch();
    auto *search = new QLineEdit;
    search->setClearButtonEnabled(true);
    tools->addWidget(search);
    auto *pages = new QStackedWidget;
    root->addWidget(pages, 1);
    auto table = [=](int ipColumn) {
        auto *view = new QTreeWidget;
        pages->addWidget(view);
        view->setRootIsDecorated(false);
        view->setUniformRowHeights(true);
        view->setAlternatingRowColors(true);
        view->header()->setSectionResizeMode(QHeaderView::Stretch);
        QObject::connect(view, &QTreeWidget::itemActivated, this, [=](QTreeWidgetItem *item) {
            navigate({item->text(ipColumn), item->data(ipColumn, Qt::UserRole).toInt()});
        });
        return view;
    };
    auto *events = table(1);
    auto *assets = table(0);
    QObject::connect(assetsButton, &QPushButton::clicked, pages, [=]{ pages->setCurrentWidget(assets); });
    QObject::connect(eventsButton, &QPushButton::clicked, pages, [=]{ pages->setCurrentWidget(events); });
    auto *hint = new QLabel;
    hint->setObjectName("muted");
    hint->setWordWrap(true);
    root->addWidget(hint);
    auto *eventDetail = new QLabel;
    eventDetail->setObjectName("muted");
    eventDetail->setWordWrap(true);
    root->addWidget(eventDetail);
    auto describe = [=] {
        eventDetail->setVisible(pages->currentWidget() == events);
        hint->setText((pages->currentWidget() == events
            ? label("按来源及规则汇总。ICMP 含 IPv6，每秒达到 %1 包记一次。").arg(Monitor::threshold)
            : label("地址来自通信双方，可能包括远端主机，不代表在线设备。"))
            + "  " + label("双击行按 IP 查看相关包，替换当前显示筛选。"));
    };
    QObject::connect(pages, &QStackedWidget::currentChanged, this, describe);
    describe();
    auto filter = [=](QTreeWidgetItem *item) {
        item->setHidden(!item->text(item->treeWidget() == events ? 1 : 0).contains(search->text().trimmed(), Qt::CaseInsensitive));
    };
    QObject::connect(search, &QLineEdit::textChanged, this, [=] {
        for (auto *view : {assets, events})
            for (int i = 0; i < view->topLevelItemCount(); ++i) filter(view->topLevelItem(i));
    });
    auto updateDetail = [=] {
        auto *item = events->currentItem();
        eventDetail->setText(item ? item->toolTip(2) + "  ·  " + label("规则命中需要结合通信上下文复核。")
                                  : label("选择一条线索查看判定依据。"));
    };
    QObject::connect(events, &QTreeWidget::itemSelectionChanged, this, updateDetail);

    auto refresh = [=, &records](bool languageChanged = false) {
        QSet<QString> changed;
        const int end = qMin<int>(records.size(), data.processed + 10000);
        for (int i = data.processed; i < end; ++i) {
            const auto &r = records.at(i);
            data.append(r);
            changed.insert(r.srcIp);
            changed.insert(r.dstIp);
        }
        if (languageChanged)
            for (auto it = data.assets.cbegin(); it != data.assets.cend(); ++it)
                changed.insert(it.key());
        auto update = [&](QTreeWidgetItem *&item, QTreeWidget *view, int row, QStringList values) {
            if (!item) item = new QTreeWidgetItem(view);
            values[3] = records.at(row).timestamp.toString("MM-dd HH:mm:ss");
            for (int i = 0; i < values.size(); ++i) {
                item->setText(i, values.at(i));
                item->setToolTip(i, values.at(i));
            }
            item->setData(0, Qt::UserRole, row);
            filter(item);
        };
        for (const auto &ip : std::as_const(changed)) {
            const auto asset = data.assets.constFind(ip);
            if (asset == data.assets.cend()) continue;
            update(assetRows[ip], assets, asset->lastRow, {ip, sizeText(asset->sent),
                   sizeText(asset->received), {}, asset->protocols.join(", ")});
            for (auto rule : {Http, Icmp}) {
                const auto key = qMakePair(ip, rule);
                const auto event = data.events.constFind(key);
                if (event == data.events.cend()) continue;
                auto &item = eventRows[key];
                if (!item) item = new QTreeWidgetItem(events);
                const QString evidence = rule == Http
                    ? label("已解析 HTTP 请求或响应。仅代表明文传输线索。")
                    : label("来源在同一秒内达到 %1 个 ICMP/ICMPv6 包。").arg(Monitor::threshold);
                const QString first = QDateTime::fromMSecsSinceEpoch(event->first).toString("MM-dd HH:mm:ss");
                const QString recent = QDateTime::fromMSecsSinceEpoch(event->last).toString("MM-dd HH:mm:ss");
                const QString severity = rule == Http ? label("低") : label("待复核");
                const QStringList values{severity,ip,rule == Http ? label("明文 HTTP") : label("高频 ICMP"),
                    first,recent,QString::number(event->count),
                    rule == Http ? label("检查 HTTPS 配置") : label("核对监控任务")};
                for (int column=0; column<values.size(); ++column) {
                    item->setText(column,values.at(column));
                    item->setToolTip(column,column == 2 ? evidence : values.at(column));
                }
                item->setData(1,Qt::UserRole,event->row);
                filter(item);
                item->setForeground(0,QColor(rule == Http ? "#79bcff" : "#ffbf76"));
            }
        }
        hosts->setText(QString::number(data.assets.size()));
        packets->setText(QString::number(data.processed));
        volume->setText(sizeText(data.bytes));
        alerts->setText(QString::number(data.events.size()));
            status->setText(end < records.size() ? label("正在分析…") : !end ? label("请先抓包或打开文件")
                        : data.events.isEmpty() ? label("当前抓包未触发规则") : label("当前抓包 · 被动分析"));
        chart->update();
        timer.start(end < records.size() ? 10 : 500);
    };
    QObject::connect(&timer, &QTimer::timeout, this, [=, &records] {
        if (records.size() > data.processed) refresh();
    });
    retranslate = [=] {
        setWindowTitle(label("安全中心"));
        for (const auto &apply : captions) apply();
        title->setText(label("安全中心"));
        back->setText(label("返回抓包"));
        chartTitle->setText(label("最近 60 秒流量"));
        eventsButton->setText(label("安全事件"));
        assetsButton->setText(label("资产列表"));
        search->setPlaceholderText(label("筛选 IP"));
        const auto last = label("最近时间");
        events->setHeaderLabels({label("等级"), label("来源 IP"), label("线索"), label("首次"),
                                 last, label("次数"), label("建议")});
        assets->setHeaderLabels({"IP", label("发送"), label("接收"), last, label("观察协议")});
        refresh(true);
        updateDetail();
        describe();
    };
    retranslate();
    resetCapture = [=] {
        timer.stop();
        data = {};
        eventRows.clear();
        assetRows.clear();
        events->clear();
        for (int i = assets->topLevelItemCount()-1; i>=0; --i) {
            auto *item = assets->topLevelItem(i);
            if (item->data(0,Qt::UserRole).toInt() >= 0) delete item;
        }
        refresh();
    };
}

WorkspaceWindow *showWindow(QWidget *parent, const QVector<PacketRecord> &records,
                            std::function<void(Selection)> navigate)
{
    auto *window = new SecurityWindow(parent,records,std::move(navigate));
    window->show();
    return window;
}
}
