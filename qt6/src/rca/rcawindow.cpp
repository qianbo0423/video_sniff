#include "window.h"
#include <QCoreApplication>
#include "analyzer.h"
#include <QComboBox>
#include <QElapsedTimer>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTimer>
#include <QToolButton>
#include <QSignalBlocker>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <memory>
#include <QPainter>
#include <algorithm>
#include <QScrollBar>

namespace rca {
static QString label(const char *text) { return QCoreApplication::translate("RCA", text); }

static QString describe(const Finding &event)
{
    auto text = label(event.observation.source);
    for (const auto &value : event.observation.arguments) text = text.arg(value);
    if (event.related >= 0 && event.protocol=="TCP") text += label(" · 至少三次重复 ACK 后出现相同数据段，点击 TCP 证据查看最后一次 ACK。");
    if (event.related >= 0 && event.protocol=="HTTP") text += QCoreApplication::translate("RCA", " · 同一请求期间出现 TCP 异常，需核对因果关系");
    return text + QCoreApplication::translate("RCA", "\n建议排查  ·  ") + label(event.advice);
}

class Trend final : public QWidget {
public:
    std::deque<int> values;
    void paintEvent(QPaintEvent *) override
    {
        QPainter painter(this);
        painter.fillRect(rect(), QColor("#ffffff"));
        painter.setPen(QColor("#234763"));
        painter.drawText(14,22,QCoreApplication::translate("RCA", "TCP RTT  ·  全部连接  /  最近 120 个样本"));
        if (values.empty()) {
            painter.drawText(14,49,QCoreApplication::translate("RCA", "等待 TCP 数据和反向确认报文"));
            return;
        }
        const int peak = *std::max_element(values.begin(), values.end());
        painter.drawText(14,49,QCoreApplication::translate("RCA", "最新 %1 ms     峰值 %2 ms").arg(values.back()).arg(peak));
        const QRect area = rect().adjusted(305,10,-15,-11);
        if (area.width() <= 0) return;
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QColor("#dce6ec"));
        painter.drawLine(area.bottomLeft(),area.bottomRight());
        QPolygonF line;
        for (size_t i=0; i<values.size(); ++i)
            line << QPointF(area.right() - (values.size()-1-i)*double(area.width())/119,
                             area.bottom() - double(values[i])*area.height()/qMax(peak,1));
        painter.setPen(QPen(QColor("#09897f"),2));
        painter.drawPolyline(line);
        painter.setBrush(QColor("#09897f"));
        painter.drawEllipse(line.last(),2.5,2.5);
    }
};

WorkspaceWindow *showWindow(const QVector<PacketRecord> &records, std::function<void(int)> locate)
{
    auto *w = new WorkspaceWindow("rca", {1080, 680});
    w->setObjectName("rca");
    w->setStyleSheet(R"(
        QWidget#rca { background:#f1f5fa; }
        #rca QLabel { color:#173450; }
        #rca QLabel#title { font-size:21px; font-weight:700; }
        #rca QLabel#stats { background:#122e49; color:#c6f6ef; border-radius:8px; padding:16px; font-size:15px; }
        #rca QTreeWidget { border:1px solid #d6e1eb; background:white; alternate-background-color:#f7fafc; color:#20374e; }
        #rca QTreeWidget::item { padding:7px; }
        #rca QTreeWidget::item:selected { background:#d4f1ee; color:#143c48; }
        #rca QHeaderView::section { background:#e5edf6; color:#415874; padding:9px; border:0; }
        #rca QPushButton { background:#087873; color:white; padding:8px 15px; border-radius:5px; }
        #rca QPushButton:disabled { background:#a6b6c6; }
        #rca QPushButton:hover:enabled { background:#086562; }
    )");
    auto *layout = new QVBoxLayout(w);
    layout->setContentsMargins(22,20,22,20);
    layout->setSpacing(12);
    auto *top = new QHBoxLayout;
    auto *title = new QLabel;
    title->setObjectName("title");
    top->addWidget(title);
    top->addStretch();
    auto *timeline = new QLabel;
    top->addWidget(timeline);
    auto *filter = new QComboBox;
    filter->addItems({"","TCP","DNS","HTTP","RTP"});
    top->addWidget(filter);
    layout->addLayout(top);
    auto *stats = new QLabel;
    stats->setObjectName("stats");
    layout->addWidget(stats);
    auto *mediaPanel=new QWidget;
    auto *mediaLayout=new QHBoxLayout(mediaPanel);
    mediaLayout->setContentsMargins(0,0,0,0);
    auto *mediaCount=new QLabel;
    auto *streams=new QComboBox;
    streams->setObjectName("rtpStreams");
    streams->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    streams->setMinimumContentsLength(16);
    auto *summary=new QLabel;
    summary->setTextFormat(Qt::PlainText);
    summary->setWordWrap(true);
    auto *latest=new QToolButton;
    latest->setStyleSheet("background:#087873;color:white;padding:8px;border-radius:5px;");
    mediaLayout->addWidget(mediaCount);
    mediaLayout->addWidget(streams,3);
    mediaLayout->addWidget(summary,4);
    mediaLayout->addWidget(latest);
    layout->addWidget(mediaPanel);
    auto *quality=new QLabel;
    quality->setObjectName("rtpQuality");
    quality->setStyleSheet("background:#11364a;color:#8ff4db;border-radius:6px;padding:11px;font-size:15px;font-weight:bold;");
    quality->setWordWrap(true);
    quality->setTextFormat(Qt::PlainText);
    layout->addWidget(quality);
    auto *trend = new Trend;
    trend->setFixedHeight(66);
    layout->addWidget(trend);
    auto *list = new QTreeWidget;
    list->setColumnCount(5);
    list->setRootIsDecorated(true);
    list->setAlternatingRowColors(true);
    list->setUniformRowHeights(true);
    list->header()->setStretchLastSection(false);
    list->header()->setSectionResizeMode(3,QHeaderView::Stretch);
    list->setColumnWidth(0,208);
    list->setColumnWidth(4,105);
    list->setColumnWidth(1,85);
    list->setColumnWidth(2,230);
    layout->addWidget(list,1);
    auto *packets=new QTreeWidget;
    packets->setObjectName("rtpPackets");
    packets->setRootIsDecorated(false);
    packets->setAlternatingRowColors(true);
    packets->setUniformRowHeights(true);
    packets->setColumnCount(6);
    packets->header()->setSectionResizeMode(QHeaderView::Stretch);
    packets->header()->setStretchLastSection(false);
    layout->addWidget(packets,1);
    QObject::connect(packets,&QTreeWidget::itemDoubleClicked,w,[=](QTreeWidgetItem *item){
        locate(item->data(0,Qt::UserRole).toInt());
    });
    auto *detail = new QLabel;
    detail->setWordWrap(true);
    detail->setTextFormat(Qt::PlainText);
    detail->setMinimumHeight(68);
    layout->addWidget(detail);
    auto *actions = new QHBoxLayout;
    auto *note = new QLabel;
    note->setWordWrap(true);
    actions->addWidget(note);
    actions->addStretch();
    auto *previous = new QPushButton;
    auto *current = new QPushButton;
    actions->addWidget(previous);
    auto *related = new QPushButton;
    actions->addWidget(related);
    actions->addWidget(current);
    layout->addLayout(actions);

    auto engine = std::make_shared<Analyzer>();
    auto updateMedia=[=,&records] {
        const auto &flows=engine->streams();
        const bool only=filter->currentText()=="RTP";
        trend->setVisible(!only);
        mediaPanel->setVisible(only || (!filter->currentIndex() && !flows.isEmpty()));
        mediaCount->setText(label("RTP · %1 包 · %2 条流").arg(engine->rtpPackets()).arg(
            QString::number(flows.size())+(engine->streamsCapped()?"+":"")));
        QSignalBlocker block(streams);
        while (streams->count()<flows.size()) {
            const auto &p=records.at(flows.at(streams->count()).latest);
            const auto name=QString("%1:%2 → %3:%4 · %5 · SSRC %6").arg(p.srcIp).arg(p.srcPort)
                .arg(p.dstIp).arg(p.dstPort).arg(p.transport).arg(p.rtp.ssrc);
            streams->addItem(name);
            streams->setItemData(streams->count()-1,name,Qt::ToolTipRole);
        }
        const int id=streams->currentIndex();
        quality->setVisible(id>=0 && (only || !filter->currentIndex()));
        packets->setVisible(only && id>=0);
        if (!only || id<0) packets->clear();
        streams->setVisible(id>=0);
        latest->setVisible(id>=0);
        if (id<0) {
            summary->setText(label("尚未识别到 RTP。请检查主窗口的协议和报文详情。"));
            return;
        }
        const auto &flow=flows.at(id);
        const auto &p=records.at(flow.latest);
        if (only) {
            const auto &rows=flow.recentRows;
            const int old=packets->topLevelItemCount()?packets->topLevelItem(0)->data(0,Qt::UserRole).toInt():-1;
            if (old!=flow.latest) {
                packets->setUpdatesEnabled(false);
                const bool continuing=std::find(rows.begin(),rows.end(),old)!=rows.end();
                if (!continuing) packets->clear();
                for (int row:rows) {
                    if (continuing && row<=old) continue;
                    const auto &rec=records.at(row);
                    auto *item=new QTreeWidgetItem(QStringList{QString::number(rec.index),
                        rec.timestamp.toString("HH:mm:ss.zzz"),QString::number(rec.rtp.seq),
                        QString::number(rec.rtp.timestamp),QString::number(rec.rtp.pt),
                        QString::number(rec.rtp.payload.size())});
                    item->setData(0,Qt::UserRole,row);
                    packets->insertTopLevelItem(0,item);
                }
                while (packets->topLevelItemCount()>int(rows.size()))
                    delete packets->takeTopLevelItem(packets->topLevelItemCount()-1);
                packets->setUpdatesEnabled(true);
            }
        }
        const auto jitter=flow.jitter>=0 ? QString::number(flow.jitter,'f',2)+" ms" :
            flow.rate?label("采样中"):label("时钟未知");
        const auto fps=flow.fps()>=0 ? QString::number(flow.fps(),'f',2)+" fps" :
            flow.video?label("采样中"):label("帧边界未知");
        quality->setText(label("抖动  %1     |     估算帧率  %2     |     疑似丢包  %3 / %4 (%5%)     |     乱序  %6     重复  %7")
            .arg(jitter,fps).arg(flow.missing).arg(flow.expected)
            .arg(100.*flow.missing/qMax<qint64>(1,flow.expected),0,'f',2).arg(flow.reordered).arg(flow.duplicates));
        quality->setToolTip(label("抖动按顺序到达的包和 RTP 时钟估算。帧率按视频时间戳变化和抓包时间计算。序号缺口在补包后回扣，抓包遗漏也会造成缺口。"));
        streams->setToolTip(streams->currentText());
        summary->setText(label("%1 包 · %2 PT %3 · SSRC %4 · 最新序号 %5 · 跳变 %6 · 视频停顿 %7")
            .arg(flow.packets).arg(flow.codec).arg(p.rtp.pt).arg(p.rtp.ssrc).arg(p.rtp.seq)
            .arg(flow.jumps).arg(flow.pauses));
    };
    QObject::connect(streams,&QComboBox::currentIndexChanged,w,updateMedia);
    QObject::connect(latest,&QToolButton::clicked,w,[=]{
        const int id=streams->currentIndex();
        if (id>=0 && id<engine->streams().size()) locate(engine->streams().at(id).latest);
    });
    auto showDetail = [=] {
        const auto *item = list->currentItem();
        related->setEnabled(item && item->data(4,Qt::UserRole).toInt() >= 0);
        current->setEnabled(item);
        previous->setEnabled(item && item->data(1,Qt::UserRole).toInt() >= 0);
        detail->setText(item ? item->data(2,Qt::UserRole).toString() :
                        engine->rtpPackets() && (!filter->currentIndex() || filter->currentText()=="RTP") ?
                        label("已识别 RTP。最近的异常列表中没有匹配项。上方可切换流并定位最新报文。") :
                        QCoreApplication::translate("RCA", "暂无匹配线索。打开 PCAP 或启动抓包后将自动分析。"));
    };
    QObject::connect(list,&QTreeWidget::currentItemChanged,w,showDetail);
    auto jump = [=](int column) {
        if (auto *item = list->currentItem()) {
            const int row = item->data(column,Qt::UserRole).toInt();
            if (row >= 0) locate(row);
        }
    };
    QObject::connect(related,&QPushButton::clicked,w,[=]{jump(4);});
    QObject::connect(current,&QPushButton::clicked,w,[=]{jump(0);});
    QObject::connect(previous,&QPushButton::clicked,w,[=]{jump(1);});
    QObject::connect(list,&QTreeWidget::itemDoubleClicked,w,[=]{if (list->currentItem() && !list->currentItem()->childCount()) jump(0);});
    auto refresh = [=,&records](bool rebuild) {
        const auto mediaBefore=engine->rtpPackets();
        const auto before = engine->count();
        const auto samples = engine->rttCount();
        QElapsedTimer budget;
        budget.start();
        while (engine->processed() < records.size() && budget.elapsed() < 8)
            engine->append(records.at(engine->processed()));
        if (rebuild || samples != engine->rttCount()) {
            trend->values = engine->rtt();
            trend->update();
        }
        stats->setText(QCoreApplication::translate("RCA", "%1     |     已分析  %2 / %3  包      ·      异常线索  %4    ·    疑似重传  %5    ·    视频停顿  %6")
            .arg(records.isEmpty() ? QCoreApplication::translate("RCA", "等待数据") : engine->processed() == records.size() ? QCoreApplication::translate("RCA", "已同步") : QCoreApplication::translate("RCA", "分析中"))
            .arg(engine->processed()).arg(records.size()).arg(engine->count()).arg(engine->retransmissions()).arg(engine->videoGaps()));
        if (rebuild || mediaBefore!=engine->rtpPackets()) {
            updateMedia();
            if (!list->currentItem()) showDetail();
        }
        if (!rebuild && before == engine->count()) return;
        const int scroll = list->verticalScrollBar()->value();
        list->setUpdatesEnabled(false);
        const auto selected=list->currentItem()?list->currentItem()->data(3,Qt::UserRole):QVariant();
        QSet<int> expanded;
        for (int i=0;i<list->topLevelItemCount();++i) {
            const auto *item=list->topLevelItem(i);
            if (item->isExpanded()) expanded.insert(item->data(0,Qt::UserRole+1).toInt());
        }
        list->clear();
        const auto &events = engine->recent();
        const qint64 oldest = engine->count() - qint64(events.size());
        QHash<QString,QTreeWidgetItem*> groups;
        QTreeWidgetItem *restore=nullptr;
        for (auto id=engine->count()-1; id>=oldest; --id) {
            const auto &event = events.at(id - oldest);
            if (filter->currentIndex() && event.protocol != filter->currentText()) continue;
            const auto &p = records.at(event.row);
            auto endpoint = [](QString ip, quint16 port) {
                return (ip.contains(':') ? "[" + ip + "]" : ip) + ":" + QString::number(port);
            };
            const auto direction = endpoint(p.srcIp,p.srcPort) + " → " + endpoint(p.dstIp,p.dstPort);
            auto *item = new QTreeWidgetItem(QStringList{p.timestamp.toString("MM-dd HH:mm:ss.zzz"),
                event.protocol,label(event.title),direction,QString::number(p.index)});
            item->setToolTip(3,direction);
            item->setData(0,Qt::UserRole,event.row);
            item->setData(1,Qt::UserRole,event.previous);
            item->setData(2,Qt::UserRole,describe(event));
            item->setData(3,Qt::UserRole,id);
            item->setData(4,Qt::UserRole,event.related);
            if (event.protocol=="HTTP" && event.related>=0) item->setText(1,"HTTP + TCP");
            if (event.related>=0) {
                QString evidence=label("TCP 证据")+" #"+QString::number(records.at(event.related).index);
                for (auto it=events.crbegin();it!=events.crend();++it) {
                    if (it->row==event.related && it->protocol=="TCP") {
                        evidence+=" · "+label(it->title);
                        break;
                    }
                }
                item->setData(2,Qt::UserRole,describe(event)+"\n"+evidence);
            }
            if (event.anchor>=0) {
                const auto key=QString::number(event.anchor)+"/"+QString::fromUtf8(event.title);
                auto *parent=groups.value(key);
                if (parent) {
                    if (!parent->childCount()) {
                        auto *first=parent->clone();
                        parent->addChild(first);
                        if (restore==parent) restore=first;
                    }
                    parent->addChild(item);
                    parent->setText(2,label(event.title)+"  × "+QString::number(parent->childCount()));
                    parent->setExpanded(expanded.contains(event.anchor));
                } else {
                    item->setData(0,Qt::UserRole+1,event.anchor);
                    groups.insert(key,item);
                    list->addTopLevelItem(item);
                }
            } else list->addTopLevelItem(item);
            if (selected.isValid() && selected.toLongLong()==id) restore=item;
        }
        if (restore && restore->parent() && !restore->parent()->isExpanded()) restore=restore->parent();
        list->setCurrentItem(restore?restore:list->topLevelItem(0));
        if (scroll && !rebuild) list->verticalScrollBar()->setValue(scroll);
        list->setUpdatesEnabled(true);
        showDetail();
    };
    w->resetCapture = [=]{ QSignalBlocker block(streams); streams->clear(); packets->clear(); *engine = Analyzer{}; list->clear(); refresh(true); };
    QObject::connect(filter,&QComboBox::currentIndexChanged,w,[=]{refresh(true);});
    auto *timer = new QTimer(w);
    QObject::connect(timer,&QTimer::timeout,w,[=]{refresh(false);});
    timer->start(150);
    w->retranslate = [=] {
        title->setText(QCoreApplication::translate("RCA", "RCA   /   根因分析中心"));
        packets->setHeaderLabels({label("近期 RTP 包号"),label("到达时间"),"SEQ",label("RTP 时间戳"),"PT",label("负载字节")});
        packets->setToolTip(label("所选流最近 100 个包，双击定位。上方异常列表包含所有流。"));
        latest->setText(label("定位最新 RTP 包"));
        previous->setText(QCoreApplication::translate("RCA", "关联报文"));
        current->setText(QCoreApplication::translate("RCA", "定位报文"));
        related->setText(QCoreApplication::translate("RCA", "TCP 证据"));
        w->setWindowTitle(QCoreApplication::translate("RCA", "Sniff  ·  RCA 根因分析中心"));
        trend->setToolTip(QCoreApplication::translate("RCA", "横轴按采样顺序排列。抓包点到确认端的往返估计包含延迟确认，不代表应用端到端耗时。"));
        list->setHeaderLabels({QCoreApplication::translate("RCA", "观测时间"),QCoreApplication::translate("RCA", "协议"),QCoreApplication::translate("RCA", "异常线索"),QCoreApplication::translate("RCA", "报文方向"),QCoreApplication::translate("RCA", "包号")});
        timeline->setText(QCoreApplication::translate("RCA", "故障时间线  ·  最近 500 条"));
        note->setText(QCoreApplication::translate("RCA", "仅分析当前抓包或已打开的文件  ·  单点观测不能确定端到端根因"));
        filter->setItemText(0,QCoreApplication::translate("RCA", "全部协议"));
        const auto selected = list->currentItem() ? list->currentItem()->data(3,Qt::UserRole) : QVariant();
        const int scroll = list->verticalScrollBar()->value();
        refresh(true);
        for (int i=0; i<list->topLevelItemCount(); ++i)
            if (list->topLevelItem(i)->data(3,Qt::UserRole)==selected)
                list->setCurrentItem(list->topLevelItem(i));
        list->verticalScrollBar()->setValue(scroll);
        trend->update();
    };
    w->retranslate();
    WorkspaceWindow::focusWindow(w);
    return w;
}
}
