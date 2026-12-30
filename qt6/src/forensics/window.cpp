#include "window.h"
#include "recorder.h"
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTimeEdit>
#include <QDialog>
#include <QDir>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLockFile>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace forensic {
namespace {
QString label(const char *text) { return QCoreApplication::translate("Sniff",text); }
QString sizeText(qint64 n) { return QLocale().formattedDataSize(n,1); }
QString timestamp(qint64 ms) { return QDateTime::fromMSecsSinceEpoch(ms).toString("yyyy-MM-dd HH:mm:ss"); }
QString endpoint(const QString &addr, int port)
{
    if (!port) return addr;
    return (addr.contains(':') ? "[" + addr + "]" : addr) + ":" + QString::number(port);
}
}

class ArchiveWindow final : public WorkspaceWindow {
    QString root = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "/Forensics";
    QLockFile lock{root + "/archive.lock"};
    Archive archive;
    Recorder recorder;
    QString nextDevice, nextDescription;
    QSettings settings;
    QVector<Result> results;
    Filter filter;
    bool running = false;
    int displayed = -1;
public:
    ArchiveWindow() : WorkspaceWindow("archive",{1160,680}) {}
    bool setup(QWidget *parent, const QString &device, const QString &description,
               std::function<void(Selection)> navigate);
    ~ArchiveWindow() override {
        recorder.requestInterruption();
        recorder.wait();
    }
    void closeEvent(QCloseEvent *event) override {
        if (running) {
            recorder.requestInterruption();
            recorder.wait();
            if (!recorder.error.isEmpty()) QMessageBox::warning(this,windowTitle(),recorder.error);
        }
        WorkspaceWindow::closeEvent(event);
    }
};

bool ArchiveWindow::setup(QWidget *parent, const QString &device, const QString &description,
                          std::function<void(Selection)> navigate)
{
    setWindowTitle(label("流量取证"));
    QDir().mkpath(root);
    lock.setStaleLockTime(0);
    try {
        if (!lock.tryLock()) throw label("无法访问目录或取证库已被占用") + " · " + root;
        archive.open(root);
        const auto incomplete = archive.recover();
        if (!incomplete.isEmpty())
            QMessageBox::warning(this,windowTitle(),label("以下文件未能恢复，已留在原目录") +
                                 "\n" + root + "\n" + incomplete.join('\n'));
    } catch (const QString &message) {
        QMessageBox::warning(parent,windowTitle(),message);
        return {};
    }
    nextDevice = recorder.device = device;
    nextDescription = description;
    recorder.root = root;
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(18,18,18,18);
    layout->setSpacing(12);
    auto row = [=] {
        auto *line = new QHBoxLayout;
        layout->addLayout(line);
        return line;
    };
    auto button = [](QHBoxLayout *line, const QString &text) {
        auto *b = new QPushButton(text);
        b->setAutoDefault(false);
        line->addWidget(b);
        return b;
    };
    auto *top = row();
    auto *title = new QLabel(label("流量取证"));
    title->setObjectName("brand");
    top->addWidget(title);
    auto *adapter = new QLabel(device.isEmpty() ? label("录制前请在主界面选择 Npcap 网卡") : description);
    adapter->setTextFormat(Qt::PlainText);
    adapter->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
    adapter->setToolTip(description);
    top->addWidget(adapter,1);
    auto *start = button(top,label("开始录制"));
    start->setObjectName("startBtn");
    auto *stop = button(top,label("停止录制"));
    stop->setObjectName("stopBtn");
    auto *audit = button(top,label("操作记录"));
    auto *back = button(top,label("返回抓包"));
    auto *config = row();
    auto spin = [=](QString title, int maximum, int value, QString unit) {
        config->addWidget(new QLabel(title));
        auto *field = new QSpinBox;
        field->setRange(1,maximum);
        field->setSuffix(unit);
        field->setValue(value);
        config->addWidget(field);
        return field;
    };
    auto *chunk = spin(label("分片"),256,32," MiB");
    auto *interval = spin(label("时长"),3600,300," s");
    auto *quota = spin(label("配额"),65536,4," GiB");
    auto *days = spin(label("保留天数"),3650,7,"");
    settings.beginGroup("forensics");
    const QMap<QString,QSpinBox *> fields{{"chunk",chunk},{"seconds",interval},{"quota",quota},{"days",days}};
    for (auto it=fields.cbegin(); it!=fields.cend(); ++it)
        it.value()->setValue(settings.value(it.key(),it.value()->value()).toInt());
    config->addStretch();
    auto *usage = new QLabel;
    config->addWidget(usage);
    auto *notice = new QLabel(label("录制网卡可见的所有报文，不应用主界面过滤。滚动清理未锁定分片，关闭窗口停止录制。"));
    notice->setStyleSheet("color:#ffbf76");
    notice->setWordWrap(true);
    layout->addWidget(notice);
    auto *status = new QLabel(label("未录制"));
    status->setStyleSheet("background:#143936;color:#65ebd6;padding:10px;border-radius:6px");
    layout->addWidget(status);
    auto *filters = row();
    auto *range = new QCheckBox(label("时间范围"));
    filters->addWidget(range);
    auto date = [=](QDateTime time) {
        auto *edit = new QDateTimeEdit(time);
        edit->setDisplayFormat("yyyy-MM-dd HH:mm:ss");
        edit->setCalendarPopup(true);
        edit->setEnabled(false);
        QObject::connect(range,&QCheckBox::toggled,edit,&QWidget::setEnabled);
        filters->addWidget(edit);
        return edit;
    };
    auto *from = date(QDateTime::currentDateTime().addDays(-1));
    auto *to = date(QDateTime::currentDateTime());
    auto *ip = new QLineEdit;
    ip->setPlaceholderText(label("任一端 IP"));
    ip->setClearButtonEnabled(true);
    filters->addWidget(ip,1);
    auto *port = new QSpinBox;
    port->setRange(-1,65535);
    port->setValue(-1);
    port->setSpecialValueText(label("全部端口"));
    filters->addWidget(port);
    auto *protocol = new QComboBox;
    protocol->addItems({label("全部协议"),"TCP","UDP","ICMP","ICMPv6","ARP"});
    filters->addWidget(protocol);
    auto *search = button(filters,label("查询"));
    auto *table = new QTreeWidget;
    table->setRootIsDecorated(false);
    table->setUniformRowHeights(true);
    table->setAlternatingRowColors(true);
    table->setHeaderLabels({label("分片内首次"),label("端点 A"),label("端点 B"),label("协议"),label("包数"),
                            "A → B","B → A",label("时长"),label("保全")});
    table->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table->header()->setSectionResizeMode(1,QHeaderView::Stretch);
    table->header()->setSectionResizeMode(2,QHeaderView::Stretch);
    layout->addWidget(table,1);
    auto *detail = new QLabel;
    detail->setTextFormat(Qt::PlainText);
    detail->setTextInteractionFlags(Qt::TextSelectableByMouse);
    detail->setWordWrap(true);
    layout->addWidget(detail);
    auto *actions = row();
    auto *view = button(actions,label("查看报文"));
    auto *verify = button(actions,label("校验"));
    auto *protect = button(actions,label("锁定分片"));
    auto *save = button(actions,label("导出整片"));
    actions->addStretch();
    auto *previous = button(actions,label("上一页"));
    auto *page = new QLabel;
    actions->addWidget(page);
    auto *next = button(actions,label("下一页"));
    auto *folder = new QLabel(QDir::toNativeSeparators(root));
    folder->setObjectName("muted");
    folder->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(folder);

    auto guarded = [=](auto fn) {
        try { fn(); }
        catch (const QString &message) { QMessageBox::warning(this,windowTitle(),message); }
    };
    auto selected = [=] { return table->indexOfTopLevelItem(table->currentItem()); };
    auto updateActions = [=] {
        const int i = selected();
        const bool ok = i >= 0 && i < results.size();
        for (auto *b : {view,verify,save}) b->setEnabled(ok && !running);
        protect->setEnabled(ok);
        protect->setText(ok && results.at(i).locked ? label("解除锁定") : label("锁定分片"));
        detail->setText(ok ? results.at(i).file + "   ·   " + results.at(i).device +
                         "\nSHA-256   " + results.at(i).digest : label("仅显示已封存分片。每行汇总片内同一双向五元组。"));
    };
    auto refresh = [=] {
        guarded([&] {
            auto rows = archive.search(filter);
            table->clear();
            results = std::move(rows);
            previous->setEnabled(filter.offset > 0);
            next->setEnabled(results.size() > 200);
            page->setText(QString::number(filter.offset/200+1));
            for (int i=0; i<qMin<int>(results.size(),200); ++i) {
                const auto &r = results.at(i);
                const auto &f = r.flow;
                auto *item = new QTreeWidgetItem(table,{timestamp(f.first),endpoint(f.a,f.pa),
                    endpoint(f.b,f.pb),f.proto,QString::number(f.packets),sizeText(f.sent),sizeText(f.received),
                    QString::number((f.last-f.first)/1000.,'f',3)+" s",r.locked ? label("已锁定") : "—"});
                for (int j : {1,2}) item->setToolTip(j,item->text(j));
                if (r.locked) item->setForeground(8,QColor("#41dec1"));
            }
            usage->setText(label("已封存 %1").arg(sizeText(archive.usage())));
            updateActions();
        });
    };
    auto state = [=](bool active) {
        running = active;
        for (auto *field : {chunk,interval,quota,days}) field->setEnabled(!active);
        start->setEnabled(!active && !recorder.device.isEmpty());
        stop->setEnabled(active);
        updateActions();
    };
    QObject::connect(table,&QTreeWidget::itemSelectionChanged,this,updateActions);
    QObject::connect(search,&QPushButton::clicked,this,[=] {
        filter = {};
        if (range->isChecked()) {
            filter.from = from->dateTime().toSecsSinceEpoch()*1000;
            filter.until = (to->dateTime().toSecsSinceEpoch()+1)*1000;
        }
        filter.ip = ip->text().trimmed();
        filter.port = port->value();
        if (protocol->currentIndex()) filter.protocol = protocol->currentText();
        refresh();
    });
    QObject::connect(previous,&QPushButton::clicked,this,[=]{ filter.offset -= 200; refresh(); });
    QObject::connect(next,&QPushButton::clicked,this,[=]{ filter.offset += 200; refresh(); });
    QObject::connect(back,&QPushButton::clicked,this,[parent] { WorkspaceWindow::focusWindow(parent); });
    QObject::connect(start,&QPushButton::clicked,this,[=] {
        for (auto it=fields.cbegin(); it!=fields.cend(); ++it)
            settings.setValue(it.key(),it.value()->value());
        recorder.policy = {qint64(chunk->value())<<20,qint64(quota->value())<<30,interval->value(),days->value()};
        state(true);
        status->setText(label("正在打开网卡…"));
        recorder.start();
    });
    QObject::connect(stop,&QPushButton::clicked,this,[=] {
        recorder.requestInterruption();
        stop->setEnabled(false);
    });
    QObject::connect(&recorder,&Recorder::progress,this,[=](qint64 count,qint64 bytes,int n,qint64 dropped) {
        status->setText(label("录制中") + "    " + label("%1 包    ·    写入 %2    ·    封存 %3 片    ·    驱动丢包 %4")
            .arg(count).arg(sizeText(bytes)).arg(n).arg(dropped<0 ? "—" : QString::number(dropped)));
        if (displayed != n && selected() < 0 && filter.offset == 0) refresh();
        displayed = n;
    });
    QObject::connect(&recorder,&QThread::finished,this,[=] {
        running = false;
        updateDevice(nextDevice,nextDescription);
        status->setText(label("已停止") + "    " + status->text().section("    ",1));
        refresh();
        if (!recorder.error.isEmpty()) QMessageBox::warning(this,windowTitle(),recorder.error);
    });
    QObject::connect(protect,&QPushButton::clicked,this,[=] {
        guarded([&] {
            const auto result = results.at(selected());
            archive.protect(result.file,!result.locked);
            refresh();
        });
    });
    QObject::connect(verify,&QPushButton::clicked,this,[=] {
        guarded([&] {
            archive.verify(results.at(selected()).file);
            QMessageBox::information(this,windowTitle(),label("SHA-256 校验通过"));
        });
    });
    QObject::connect(save,&QPushButton::clicked,this,[=] {
        guarded([&] {
            const auto file = results.at(selected()).file;
            const auto dest = QFileDialog::getSaveFileName(this,label("导出整片"),file,"PCAP (*.pcap)");
            if (!dest.isEmpty()) archive.exportFile(file,dest);
        });
    });
    QObject::connect(view,&QPushButton::clicked,this,[=] {
        guarded([&] {
            const auto &result = results.at(selected());
            navigate({archive.verify(result.file),result.flow});
        });
    });
    QObject::connect(table,&QTreeWidget::itemActivated,view,&QPushButton::click);
    QObject::connect(audit,&QPushButton::clicked,this,[=] {
        guarded([&] {
            QDialog log(this);
            log.setWindowTitle(label("操作记录"));
            auto *box = new QVBoxLayout(&log);
            auto *text = new QPlainTextEdit(archive.history().join('\n'));
            text->setReadOnly(true);
            box->addWidget(text);
            log.resize(720,460);
            log.exec();
        });
    });
    updateDevice = [=](const QString &id, const QString &name) {
        nextDevice = id;
        nextDescription = name;
        if (running) return;
        recorder.device = id;
        adapter->setText(id.isEmpty() ? label("录制前请在主界面选择 Npcap 网卡") : name);
        adapter->setToolTip(name);
        state(false);
    };
    state(false);
    refresh();
    return true;
}

WorkspaceWindow *showWindow(QWidget *parent, const QString &device, const QString &description,
                            std::function<void(Selection)> navigate)
{
    auto *window = new ArchiveWindow;
    if (!window->setup(parent,device,description,std::move(navigate))) {
        delete window;
        return nullptr;
    }
    window->show();
    return window;
}
}
