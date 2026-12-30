#include "assistantcommand.h"
#include <QTranslator>
#include "detailtext.h"
#include "mainwindow.h"
#include "security/securitywindow.h"
#include "forensics/window.h"
#include "rca/window.h"
#include "panorama.h"
#include "mediastream.h"
#include "mediaplayer.h"
#ifdef Q_OS_WIN
#include "dx11player.h"
#endif
#include "packetmodel.h"
#include "captureworker.h"
#include "followdialog.h"
#include "followstream.h"
#include "pcapio.h"

#include <QAction>
#include <QPainter>

#include <QApplication>
#include <QCloseEvent>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMenu>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QStatusBar>
#include <QSettings>
#include <QStyle>
#include <QStyleFactory>
#include <QTableWidget>
#include <QTableView>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QSplitter>
#include <QNetworkProxy>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dwmapi.h>
#else
#include <arpa/inet.h>
#endif
#include "pcap.h"
#include "pcapdyn.h"
#include <QRegularExpression>

namespace {

bool hasRealIpv4Address(const pcap_if_t *d)
{
    for (pcap_addr_t *a = d->addresses; a; a = a->next) {
        if (a->addr && a->addr->sa_family == AF_INET) {
            const sockaddr_in *sin = reinterpret_cast<const sockaddr_in *>(a->addr);
            // s_addr is in network byte order; convert before inspecting octets.
            const uint32_t ip = ntohl(sin->sin_addr.s_addr);
            const uint32_t prefix = ip >> 16;
            if (ip != 0 && prefix != 0xA9FEu) // exclude 0.0.0.0 and 169.254.0.0/16
                return true;
        }
    }
    return false;
}

QString deviceSettingsKey(CaptureBackend backend)
{
    switch (backend) {
    case CaptureBackend::Pktmon:
        return QStringLiteral("lastDeviceDescription_pktmon");
    case CaptureBackend::WinDivert:
        return QStringLiteral("lastDeviceDescription_windivert");
    case CaptureBackend::Npcap:
    default:
        return QStringLiteral("lastDeviceDescription");
    }
}

QString deviceText(const QString &description)
{
    const QString suffix = QStringLiteral("（回环）");
    if (description.endsWith(suffix))
        return description.chopped(suffix.size()) + QCoreApplication::translate("Sniff", "（回环）");
    return QCoreApplication::translate("Sniff", description.toUtf8().constData());
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , m_model(new PacketModel(this))
{
    setupUi();
    setupStyle();
    restoreGeometry(QSettings().value("windows/main").toByteArray());
    updateFilterPlaceholder();
    updateStats();
    loadDevices();
    updateActionState();
    updateFilterUi();
}

MainWindow::~MainWindow()
{
    delete m_securityWindow.data();
    delete m_rcaWindow.data();
    delete m_panorama.data();
    delete m_archiveWindow.data();
    if (m_worker) {
        m_worker->requestStop();
        m_worker->wait(15000);
    }
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (m_worker) {
        m_closing = true;
        m_worker->requestStop();
        m_worker->wait(15000);
    }
    QSettings().setValue("windows/main",saveGeometry());
    if (m_securityWindow) m_securityWindow->close();
    if (m_rcaWindow) m_rcaWindow->close();
    if (m_panorama) m_panorama->close();
    if (m_archiveWindow) m_archiveWindow->close();
    event->accept();
}

void MainWindow::showEvent(QShowEvent *event)
{
    QMainWindow::showEvent(event);
#ifdef Q_OS_WIN
    if (HWND hwnd = reinterpret_cast<HWND>(winId())) {
        const BOOL dark = TRUE;
        DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark)); // DWMWA_USE_IMMERSIVE_DARK_MODE
        const COLORREF caption = RGB(0x0c, 0x12, 0x1c);
        const COLORREF text = RGB(0xe6, 0xe8, 0xec);
        const COLORREF border = RGB(0x2c, 0x2f, 0x33);
        DwmSetWindowAttribute(hwnd, 35, &caption, sizeof(caption)); // DWMWA_CAPTION_COLOR
        DwmSetWindowAttribute(hwnd, 36, &text, sizeof(text));       // DWMWA_TEXT_COLOR
        DwmSetWindowAttribute(hwnd, 34, &border, sizeof(border));   // DWMWA_BORDER_COLOR
    }
#endif
}

void MainWindow::setupUi()
{

    resize(1380, 860);
    setMinimumSize(860, 600);

    auto *central = new QWidget(this);
    setCentralWidget(central);
    auto *root = new QVBoxLayout(central);
    root->setContentsMargins(14, 12, 14, 8);
    root->setSpacing(10);

    // ---- top control bar ----
    auto *bar = new QWidget(central);
    bar->setObjectName("captureBar");
    auto *controls = new QVBoxLayout(bar);
    controls->setContentsMargins(13, 10, 13, 10);
    controls->setSpacing(9);
    auto *barLay = new QHBoxLayout;
    controls->addLayout(barLay);
    barLay->setContentsMargins(0, 0, 0, 0);
    barLay->setSpacing(8);

    auto *backendLabel = new QLabel(bar);
    m_backendCombo = new QComboBox(bar);
    m_backendCombo->addItem("Npcap", int(CaptureBackend::Npcap));
#ifdef Q_OS_WIN
    m_backendCombo->addItem("pktmon", int(CaptureBackend::Pktmon));
    m_backendCombo->addItem("WinDivert", int(CaptureBackend::WinDivert));
#endif
    m_backendCombo->setMinimumWidth(96);

    {
        QSettings settings(QStringLiteral("sniff_qt6"), QStringLiteral("sniff_qt6"));
        const int saved = settings.value(QStringLiteral("captureBackend"),
                                         int(CaptureBackend::Npcap)).toInt();
        const int idx = m_backendCombo->findData(saved);
        if (idx >= 0)
            m_backendCombo->setCurrentIndex(idx);
    }

    auto *devLabel = new QLabel(bar);
    m_deviceCombo = new QComboBox(bar);
    m_deviceCombo->setMinimumWidth(230);
    m_deviceCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_deviceCombo->setMinimumContentsLength(24);

    m_refreshBtn = new QPushButton(bar);

    auto *filterLabel = new QLabel(bar);
    m_filterEdit = new QLineEdit(bar);
    m_filterEdit->setPlaceholderText(QCoreApplication::translate("Sniff", "中文 / English / BPF: 抓 ONVIF, capture video, tcp port 554"));
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setToolTip(QCoreApplication::translate("Sniff", "例如抓 GB28181、只看 H.264。按回车开始，“只看”保留候选流量。"));

    m_startBtn = new QPushButton(bar);
    m_startBtn->setObjectName("startBtn");
    m_stopBtn = new QPushButton(bar);
    m_stopBtn->setObjectName("stopBtn");
    m_saveBtn = new QPushButton(bar);

    m_openBtn = new QPushButton(bar);

    m_mediaBtn = new QPushButton(bar);

    auto *brand = new QLabel(bar);
    brand->setObjectName("brand");
    auto *mark = new QLabel(bar);
    QPixmap pulse(64,64);
    pulse.fill(Qt::transparent);
    QPainter pen(&pulse);
    pen.setRenderHint(QPainter::Antialiasing);
    pen.setPen(QPen(QColor("#43e2c4"),5,Qt::SolidLine,Qt::RoundCap,Qt::RoundJoin));
    pen.drawPolyline(QPolygonF{{4,33},{15,33},{22,13},{33,52},{43,22},{49,33},{60,33}});
    pen.end();
    pulse.setDevicePixelRatio(2);
    mark->setPixmap(pulse);
    barLay->addWidget(mark);
    barLay->addWidget(brand);
    barLay->addSpacing(18);
    for (auto *label : {backendLabel, devLabel, filterLabel})
        label->setObjectName("muted");
    barLay->addWidget(backendLabel);
    barLay->addWidget(m_backendCombo);
    barLay->addWidget(devLabel);
    barLay->addWidget(m_deviceCombo,1);
    barLay->addWidget(m_refreshBtn);
    barLay->addSpacing(10);
    barLay->addWidget(m_openBtn);
    barLay->addWidget(m_saveBtn);
    barLay->addWidget(m_mediaBtn);
    auto *securityButton = new QPushButton(bar);
    connect(securityButton, &QPushButton::clicked, this, [this] {
        if (m_securityWindow) return WorkspaceWindow::focusWindow(m_securityWindow);
        m_securityWindow = security::showWindow(this, m_model->records(), [this](security::Selection choice) {
            WorkspaceWindow::focusWindow(this);
            if (choice.ip.isEmpty()) return;
            nl::Plan plan;
            plan.endpoint = choice.ip;
            plan.summary = "IP · " + choice.ip;
            m_model->showCategory(PacketModel::FilterAll, plan);
            updateFilterUi();
            if (choice.row >= 0) {
                const int visible = m_model->visibleRow(choice.row);
                if (visible >= 0) {
                    const auto index = m_model->index(visible, 0);
                    m_table->setCurrentIndex(index);
                    m_table->scrollTo(index, QAbstractItemView::PositionAtCenter);
                }
            }
        });
    });
    auto *query = new QHBoxLayout;
    query->setSpacing(8);
    query->addWidget(filterLabel);
    query->addWidget(m_filterEdit,1);
    query->addWidget(m_startBtn);
    query->addWidget(m_stopBtn);
    m_archiveBtn = new QPushButton(bar);
    query->addWidget(m_archiveBtn);
    query->addWidget(securityButton);
    auto *rcaButton = new QPushButton("RCA", bar);
    query->addWidget(rcaButton);
    connect(rcaButton, &QPushButton::clicked, this, [this] {
        if (m_rcaWindow) return WorkspaceWindow::focusWindow(m_rcaWindow);
        m_rcaWindow = rca::showWindow(m_model->records(), [this](int row){ locatePacket(row); });
    });
    auto *panoramaButton = new QPushButton("3D", bar);
    panoramaButton->setObjectName("panoramaButton");
    query->addWidget(panoramaButton);
    connect(panoramaButton, &QPushButton::clicked, this, [this] {
        showPanorama();
    });
    connect(m_archiveBtn, &QPushButton::clicked, this, [this] {
        if (m_archiveWindow) {
            syncArchiveDevice();
            return WorkspaceWindow::focusWindow(m_archiveWindow);
        }
        m_archiveWindow = forensic::showWindow(this, {}, {}, [this](forensic::Selection choice) {
            WorkspaceWindow::focusWindow(this);
            if (m_worker) {
                statusBar()->showMessage(QCoreApplication::translate("Sniff","请先停止抓包再回看取证文件"),5000);
                return;
            }
            if (choice.path.isEmpty() || !openCapture(choice.path)) return;
            const auto &flow = choice.flow;
            PacketRecord packet;
            packet.srcIp = flow.a;
            packet.dstIp = flow.b;
            packet.srcPort = flow.pa;
            packet.dstPort = flow.pb;
            packet.transport = flow.proto;
            if (flow.proto == "TCP" || flow.proto == "UDP") {
                m_model->setSessionFilter(PacketModel::sessionKey(packet), PacketModel::sessionLabel(packet));
                updateFilterUi();
            }
        });
        syncArchiveDevice();
    });
    connect(m_deviceCombo,&QComboBox::currentIndexChanged,this,&MainWindow::syncArchiveDevice);
    controls->addLayout(query);
    root->addWidget(bar);

    // ---- noise exclusion checkboxes (compose into the BPF pre-filter) ----
    m_noiseBar = new QWidget(central);
    m_noiseBar->setObjectName("noiseBar");
    auto *noiseLay = new QHBoxLayout(m_noiseBar);
    noiseLay->setContentsMargins(0, 2, 0, 2);
    noiseLay->setSpacing(16);
    auto *noiseLabel = new QLabel(m_noiseBar);

    noiseLay->addWidget(noiseLabel);
    const QStringList noiseTitles = {
        QStringLiteral("SSDP/UPnP (1900)"),
        QStringLiteral("mDNS (5353)"),
        QStringLiteral("DHCP (67/68)"),
        QStringLiteral("ARP"),
    };
    for (const QString &t : noiseTitles) {
        auto *cb = new QCheckBox(t, m_noiseBar);
        noiseLay->addWidget(cb);
        m_noiseChecks.append(cb);
    }
    noiseLay->addStretch(1);
    auto *language = new QComboBox(bar);
    language->setObjectName("uiLanguage");
    language->addItem("简体中文", "zh_CN");
    language->addItem("English", "en");
    auto *english = new QTranslator(this);
    const bool available = english->load(":/i18n/sniff_en.qm");
    language->setEnabled(available);
    QSettings prefs("sniff_qt6", "sniff_qt6");
    if (available && prefs.value("uiLanguage") == "en") {
        language->setCurrentIndex(1);
        qApp->installTranslator(english);
    }
    barLay->addWidget(language);
    connect(language, &QComboBox::currentIndexChanged, this, [english, language](int index) {
        if (index == 1)
            qApp->installTranslator(english);
        else
            qApp->removeTranslator(english);
        QSettings("sniff_qt6", "sniff_qt6").setValue("uiLanguage", language->currentData());
    });
    noiseLabel->setObjectName("muted");
    controls->addWidget(m_noiseBar);

    auto *mainSplit = new QSplitter(Qt::Horizontal, central);
    mainSplit->setHandleWidth(10);
    mainSplit->setChildrenCollapsible(false);
    auto panel = [language](const char *title, QSplitter *split) {
        auto *frame = new QFrame(split);
        frame->setObjectName("panel");
        auto *layout = new QVBoxLayout(frame);
        layout->setSpacing(0);
        layout->setContentsMargins(1,1,1,2);
        auto *head = new QHBoxLayout;
        head->setContentsMargins(12,6,10,6);
        auto *label = new QLabel(frame);
        auto refresh = [label, title]() { label->setText(QCoreApplication::translate("Sniff", title)); };
        refresh();
        connect(language, &QComboBox::currentIndexChanged, label, refresh);
        label->setObjectName("heading");
        label->setMinimumHeight(28);
        head->addWidget(label);
        layout->addLayout(head);
        return layout;
    };
    auto *packets = panel(QT_TRANSLATE_NOOP("Sniff", "数据包"),mainSplit);
    auto *viewBar = static_cast<QHBoxLayout *>(packets->itemAt(0)->layout());
    viewBar->addSpacing(12);
    m_statusCount = new QLabel(central);
    m_statusCount->setStyleSheet("color:#69deca;");
    m_statusFilter = new QLabel(central);
    m_statusFilter->setTextFormat(Qt::PlainText);
    m_statusFilter->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_showAll = new QPushButton(central);
    m_showAll->setObjectName("showAll");

    connect(m_showAll, &QPushButton::clicked, this, [this] { applyFilter(PacketModel::FilterAll); });
    viewBar->addWidget(m_statusCount);
    viewBar->addSpacing(12);
    viewBar->addWidget(m_statusFilter, 1);
    viewBar->addWidget(m_showAll);

    // ---- main area: packet table | detail tree + hex ----
    m_table = new QTableView;
    packets->addWidget(m_table,1);
    m_table->setModel(m_model);
    auto *emptyLayout = new QVBoxLayout(m_table->viewport());
    emptyLayout->setContentsMargins(0,0,0,0);
    m_emptyHint = new QLabel(m_table->viewport());
    m_emptyHint->setAlignment(Qt::AlignCenter);
    m_emptyHint->setAttribute(Qt::WA_TransparentForMouseEvents);
    m_emptyHint->setObjectName("emptyHint");
    emptyLayout->addWidget(m_emptyHint);
    connect(m_model, &QAbstractItemModel::modelReset, this, &MainWindow::updateEmptyHint);
    connect(m_model, &QAbstractItemModel::rowsInserted, this, [this] { m_emptyHint->hide(); });
    updateEmptyHint();
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setAlternatingRowColors(true);
    m_table->setShowGrid(false);
    m_table->setWordWrap(false);
    m_table->setFocusPolicy(Qt::StrongFocus);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->verticalHeader()->setVisible(false);
    m_table->verticalHeader()->setDefaultSectionSize(27);
    auto *header = m_table->horizontalHeader();
    header->setSectionsMovable(true);
    header->moveSection(header->visualIndex(PacketModel::ColSrcMac), PacketModel::ColCount-1);
    header->moveSection(header->visualIndex(PacketModel::ColDstMac), PacketModel::ColCount-1);
    header->moveSection(header->visualIndex(PacketModel::ColDirection), 6);
    m_table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_table->horizontalHeader()->setHighlightSections(false);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_table->setColumnWidth(PacketModel::ColNo, 66);
    m_table->setColumnWidth(PacketModel::ColTime, 100);
    m_table->setColumnWidth(PacketModel::ColLen, 52);
    m_table->setColumnWidth(PacketModel::ColSrcMac, 154);
    m_table->setColumnWidth(PacketModel::ColDstMac, 154);
    m_table->setColumnWidth(PacketModel::ColProto, 90);
    m_table->setColumnWidth(PacketModel::ColSrcIp, 130);
    m_table->setColumnWidth(PacketModel::ColDstIp, 130);
    m_table->setColumnWidth(PacketModel::ColProcess, 140);
    m_table->setColumnWidth(PacketModel::ColPid, 76);
    m_table->setColumnWidth(PacketModel::ColDirection, 96);

    auto *rightSplit = new QSplitter(Qt::Vertical, mainSplit);
    rightSplit->setChildrenCollapsible(false);

    rightSplit->setHandleWidth(10);
    auto *details = panel(QT_TRANSLATE_NOOP("Sniff", "协议详情"),rightSplit);
    m_detailTree = new QTreeWidget;
    details->addWidget(m_detailTree,1);
    m_detailTree->setHeaderHidden(true);
    m_detailTree->setRootIsDecorated(true);
    m_detailTree->setAlternatingRowColors(false);
    m_detailTree->setIndentation(18);
    m_detailTree->setUniformRowHeights(true);

    auto *hex = panel(QT_TRANSLATE_NOOP("Sniff", "原始报文"),rightSplit);
    auto *hexHint = new QLabel("HEX  /  ASCII");
    hexHint->setObjectName("muted");
    static_cast<QHBoxLayout *>(hex->itemAt(0)->layout())->addWidget(hexHint,0,Qt::AlignRight);
    m_hexView = new QPlainTextEdit;
    m_hexView->setObjectName("hex");
    hex->addWidget(m_hexView,1);
    m_hexView->setReadOnly(true);
    m_hexView->setLineWrapMode(QPlainTextEdit::NoWrap);
    m_hexView->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));

    rightSplit->setStretchFactor(0, 3);
    rightSplit->setStretchFactor(1, 2);
    rightSplit->setSizes({360, 300});

    mainSplit->setStretchFactor(0, 1);
    mainSplit->setStretchFactor(1, 1);
    mainSplit->setSizes({845, 485});
    root->addWidget(mainSplit, 1);

    // ---- statistics cards (two compact rows) ----
    auto *statWidget = new QWidget(central);
    auto *statLay = new QGridLayout(statWidget);
    statLay->setContentsMargins(0, 0, 0, 0);
    statLay->setHorizontalSpacing(6);
    statLay->setVerticalSpacing(6);
    const int kStatCols = 10;
    int statCount = 0;

    auto makeCard = [&](const char *title, PacketModel::Filter filter) -> QLabel * {
        auto *card = new QFrame(statWidget);
        card->setObjectName("statCard");
        card->setCursor(Qt::PointingHandCursor);
        card->installEventFilter(this);
        m_filterCards[int(filter)] = card;
        auto *lay = new QVBoxLayout(card);
        lay->setContentsMargins(9, 5, 9, 5);
        lay->setSpacing(1);
        auto *t = new QLabel(card);
        auto refresh = [card, t, title, filter]() {
            t->setText(QCoreApplication::translate("Sniff", title));
            card->setToolTip(filter == PacketModel::FilterAll
                ? QCoreApplication::translate("Sniff", "显示全部已抓到的数据包，清除列表筛选")
                : QCoreApplication::translate("Sniff", "点击查看全部 %1 包并清除其他列表筛选，再点恢复全部。右键排除或取消排除。").arg(t->text()));
        };
        refresh();
        connect(language, &QComboBox::currentIndexChanged, card, refresh);
        t->setObjectName("statTitle");
        t->setAttribute(Qt::WA_TransparentForMouseEvents);
        auto *v = new QLabel("0", card);
        v->setObjectName("statValue");
        v->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        v->setAttribute(Qt::WA_TransparentForMouseEvents);
        auto *row = new QHBoxLayout;
        row->setSpacing(6);
        auto *dot = new QLabel(card);
        dot->setFixedSize(7,7);
        const auto hue = filter==PacketModel::FilterAll ? QColor("#42dfc3") : PacketModel::protoFgColor(title);
        dot->setStyleSheet(QString("background:%1;border-radius:3px;").arg(hue.name()));
        dot->setAttribute(Qt::WA_TransparentForMouseEvents);
        row->addWidget(dot);
        row->addWidget(t,1);
        lay->addLayout(row);
        lay->addWidget(v);
        statLay->addWidget(card, statCount / kStatCols, statCount % kStatCols);
        ++statCount;
        return v;
    };
    m_filterCards.resize(int(PacketModel::FilterCount));
    m_lblSum = makeCard(QT_TRANSLATE_NOOP("Sniff", "总计"), PacketModel::FilterAll);
    m_lblTcp = makeCard("TCP", PacketModel::FilterTcp);
    m_lblUdp = makeCard("UDP", PacketModel::FilterUdp);
    m_lblHttp = makeCard("HTTP", PacketModel::FilterHttp);
    m_lblHttps = makeCard("HTTPS", PacketModel::FilterHttps);
    m_lblRtp = makeCard("RTP", PacketModel::FilterRtp);
    m_lblRtcp = makeCard("RTCP", PacketModel::FilterRtcp);
    m_lblRtsp = makeCard("RTSP", PacketModel::FilterRtsp);
    m_lblSip = makeCard("SIP", PacketModel::FilterSip);
    m_lblOnvif = makeCard("ONVIF", PacketModel::FilterOnvif);
    m_lblDlna = makeCard("DLNA", PacketModel::FilterDlna);
    m_lblSoap = makeCard("SOAP", PacketModel::FilterSoap);
    m_lblMiracast = makeCard("Miracast", PacketModel::FilterMiracast);
    m_lblSnmp = makeCard("SNMP", PacketModel::FilterSnmp);
    m_lblIcmp = makeCard("ICMP", PacketModel::FilterIcmp);
    m_lblIcmp6 = makeCard("ICMPv6", PacketModel::FilterIcmp6);
    m_lblArp = makeCard("ARP", PacketModel::FilterArp);
    m_lblIpv4 = makeCard("IPv4", PacketModel::FilterIpv4);
    m_lblIpv6 = makeCard("IPv6", PacketModel::FilterIpv6);
    m_lblOther = makeCard(QT_TRANSLATE_NOOP("Sniff", "其他"), PacketModel::FilterOther);
    for (int c = 0; c < kStatCols; ++c)
        statLay->setColumnStretch(c, 1);
    root->addWidget(statWidget);

    auto *aiPanel = new QFrame(central);
    aiPanel->setObjectName("panel");
    auto *aiLayout = new QVBoxLayout(aiPanel);
    auto *aiHead = new QLabel(aiPanel);
    aiHead->setObjectName("heading");
    aiLayout->addWidget(aiHead);
    m_aiView = new QPlainTextEdit(aiPanel);
    m_aiView->setReadOnly(true);
    m_aiView->setMaximumHeight(150);
    aiLayout->addWidget(m_aiView);
    auto *aiRow = new QHBoxLayout;
    m_aiPrompt = new QLineEdit(aiPanel);
    m_aiButton = new QPushButton(aiPanel);
    m_aiModel = new QComboBox(aiPanel);
    m_aiModel->setEditable(true);
    m_aiModel->addItems({"qwen3.5:4b","qwen3:8b","qwen3:4b"});
    m_aiView->setMaximumBlockCount(500);
    m_aiPrompt->setObjectName("aiPrompt");
    m_aiView->setObjectName("aiAnswer");
    aiRow->addWidget(m_aiModel);
    aiRow->addWidget(m_aiPrompt, 1);
    aiRow->addWidget(m_aiButton);
    aiLayout->addLayout(aiRow);
    root->addWidget(aiPanel);
    auto *aiVisible = new QCheckBox(this);
    aiVisible->setObjectName("aiAssistantVisible");
    aiVisible->setChecked(prefs.value("aiAssistantVisible", true).toBool());
    aiPanel->setHidden(!aiVisible->isChecked());
    connect(aiVisible, &QCheckBox::toggled, aiPanel, [aiPanel](bool visible) {
        aiPanel->setVisible(visible);
        QSettings("sniff_qt6", "sniff_qt6").setValue("aiAssistantVisible", visible);
    });
    connect(m_aiButton, &QPushButton::clicked, this, &MainWindow::onAiAnalyze);
    connect(m_aiPrompt, &QLineEdit::returnPressed, this, &MainWindow::onAiAnalyze);
    m_aiNetwork = new QNetworkAccessManager(this);
    m_aiNetwork->setProxy(QNetworkProxy::NoProxy);

    // ---- status bar ----
    m_statusState = new QLabel(QCoreApplication::translate("Sniff", "就绪"), this);
    m_statusState->setTextFormat(Qt::PlainText);
    m_statusFile = new QLabel("", this);
    m_statusFile->setTextInteractionFlags(Qt::TextSelectableByMouse);
    statusBar()->addWidget(m_statusState);
    statusBar()->addWidget(m_statusFile, 1);
    statusBar()->addPermanentWidget(aiVisible);

    auto refreshText = [this, backendLabel, devLabel, filterLabel, brand, noiseLabel, securityButton, aiHead, aiVisible, rcaButton, panoramaButton]() {
        panoramaButton->setToolTip(QCoreApplication::translate("Panorama", "网络全景"));
        rcaButton->setToolTip(QCoreApplication::translate("RCA", "RCA · 根因分析"));
        aiVisible->setText(QCoreApplication::translate("Assistant", "AI 助手"));
        aiHead->setText(QCoreApplication::translate("Assistant", "AI 助手 · 本机 Ollama   |   界面命令可离线使用"));
        m_aiView->setPlaceholderText(QCoreApplication::translate("Assistant", "当前状态  ·  协议统计  ·  打开文件  ·  只看 RTP  ·  显示全部  ·  打开媒体流  ·  开始抓包  ·  停止抓包"));
        m_aiPrompt->setPlaceholderText(QCoreApplication::translate("Assistant", "开始抓 UDP 包 · 只看 UDP · 停止抓包 · 或提问"));
        m_aiModel->setToolTip(QCoreApplication::translate("Assistant", "可输入本机已安装的模型名称"));
        m_aiButton->setText(m_aiReply ? QCoreApplication::translate("Sniff", "取消")
                                      : QCoreApplication::translate("Sniff", "发送", "AI action"));
        securityButton->setText(QCoreApplication::translate("Sniff", "安全中心"));
        m_archiveBtn->setText(QCoreApplication::translate("Sniff", "流量取证"));
        setWindowTitle(QCoreApplication::translate("Sniff", "网络嗅探器  %1").arg(QCoreApplication::applicationVersion()));
        backendLabel->setText(QCoreApplication::translate("Sniff", "抓取方式"));
        m_backendCombo->setToolTip(QCoreApplication::translate("Sniff", "选择抓取后端：Npcap 使用 pcap 驱动（回环请选回环适配器）；pktmon 使用 Windows 自带 Packet Monitor 实时流（需管理员，不含 127.0.0.1 回环）；WinDivert 使用 WinDivert 驱动（需管理员，支持回环）"));
        devLabel->setText(QCoreApplication::translate("Sniff", "网卡"));
        m_refreshBtn->setText(QCoreApplication::translate("Sniff", "刷新"));
        m_refreshBtn->setToolTip(QCoreApplication::translate("Sniff", "重新枚举网卡"));
        filterLabel->setText(QCoreApplication::translate("Sniff", "过滤规则"));
        m_startBtn->setText(QCoreApplication::translate("Sniff", "开始抓包"));
        m_stopBtn->setText(QCoreApplication::translate("Sniff", "停止"));
        m_saveBtn->setText(QCoreApplication::translate("Sniff", "保存"));
        m_saveBtn->setToolTip(QCoreApplication::translate("Sniff", "将本次抓包文件另存为 .pcap"));
        m_openBtn->setText(QCoreApplication::translate("Sniff", "打开"));
        m_openBtn->setToolTip(QCoreApplication::translate("Sniff", "读取 .pcap / .pcapng / .cap 抓包文件"));
        m_mediaBtn->setText(QCoreApplication::translate("Sniff", "媒体流"));
        m_mediaBtn->setToolTip(QCoreApplication::translate("Sniff", "识别 RTP 媒体流，播放或导出 PS / H.264 / H.265 / AAC"));
        brand->setText(QCoreApplication::translate("Sniff", "网络嗅探器"));
        noiseLabel->setText(QCoreApplication::translate("Sniff", "采集排除"));
        noiseLabel->setToolTip(QCoreApplication::translate("Sniff", "勾选后自动拼入 BPF 预过滤（内核级丢弃，点击“开始抓包”时生效），过滤规则框仍可手动编辑"));
        m_showAll->setText(QCoreApplication::translate("Sniff", "显示全部"));
        m_showAll->setToolTip(QCoreApplication::translate("Sniff", "清除列表筛选，显示所有已抓到的包。不会改变抓包条件或保存文件。"));
        m_hexView->setPlaceholderText(QCoreApplication::translate("Sniff", "选择左侧数据包以查看十六进制内容"));
    };
    refreshText();
    connect(language, &QComboBox::currentIndexChanged, this, [this, refreshText]() {
        refreshText();
        updateFilterPlaceholder();
        updateEmptyHint();
        updateFilterUi();
        if (m_table->currentIndex().isValid()) showRecord(m_table->currentIndex().row());
        m_model->headerDataChanged(Qt::Horizontal, 0, m_model->columnCount() - 1);
        if (m_model->rowCount() > 0)
            m_model->dataChanged(m_model->index(0, PacketModel::ColProcess),
                                 m_model->index(m_model->rowCount() - 1, PacketModel::ColDirection),
                                 {Qt::DisplayRole, Qt::ToolTipRole});
        m_deviceCombo->setItemText(0, currentBackend() == CaptureBackend::Npcap
            ? QCoreApplication::translate("Sniff", "请选择网卡…")
            : QCoreApplication::translate("Sniff", "请选择抓取范围…"));
        for (int i = 0; i < m_devices.size(); ++i)
            m_deviceCombo->setItemText(i + 1, deviceText(m_devices.at(i).description));
        if (!m_worker && !m_model->totalRowCount())
            m_statusState->setText(QCoreApplication::translate("Sniff", "就绪"));
    });

    connect(m_backendCombo, &QComboBox::currentIndexChanged,
            this, [this]() { onBackendChanged(); });
    connect(m_refreshBtn, &QPushButton::clicked, this, &MainWindow::onRefreshDevices);
    connect(m_deviceCombo, &QComboBox::currentIndexChanged,
            this, [this]() {
        const int idx = m_deviceCombo->currentIndex();
        if (idx > 0 && idx - 1 < m_devices.size()) {
            m_lastDeviceDescription = m_devices.at(idx - 1).description;
            QSettings(QStringLiteral("sniff_qt6"),
                     QStringLiteral("sniff_qt6"))
                .setValue(deviceSettingsKey(currentBackend()),
                          m_lastDeviceDescription);
        }
    });
    connect(m_startBtn, &QPushButton::clicked, this, &MainWindow::onStart);
    connect(m_stopBtn, &QPushButton::clicked, this, &MainWindow::onStop);
    connect(m_saveBtn, &QPushButton::clicked, this, &MainWindow::onSave);
    connect(m_openBtn, &QPushButton::clicked, this, &MainWindow::onOpen);
    connect(m_mediaBtn, &QPushButton::clicked, this, &MainWindow::onMediaStreams);
    connect(m_filterEdit, &QLineEdit::returnPressed, this, [this]() {
        if (m_startBtn->isEnabled())
            onStart();
    });
    connect(m_table->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, &MainWindow::onCurrentRowChanged);
    connect(m_table, &QTableView::customContextMenuRequested,
            this, &MainWindow::onTableContextMenu);
}

void MainWindow::onAiAnalyze()
{
    if (m_aiReply) {
        m_aiReply->abort();
        return;
    }
    const QString prompt = m_aiPrompt->text().trimmed();
    if (prompt.isEmpty()) return;
    m_aiPrompt->clear();
    m_aiView->appendPlainText(QCoreApplication::translate("Assistant", "\n你 · ") + prompt);
    auto report = [this](const QString &s) { m_aiView->appendPlainText("sniff · " + s); };
    const auto cmd = assistant::parse(prompt);
    using assistant::Action;
    if (cmd.action == Action::Unsupported)
        return report(QCoreApplication::translate("Assistant", "不支持该抓包协议，未启动采集。"));
    if (cmd.action == Action::Filter) {
        const QHash<QString, PacketModel::Filter> filters{
            {"ALL", PacketModel::FilterAll}, {"全部", PacketModel::FilterAll}, {"所有", PacketModel::FilterAll},
            {"TCP",PacketModel::FilterTcp},{"UDP",PacketModel::FilterUdp},{"RTP",PacketModel::FilterRtp},
            {"RTCP",PacketModel::FilterRtcp},{"RTSP",PacketModel::FilterRtsp},{"SIP",PacketModel::FilterSip},
            {"ONVIF",PacketModel::FilterOnvif},{"HTTP",PacketModel::FilterHttp},{"HTTPS",PacketModel::FilterHttps},
            {"ICMP",PacketModel::FilterIcmp},{"ARP",PacketModel::FilterArp},{"ICMPV6",PacketModel::FilterIcmp6},
            {"IPV4",PacketModel::FilterIpv4},{"IPV6",PacketModel::FilterIpv6},{"SOAP",PacketModel::FilterSoap},
            {"SNMP",PacketModel::FilterSnmp},{"DLNA",PacketModel::FilterDlna},{"MIRACAST",PacketModel::FilterMiracast},
            {"OTHER",PacketModel::FilterOther}};
        const QString key = cmd.value;
        if (!filters.contains(key)) return report(QCoreApplication::translate("Assistant", "不支持该协议，请选择统计卡片中的协议。"));
        applyFilter(filters.value(key));
        return report(QCoreApplication::translate("Assistant", "列表筛选 %1 · 可见 %2 / %3 包").arg(filters.value(key) == PacketModel::FilterAll ? QCoreApplication::translate("Assistant", "全部") : key).arg(m_model->rowCount()).arg(m_model->totalRowCount()));
    }
    if (cmd.action == Action::Open) {
        if (m_worker) return report(QCoreApplication::translate("Assistant", "请先停止抓包。"));
        report(QCoreApplication::translate("Assistant", "请选择抓包文件。"));
        onOpen();
        return;
    }
    if (cmd.action == Action::Media) {
        if (!m_model->totalRowCount()) return report(QCoreApplication::translate("Assistant", "当前没有数据包。"));
        report(QCoreApplication::translate("Assistant", "正在识别媒体流，双击目标流即可播放。"));
        onMediaStreams();
        return;
    }
    if (cmd.action == Action::Start) {
        if (m_worker) return report(QCoreApplication::translate("Assistant", "已有抓包任务，未改变过滤条件。"));
        if (!m_startBtn->isEnabled() || m_deviceCombo->currentIndex() <= 0)
            return report(QCoreApplication::translate("Assistant", "请先选择可用网卡。"));
        const QString previous = m_filterEdit->text();
        if (!cmd.value.isEmpty()) {
            const QString proto = cmd.value.toLower();
            const bool simple = proto=="tcp" || proto=="udp" || proto=="icmp" || proto=="arp";
            if (currentBackend()==CaptureBackend::WinDivert && (!simple || proto=="arp"))
                return report(QCoreApplication::translate("Assistant", "此协议请使用 Npcap 或 pktmon，未启动采集。"));
            const QString condition = simple ? proto : QCoreApplication::translate("Assistant", "抓 ") + cmd.value;
            if (!simple) {
                const auto plan = nl::compile(condition);
                if (!nl::isNaturalLanguage(condition) || !plan.error.isEmpty()
                    || (plan.bpf.trimmed().isEmpty() && plan.scope==RtspScope::None && !plan.hasView()))
                    return report(QCoreApplication::translate("Assistant", "无法生成该协议的抓包条件，未启动采集。"));
            }
            m_filterEdit->setText(condition);
        }
        report(QCoreApplication::translate("Assistant", "准备采集 · ") + m_deviceCombo->currentText() + " · " +
               (m_filterEdit->text().isEmpty() ? QCoreApplication::translate("Assistant", "沿用当前设置") : m_filterEdit->text()));
        onStart();
        if (!m_worker) {
            m_filterEdit->setText(previous);
            return report(QCoreApplication::translate("Assistant", "未启动 · ") + m_statusState->text());
        }
        m_assistantCapture = true;
        m_waitingForPacket = true;
        return report(QCoreApplication::translate("Assistant", "已提交启动请求，等待首批数据。"));
    }
    if (cmd.action == Action::Stop) {
        if (!m_worker) return report(QCoreApplication::translate("Assistant", "当前没有抓包任务。"));
        if (!m_stopBtn->isEnabled()) return report(QCoreApplication::translate("Assistant", "正在停止，请稍候。"));
        m_assistantCapture = true;
        m_waitingForPacket = false;
        onStop();
        return report(m_statusState->text());
    }
    QStringList counts;
    for (auto *card : m_filterCards) {
        if (!card) continue;
        auto *title = card->findChild<QLabel *>("statTitle");
        auto *value = card->findChild<QLabel *>("statValue");
        if (title && value) counts << title->text() + "=" + value->text();
    }
    const QString summary = QCoreApplication::translate("Assistant", "可见 %1 / %2 包 · %3\n%4")
        .arg(m_model->rowCount()).arg(m_model->totalRowCount())
        .arg(m_worker ? QCoreApplication::translate("Assistant", "抓包中") : QCoreApplication::translate("Assistant", "未抓包"), counts.join("  "));
    if (cmd.action == Action::State) {
        return report(QString("%1 · %2 · %3\n%4\n%5").arg(m_backendCombo->currentText(),
            m_deviceCombo->currentText(), QFileInfo(m_currentFile).fileName(), m_statusFilter->text(), summary));
    }
    const QString model = m_aiModel->currentText().trimmed();
    if (model.isEmpty() || model.contains("cloud", Qt::CaseInsensitive))
        return report(QCoreApplication::translate("Assistant", "请选择本地 Ollama 模型。"));
    const QString system = QCoreApplication::translate("Assistant", "你是 sniff 视频诊断助手。简洁回答。只根据提问时的统计快照判断，不能推断未提供的丢包率、会话或画面。你没有执行操作的权限，禁止声称操作成功。操作指令有：只看 RTP、显示全部、打开文件、打开媒体流、开始抓包、停止抓包、当前状态。\n") + summary;
    const QJsonArray messages{QJsonObject{{"role","system"},{"content",system}},
                              QJsonObject{{"role","user"},{"content",prompt}}};
    const QJsonObject body{{"model",model},{"messages",messages},{"stream",false},{"think",false}};
    QNetworkRequest request(QUrl("http://127.0.0.1:11434/api/chat"));
    request.setHeader(QNetworkRequest::ContentTypeHeader,"application/json");
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
    request.setTransferTimeout(90000);
    m_aiReply = m_aiNetwork->post(request,QJsonDocument(body).toJson(QJsonDocument::Compact));
    m_aiPrompt->setEnabled(false);
    m_aiModel->setEnabled(false);
    m_aiButton->setText(QCoreApplication::translate("Sniff", "取消"));
    connect(m_aiReply,&QNetworkReply::finished,this,&MainWindow::onAiReply);
}

void MainWindow::onAiReply()
{
    auto *reply = m_aiReply;
    m_aiReply = nullptr;
    reply->deleteLater();
    m_aiPrompt->setEnabled(true);
    m_aiModel->setEnabled(true);
    m_aiButton->setText(QCoreApplication::translate("Sniff", "发送", "AI action"));
    m_aiPrompt->setFocus();
    const auto data = QJsonDocument::fromJson(reply->readAll()).object();
    QString answer = data.value("message").toObject().value("content").toString().trimmed();
    if (reply->error()==QNetworkReply::OperationCanceledError)
        answer = QCoreApplication::translate("Assistant", "已取消请求。");
    else if (!data.value("error").toString().isEmpty())
        answer = "Ollama · " + data.value("error").toString().left(500);
    else if (reply->error()!=QNetworkReply::NoError)
        answer = QCoreApplication::translate("Assistant", "请检查本机 Ollama 服务和模型。 ") + reply->errorString();
    else if (answer.isEmpty())
        answer = QCoreApplication::translate("Assistant", "Ollama 没有返回有效回答。");
    m_aiView->appendPlainText("AI · " + answer);
}

void MainWindow::setupStyle()
{
    QFile theme(":/workspace.qss");
    if (qApp && theme.open(QIODevice::ReadOnly))
        qApp->setStyleSheet(QString::fromUtf8(theme.readAll()));
}

CaptureBackend MainWindow::currentBackend() const
{
    if (!m_backendCombo)
        return CaptureBackend::Npcap;
    return static_cast<CaptureBackend>(m_backendCombo->currentData().toInt());
}

void MainWindow::onBackendChanged()
{
    if (m_worker)
        return;
    QSettings(QStringLiteral("sniff_qt6"), QStringLiteral("sniff_qt6"))
        .setValue(QStringLiteral("captureBackend"), int(currentBackend()));
    updateFilterPlaceholder();
    loadDevices();
    m_statusState->setText(QCoreApplication::translate("Sniff", "抓取方式：%1")
                               .arg(m_backendCombo->currentText()));
}

void MainWindow::updateFilterPlaceholder()
{
    // BPF-style noise checkboxes only make sense for BPF backends.
    if (m_noiseBar)
        m_noiseBar->setVisible(currentBackend() != CaptureBackend::WinDivert);
    switch (currentBackend()) {
    case CaptureBackend::Pktmon:
        m_filterEdit->setPlaceholderText(
            QCoreApplication::translate("Sniff", "中文 / English / BPF: 抓视频, capture RTSP, tcp port 554"));
        m_filterEdit->setToolTip(QCoreApplication::translate("Sniff", "pktmon 实时抓取（Packet Monitor SDK），按 BPF 过滤；需要管理员权限，本机 127.0.0.1 回环请用 Npcap 或 WinDivert"));
        break;
    case CaptureBackend::WinDivert:
        m_filterEdit->setPlaceholderText(
            QCoreApplication::translate("Sniff", "WinDivert 语法，例如 tcp.DstPort == 554、udp、loopback；留空抓取全部"));
        m_filterEdit->setToolTip(QCoreApplication::translate("Sniff", "WinDivert 过滤语法与 BPF 不同；WinDivert 需要管理员权限"));
        break;
    case CaptureBackend::Npcap:
    default:
        m_filterEdit->setPlaceholderText(
            QCoreApplication::translate("Sniff", "中文 / English / BPF: 抓 ONVIF, capture video, tcp port 554"));
        m_filterEdit->setToolTip(QCoreApplication::translate("Sniff", "例如抓 GB28181、只看 H.264。按回车开始，“只看”保留候选流量。"));
        break;
    }
}

QString MainWindow::composeCaptureFilter(const QString &user) const
{
    if (currentBackend() == CaptureBackend::WinDivert)
        return user; // 排除勾选用的是 BPF 语法，对 WinDivert 不适用
    QStringList terms;
    if (m_noiseChecks.value(0) && m_noiseChecks.at(0)->isChecked())
        terms << QStringLiteral("udp port 1900");
    if (m_noiseChecks.value(1) && m_noiseChecks.at(1)->isChecked())
        terms << QStringLiteral("udp port 5353");
    if (m_noiseChecks.value(2) && m_noiseChecks.at(2)->isChecked())
        terms << QStringLiteral("udp port 67") << QStringLiteral("udp port 68");
    if (m_noiseChecks.value(3) && m_noiseChecks.at(3)->isChecked())
        terms << QStringLiteral("arp");
    if (terms.isEmpty())
        return user;
    const QString noise = terms.join(QStringLiteral(" or "));
    return user.isEmpty() ? QStringLiteral("not (%1)").arg(noise)
                          : QStringLiteral("(%1) and not (%2)").arg(user, noise);
}

void MainWindow::syncArchiveDevice()
{
    if (!m_archiveWindow) return;
    const int i = m_deviceCombo->currentIndex()-1;
    const bool valid = currentBackend() == CaptureBackend::Npcap && i >= 0 && i < m_devices.size();
    m_archiveWindow->updateDevice(valid ? m_devices.at(i).name : QString(),
                                  valid ? m_deviceCombo->currentText() : QString());
}

void MainWindow::loadDevices()
{
    m_devices.clear();
    m_deviceCombo->clear();
    const CaptureBackend backend = currentBackend();
    m_deviceCombo->addItem(backend == CaptureBackend::Npcap
                               ? QCoreApplication::translate("Sniff", "请选择网卡…")
                               : QCoreApplication::translate("Sniff", "请选择抓取范围…"));
    if (backend == CaptureBackend::Npcap) {
        QString pcapErr;
        if (!dynpcap::ensureLoaded(&pcapErr)) {
            m_devices.append({QString(), pcapErr});
            m_deviceCombo->addItem(pcapErr);
            return;
        }
    }

    if (backend == CaptureBackend::Pktmon) {
        m_devices.append({QStringLiteral("nics"), QT_TRANSLATE_NOOP("Sniff", "所有网卡 (nics)")});
        m_deviceCombo->addItem(deviceText(m_devices.last().description));
        m_devices.append({QStringLiteral("all"),
                          QT_TRANSLATE_NOOP("Sniff", "所有组件 (all，可能重复)")});
        m_deviceCombo->addItem(deviceText(m_devices.last().description));
    } else if (backend == CaptureBackend::WinDivert) {
        m_devices.append({QString(), QT_TRANSLATE_NOOP("Sniff", "全部流量（含回环）")});
        m_deviceCombo->addItem(deviceText(m_devices.last().description));
        m_devices.append({QStringLiteral("loopback"),
                          QT_TRANSLATE_NOOP("Sniff", "仅回环流量（127.0.0.1）")});
        m_deviceCombo->addItem(deviceText(m_devices.last().description));
        m_devices.append({QStringLiteral("ip"), QT_TRANSLATE_NOOP("Sniff", "仅 IPv4 流量")});
        m_deviceCombo->addItem(deviceText(m_devices.last().description));
        m_devices.append({QStringLiteral("ipv6"), QT_TRANSLATE_NOOP("Sniff", "仅 IPv6 流量")});
        m_deviceCombo->addItem(deviceText(m_devices.last().description));
    } else {
        char errbuf[PCAP_ERRBUF_SIZE] = {0};
        pcap_if_t *all = nullptr;
        if (pcap_findalldevs(&all, errbuf) == -1) {
            m_deviceCombo->addItem(QCoreApplication::translate("Sniff", "设备枚举失败：%1").arg(QString::fromLocal8Bit(errbuf)));
            return;
        }
        for (pcap_if_t *d = all; d; d = d->next) {
            // Npcap can expose several pseudo devices for the same physical
            // interface; keep only devices with a real (non link-local) IPv4
            // address, plus the loopback adapter.
            if (!hasRealIpv4Address(d) && !(d->flags & PCAP_IF_LOOPBACK))
                continue;
            QString name = QString::fromLocal8Bit(d->name ? d->name : "");
            QString desc = d->description ? QString::fromLocal8Bit(d->description) : name;
            if (d->flags & PCAP_IF_LOOPBACK)
                desc += QT_TRANSLATE_NOOP("Sniff", "（回环）");
            m_devices.append({name, desc});
            m_deviceCombo->addItem(deviceText(desc));
        }
        pcap_freealldevs(all);
    }

    const QString saved = QSettings(QStringLiteral("sniff_qt6"),
                                    QStringLiteral("sniff_qt6"))
                              .value(deviceSettingsKey(backend))
                              .toString();
    if (!saved.isEmpty()) {
        const int idx = m_deviceCombo->findText(deviceText(saved));
        if (idx >= 0)
            m_deviceCombo->setCurrentIndex(idx);
    }
    if (m_deviceCombo->currentIndex() <= 0 && backend != CaptureBackend::Npcap
        && m_deviceCombo->count() > 1) {
        m_deviceCombo->setCurrentIndex(1);
    }
}

void MainWindow::onRefreshDevices()
{
    if (m_worker)
        return;
    loadDevices();
    m_statusState->setText(QCoreApplication::translate("Sniff", "网卡列表已刷新"));
}

void MainWindow::updateStats()
{
    m_lblTcp->setText(QString::number(m_stats.n_tcp));
    m_lblUdp->setText(QString::number(m_stats.n_udp));
    m_lblHttp->setText(QString::number(m_stats.n_http));
    m_lblHttps->setText(QString::number(m_stats.n_https));
    m_lblRtp->setText(QString::number(m_stats.n_rtp));
    m_lblRtcp->setText(QString::number(m_stats.n_rtcp));
    m_lblRtsp->setText(QString::number(m_stats.n_rtsp));
    m_lblSip->setText(QString::number(m_stats.n_sip));
    m_lblOnvif->setText(QString::number(m_stats.n_onvif));
    m_lblDlna->setText(QString::number(m_stats.n_dlna));
    m_lblSoap->setText(QString::number(m_stats.n_soap));
    m_lblMiracast->setText(QString::number(m_stats.n_miracast));
    m_lblSnmp->setText(QString::number(m_stats.n_snmp));
    m_lblIcmp->setText(QString::number(m_stats.n_icmp));
    m_lblIcmp6->setText(QString::number(m_stats.n_icmp6));
    m_lblArp->setText(QString::number(m_stats.n_arp));
    m_lblIpv4->setText(QString::number(m_stats.n_ip));
    m_lblIpv6->setText(QString::number(m_stats.n_ip6));
    m_lblOther->setText(QString::number(m_stats.n_other));
    m_lblSum->setText(QString::number(m_stats.n_sum));
    for (auto *card : m_filterCards) {
        if (!card) continue;
        auto *value = card->findChild<QLabel *>("statValue");
        const bool empty = value->text() == "0";
        if (value->property("empty").toBool() != empty) {
            value->setProperty("empty",empty);
            value->style()->unpolish(value);
            value->style()->polish(value);
        }
    }
}

void MainWindow::updateEmptyHint()
{
    if (m_model->rowCount()) {
        m_emptyHint->hide();
        return;
    }
    if (m_model->totalRowCount())
        m_emptyHint->setText(QCoreApplication::translate("Sniff", "没有符合当前筛选的数据包<br>点击右上方“显示全部”恢复列表"));
    else if (m_worker)
        m_emptyHint->setText(QCoreApplication::translate("Sniff", "正在等待匹配的数据包…"));
    else
        m_emptyHint->setText(QCoreApplication::translate("Sniff", "<span style='font-size:17px;color:#d4e4f8;font-weight:600'>准备抓包</span><p>选择网卡后点击“开始抓包”，或打开已有的 PCAP 文件</p><span style='color:#64d7c4'>过滤规则可留空，也可以直接输入「抓 RTSP」</span>"));
    m_emptyHint->show();
}

void MainWindow::updateActionState()
{
    updateEmptyHint();
    const bool running = (m_worker != nullptr);
    m_startBtn->setEnabled(!running);
    m_stopBtn->setEnabled(running);
    m_refreshBtn->setEnabled(!running);
    if (m_backendCombo)
        m_backendCombo->setEnabled(!running);
    m_deviceCombo->setEnabled(!running);
    m_openBtn->setEnabled(!running);

    m_mediaBtn->setEnabled(!running && m_model->totalRowCount() > 0);
    const bool canSave = !running && !m_currentFile.isEmpty() && QFileInfo::exists(m_currentFile);
    m_saveBtn->setEnabled(canSave);
}

bool MainWindow::eventFilter(QObject *watched, QEvent *event)
{
    if (event->type() == QEvent::MouseButtonRelease) {
        auto *me = static_cast<QMouseEvent *>(event);
        for (int i = 0; i < m_filterCards.size(); ++i) {
            if (m_filterCards.at(i) != watched)
                continue;
            const PacketModel::Filter f = static_cast<PacketModel::Filter>(i);
            if (me->button() == Qt::LeftButton) {
                PacketModel::Filter target = f;
                if (f != PacketModel::FilterAll && m_model->filter() == f)
                    target = PacketModel::FilterAll;
                applyFilter(target);
            } else if (me->button() == Qt::RightButton && f != PacketModel::FilterAll) {
                // Right-click a card to exclude that protocol; click again (or
                // right-click 总计) to stop hiding it.
                if (m_model->excludeFilter() == f) {
                    m_model->clearExcludeFilter();
                } else {
                    if (m_model->filter() == f)
                        m_model->setFilter(PacketModel::FilterAll);
                    m_model->setExcludeFilter(f);
                }
                m_table->clearSelection();
                m_detailTree->clear();
                m_hexView->clear();
                updateFilterUi();
            }
            return true;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::applyFilter(PacketModel::Filter filter)
{
    m_model->showCategory(filter);
    m_table->scrollToTop();
    m_table->clearSelection();
    m_detailTree->clear();
    m_hexView->clear();
    updateFilterUi();
}

void MainWindow::updateFilterUi()
{
    const PacketModel::Filter active = m_model->filter();
    const PacketModel::Filter excluded = m_model->excludeFilter();
    const bool constrained = m_model->hasSessionFilter() || m_model->plan().hasView()
                          || excluded != PacketModel::FilterAll;
    m_showAll->setEnabled(constrained || active != PacketModel::FilterAll);
    for (int i = 0; i < m_filterCards.size(); ++i) {
        QFrame *card = m_filterCards.at(i);
        if (!card)
            continue;
        const bool on = (static_cast<PacketModel::Filter>(i) == active)
                     && (active != PacketModel::FilterAll || !constrained);
        const bool ex = (static_cast<PacketModel::Filter>(i) == excluded && excluded != PacketModel::FilterAll);
        if (card->property("active").toBool() != on) {
            card->setProperty("active", on);
            card->style()->unpolish(card);
            card->style()->polish(card);
            card->update();
        }
        if (card->property("exclude").toBool() != ex) {
            card->setProperty("exclude", ex);
            card->style()->unpolish(card);
            card->style()->polish(card);
            card->update();
        }
    }
    QStringList filterParts;
    if (m_model->plan().hasView() && !m_model->plan().summary.isEmpty())
        filterParts << detailtext::filterSummary(m_model->plan().summary);
    if (active != PacketModel::FilterAll)
        filterParts << QCoreApplication::translate("Sniff", "协议: %1").arg(PacketModel::filterLabel(active));
    if (excluded != PacketModel::FilterAll)
        filterParts << QCoreApplication::translate("Sniff", "排除: %1").arg(PacketModel::filterLabel(excluded));
    if (m_model->hasSessionFilter())
        filterParts << QCoreApplication::translate("Sniff", "会话: %1").arg(m_model->sessionFilterLabel());
    const QString hint = filterParts.isEmpty()
        ? QCoreApplication::translate("Sniff", "点击下方协议筛选，右键排除")
        : QCoreApplication::translate("Sniff", "正在筛选    %1").arg(filterParts.join("  ·  "));
    m_statusFilter->setText(hint);
    m_statusFilter->setToolTip(hint);
    m_statusFilter->setStyleSheet(filterParts.isEmpty() ? "color:#abb8ca;" : "color:#ffd08a;");
    updateCountLabel();
}

void MainWindow::locatePacket(int row)
{
    if (row < 0 || row >= m_model->totalRowCount()) return;
    if (m_model->visibleRow(row) < 0) {
        m_model->showCategory(PacketModel::FilterAll);
        updateFilterUi();
    }
    const auto index = m_model->index(m_model->visibleRow(row), 0);
    m_table->setCurrentIndex(index);
    m_table->scrollTo(index, QAbstractItemView::PositionAtCenter);
    WorkspaceWindow::focusWindow(this);
}

void MainWindow::showPanorama(const QString &ip)
{
    if (!m_panorama)
        m_panorama = panorama::showWindow(m_model->records(), [this](int row){ locatePacket(row); });
    else WorkspaceWindow::focusWindow(m_panorama);
    if (!ip.isEmpty()) m_panorama->focusIp(ip);
}

void MainWindow::onTableContextMenu(const QPoint &pos)
{
    const QModelIndex idx = m_table->indexAt(pos);
    const PacketRecord *rec = nullptr;
    if (idx.isValid()) {
        m_table->setCurrentIndex(idx);
        m_table->selectRow(idx.row());
        rec = m_model->recordAt(idx.row());
    }

    QMenu menu(this);
    if (rec) {
        const QString key = PacketModel::sessionKey(*rec);
        const QString label = PacketModel::sessionLabel(*rec);
        const bool streamable = (rec->transport == QLatin1String("TCP")
                                 || rec->transport == QLatin1String("UDP"));
        for (const auto &ip : {rec->srcIp, rec->dstIp}) {
            if (ip.isEmpty()) continue;
            auto *action = menu.addAction(QCoreApplication::translate("Panorama","在三维全景中定位 %1").arg(ip));
            connect(action, &QAction::triggered, this, [this, ip]{ showPanorama(ip); });
            if (rec->srcIp == rec->dstIp) break;
        }
        QAction *followAct = menu.addAction(QCoreApplication::translate("Sniff", "追踪流（整个会话）…"));
        followAct->setEnabled(streamable);
        if (streamable) {
            const PacketRecord clicked = *rec;
            connect(followAct, &QAction::triggered, this, [this, clicked]() {
                const follow::Stream stream = follow::buildStream(m_model->records(), clicked);
                if (stream.packetCount == 0) {
                    QMessageBox::information(this, QCoreApplication::translate("Sniff", "追踪流"),
                                             QCoreApplication::translate("Sniff", "该会话中没有可追踪的数据包。"));
                    return;
                }
                FollowStreamDialog dlg(stream, this);
                dlg.exec();
            });
        }
        QAction *viewAct = menu.addAction(QCoreApplication::translate("Sniff", "查看此会话全部数据包"));
        viewAct->setEnabled(!key.isEmpty());
        if (!key.isEmpty()) {
            connect(viewAct, &QAction::triggered, this, [this, key, label]() {
                m_model->setSessionFilter(key, label);
                m_table->clearSelection();
                m_detailTree->clear();
                m_hexView->clear();
                updateFilterUi();
            });
        }
        menu.addSeparator();
    }

    const bool hasSession = m_model->hasSessionFilter();
    if (hasSession) {
        QAction *clearSession = menu.addAction(QCoreApplication::translate("Sniff", "取消会话过滤"));
        connect(clearSession, &QAction::triggered, this, [this]() {
            m_model->clearSessionFilter();
            m_detailTree->clear();
            m_hexView->clear();
            updateFilterUi();
        });
    }
    if (m_model->filter() != PacketModel::FilterAll || hasSession || m_model->plan().hasView()
        || m_model->excludeFilter() != PacketModel::FilterAll) {
        QAction *showAll = menu.addAction(QCoreApplication::translate("Sniff", "恢复显示全部"));
        connect(showAll, &QAction::triggered, this, [this]() {
            applyFilter(PacketModel::FilterAll);
        });
    }

    if (!menu.isEmpty())
        menu.exec(m_table->viewport()->mapToGlobal(pos));
}

void MainWindow::updateCountLabel()
{
    const int total = m_model->totalRowCount();
    const int visible = m_model->rowCount();
    if (!visible && total)
        m_statusCount->setText(QCoreApplication::translate("Sniff", "当前筛选无匹配包  ·  共 %1 包").arg(total));
    else
        m_statusCount->setText(QCoreApplication::translate("Sniff", "可见 %1 / 共 %2 包").arg(visible).arg(total));
}

void MainWindow::onStart()
{
    if (m_worker)
        return;

    const QString input = m_filterEdit->text().trimmed();
    nl::Plan plan;
    plan.bpf = input;
    if (nl::isNaturalLanguage(input)) {
        if (currentBackend() == CaptureBackend::WinDivert) {
            m_statusState->setText(QCoreApplication::translate("Sniff", "自然语言过滤请选 Npcap 或 pktmon，WinDivert 请使用原生语法"));
            return;
        }
        plan = nl::compile(input);
        if (!plan.error.isEmpty()) {
            m_statusState->setText(plan.error);
            return;
        }
        if (plan.include.contains("dlna") || plan.selector.parent=="DLNA" || plan.selector.parent=="Cast"
            || plan.selector.parent=="UPnP" || plan.selector.parent=="SSDP" || input.contains("ssdp", Qt::CaseInsensitive))
            m_noiseChecks.first()->setChecked(false);
    }
    const QString captureFilter = composeCaptureFilter(plan.bpf);
    if (!plan.summary.isEmpty()) {
        QString error;
        if (!dynpcap::ensureLoaded(&error)) {
            m_statusState->setText(error);
            return;
        }
        auto *dead = pcap_open_dead(DLT_EN10MB, 65535);
        bpf_program prog{};
        if (!dead || pcap_compile(dead, &prog, captureFilter.toLocal8Bit().constData(), 1, 0xffffffffu) < 0) {
            m_statusState->setText(QCoreApplication::translate("Sniff", "过滤条件无法编译，请检查是否有相互冲突的条件"));
            if (dead) pcap_close(dead);
            return;
        }
        pcap_freecode(&prog);
        pcap_close(dead);
    }
    const int idx = m_deviceCombo->currentIndex();
    if (idx <= 0 || idx - 1 >= m_devices.size()) {
        QMessageBox::information(this, QCoreApplication::translate("Sniff", "提示"), QCoreApplication::translate("Sniff", "请先选择一个网卡接口。"));
        return;
    }

    const QString dataDir = QDir(QCoreApplication::applicationDirPath()).filePath("SavedData");
    QDir().mkpath(dataDir);
    const CaptureBackend backend = currentBackend();
    const QString fileName = QDateTime::currentDateTime().toString("yyyyMMdd HHmmss") + ".pcap";
    const QString outPath = QDir(dataDir).filePath(fileName);

    m_model->clear();
    if (m_rcaWindow) m_rcaWindow->resetCapture();
    if (m_panorama) m_panorama->resetCapture();
    if (m_securityWindow) m_securityWindow->resetCapture();
    m_model->setPlan(plan);
    m_stats = PktCount{};
    updateStats();
    updateFilterUi();
    m_detailTree->clear();
    m_hexView->clear();
    m_currentFile.clear();

    const DeviceItem &dev = m_devices.at(idx - 1);
    m_worker = new CaptureWorker(backend, dev.name, captureFilter, outPath, this);
    m_worker->setService(plan.scope, plan.displayOnly, plan.selector);
    connect(m_worker, &CaptureWorker::batchCaptured, this, &MainWindow::onCaptureBatch, Qt::QueuedConnection);
    connect(m_worker, &QThread::finished, this, &MainWindow::onWorkerFinished, Qt::QueuedConnection);
    m_worker->start();

    QString status = QCoreApplication::translate("Sniff", "正在抓包（%1）：%2")
                         .arg(m_backendCombo->currentText(), deviceText(dev.description));
    if (backend == CaptureBackend::Pktmon) {
        QString pcapErr;
        if (!dynpcap::ensureLoaded(&pcapErr))
            status += QCoreApplication::translate("Sniff", "（未安装 Npcap：无 BPF 过滤，不保存 pcap 文件）");
    }
    m_statusState->setText(status);
    updateCountLabel();
    m_statusFile->setText(QCoreApplication::translate("Sniff", "输出文件: ") + QDir::toNativeSeparators(outPath));
    updateActionState();
}

void MainWindow::onStop()
{
    if (!m_worker)
        return;
    m_stopBtn->setEnabled(false);
    m_statusState->setText(QCoreApplication::translate("Sniff", "正在停止抓包…"));
    m_worker->requestStop();
}

void MainWindow::onCaptureBatch(const QVector<PacketRecord> &batch, const PktCount &stats)
{
    if (!m_worker || m_closing)
        return;
    QScrollBar *sb = m_table->verticalScrollBar();
    const bool atBottom = (sb->value() >= sb->maximum() - 4);
    if (m_waitingForPacket && !batch.isEmpty()) {
        m_waitingForPacket = false;
        m_aiView->appendPlainText(QCoreApplication::translate("Assistant", "sniff · 正在采集，已收到首批数据。"));
    }
    m_stats = stats;
    m_model->appendBatch(batch);
    updateStats();
    updateCountLabel();
    if (atBottom)
        m_table->scrollToBottom();
}

void MainWindow::onWorkerFinished()
{
    CaptureWorker *w = m_worker;
    if (!w)
        return;
    w->wait();
    m_worker = nullptr;
    const QString err = w->errorText();
    const QString warn = w->warningText();
    const QString out = w->outputFile();
    const quint64 total = w->totalPackets();
    if (m_assistantCapture && !m_closing) {
        m_aiView->appendPlainText(err.isEmpty()
            ? QCoreApplication::translate("Assistant", "sniff · 采集已结束，共 %1 包。").arg(total)
            : QCoreApplication::translate("Assistant", "sniff · 采集失败 · ") + err);
    }
    m_assistantCapture = false;
    m_waitingForPacket = false;
    w->deleteLater();

    if (m_closing)
        return;

    if (!err.isEmpty()) {
        m_currentFile.clear();
        m_statusState->setText(QCoreApplication::translate("Sniff", "抓包失败"));
        m_statusFile->clear();
        updateActionState();
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "抓包失败"), err);
        return;
    }

    m_currentFile = out;
    m_statusState->setText(QCoreApplication::translate("Sniff", "已停止，共抓取 %1 个数据包").arg(total));
    if (!total && m_model->plan().scope != RtspScope::None)
        m_statusState->setText(QCoreApplication::translate("Sniff", "未匹配到 RTSP，请先启动抓包，再重新连接播放器以捕获 SETUP"));
    if (!warn.isEmpty()) m_statusState->setText(warn);
    m_statusFile->setText(QCoreApplication::translate("Sniff", "抓包文件: ") + QDir::toNativeSeparators(out));
    updateActionState();
}

void MainWindow::onSave()
{
    if (m_worker)
        return;
    if (m_currentFile.isEmpty() || !QFileInfo::exists(m_currentFile)) {
        QMessageBox::information(this, QCoreApplication::translate("Sniff", "提示"), QCoreApplication::translate("Sniff", "当前没有可保存的抓包文件。"));
        return;
    }
    const QFileInfo srcInfo(m_currentFile);
    const QString ext = srcInfo.suffix().isEmpty() ? QStringLiteral("pcap")
                                                   : srcInfo.suffix();
    const QString suggested = QDir(srcInfo.absolutePath()).filePath(srcInfo.completeBaseName() + "." + ext);
    QString dest = QFileDialog::getSaveFileName(this, QCoreApplication::translate("Sniff", "保存抓包文件"), suggested,
                                                QCoreApplication::translate("Sniff", "抓包文件 (*.pcap *.pcapng);;所有文件 (*)"));
    if (dest.isEmpty())
        return;
    if (QFileInfo(dest).suffix().isEmpty())
        dest += "." + ext;

    const QFileInfo dstInfo(dest);
    if (dstInfo.absoluteFilePath() == srcInfo.absoluteFilePath()) {
        m_statusState->setText(QCoreApplication::translate("Sniff", "保存路径与当前抓包文件相同，无需复制"));
        return;
    }
    if (QFileInfo::exists(dest))
        QFile::remove(dest);
    if (!QFile::copy(m_currentFile, dest)) {
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "保存失败"), QCoreApplication::translate("Sniff", "复制文件失败：\n") + dest);
        return;
    }
    m_statusState->setText(QCoreApplication::translate("Sniff", "已保存到: ") + QDir::toNativeSeparators(dest));
}

void MainWindow::onOpen()
{
    if (m_worker)
        return;

    const QString path = QFileDialog::getOpenFileName(this, QCoreApplication::translate("Sniff", "打开抓包文件"),
                                                      QCoreApplication::applicationDirPath(),
                                                      QCoreApplication::translate("Sniff", "抓包文件 (*.pcap *.pcapng *.cap);;所有文件 (*)"));
    if (path.isEmpty())
        return;

    openCapture(path);
}

bool MainWindow::openCapture(const QString &path)
{
    QVector<PacketRecord> records;
    PktCount stats;
    QString err;
    if (!loadPcapFile(path, records, stats, nullptr, &err)) {
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "打开失败"), QCoreApplication::translate("Sniff", "无法打开抓包文件：\n") + err);
        return false;
    }

    m_stats = stats;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    m_model->clear();
    if (m_rcaWindow) m_rcaWindow->resetCapture();
    if (m_panorama) m_panorama->resetCapture();
    if (m_securityWindow) m_securityWindow->resetCapture();
    m_detailTree->clear();
    m_hexView->clear();
    m_currentFile.clear();
    updateStats();
    updateActionState();
    updateFilterUi();

    const quint64 index = records.size();
    QVector<PacketRecord> batch;
    batch.reserve(500);
    for (PacketRecord &rec : records) {
        batch.append(std::move(rec));
        if (batch.size() >= 500) {
            m_model->appendBatch(batch);
            batch.clear();
            updateStats();
            QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
        }
    }
    if (!batch.isEmpty())
        m_model->appendBatch(batch);
    QApplication::restoreOverrideCursor();

    if (!err.isEmpty())
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "读取结束"), QCoreApplication::translate("Sniff", "读取文件时发生错误：\n") + err);

    updateStats();
    m_currentFile = path;
    m_statusState->setText(QCoreApplication::translate("Sniff", "已加载 %1 个数据包").arg(index));
    updateCountLabel();
    m_statusFile->setText(QCoreApplication::translate("Sniff", "抓包文件: ") + QDir::toNativeSeparators(path));
    updateActionState();
    return true;
}

void MainWindow::onMediaStreams()
{
    const QVector<media::StreamInfo> streams = media::analyze(m_model->records());
    if (streams.isEmpty()) {
        QMessageBox::information(this, QCoreApplication::translate("Sniff", "媒体流"), QCoreApplication::translate("Sniff", "当前抓包中没有检测到 RTP 媒体流。"));
        return;
    }

    QDialog dlg(this);
    dlg.setWindowTitle(QCoreApplication::translate("Sniff", "RTP 媒体流识别、播放与导出"));
    dlg.resize(1040, 440);
    auto *lay = new QVBoxLayout(&dlg);
    auto *hint = new QLabel(QCoreApplication::translate("Sniff", "自动识别 RTP 中的 PS / H.264 / H.265 / AAC；选中一条流点击“播放选中流”（或双击该行）即可播放。Windows 下 H.264/H.265 使用 DX11，Linux 下使用外部播放器。选中一行或多行后导出到目录（PS 导出 .ps，H.264/H.265 导出 Annex-B 裸流，AAC 导出 ADTS .aac）。"), &dlg);
    hint->setWordWrap(true);
    lay->addWidget(hint);

    auto *table = new QTableWidget(streams.size(), 9, &dlg);
    table->setHorizontalHeaderLabels({QCoreApplication::translate("Sniff", "传输"), QCoreApplication::translate("Sniff", "源地址"), QCoreApplication::translate("Sniff", "目的地址"), "SSRC", "PT",
                                      QCoreApplication::translate("Sniff", "识别编码"), QCoreApplication::translate("Sniff", "识别依据"), QCoreApplication::translate("Sniff", "包数"), QCoreApplication::translate("Sniff", "负载字节")});
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->setVisible(false);
    table->horizontalHeader()->setStretchLastSection(true);
    for (int i = 0; i < streams.size(); ++i) {
        const media::StreamInfo &s = streams.at(i);
        auto put = [&](int col, const QString &text) {
            auto *it = new QTableWidgetItem(text);
            it->setFlags(it->flags() & ~Qt::ItemIsEditable);
            table->setItem(i, col, it);
        };
        put(0, s.transport);
        put(1, QStringLiteral("%1:%2").arg(s.srcIp).arg(s.srcPort));
        put(2, QStringLiteral("%1:%2").arg(s.dstIp).arg(s.dstPort));
        put(3, QStringLiteral("%1").arg(s.ssrc, 8, 16, QChar('0')));
        put(4, QString::number(s.pt));
        put(5, s.codec.isEmpty() ? QCoreApplication::translate("Sniff", "未识别") : s.codec);
        put(6, s.basis);
        put(7, QString::number(s.packets));
        put(8, QString::number(s.bytes));
    }
    table->resizeColumnsToContents();
    lay->addWidget(table, 1);

    auto *btnRow = new QHBoxLayout;
    auto *playBtn = new QPushButton(QCoreApplication::translate("Sniff", "播放选中流"), &dlg);
    playBtn->setToolTip(QCoreApplication::translate("Sniff", "播放选中的 RTP 媒体流：Windows 下 H.264/H.265 使用 DX11，Linux 下请安装 VLC、ffplay 或 mpv"));
    auto *exportBtn = new QPushButton(QCoreApplication::translate("Sniff", "导出选中流..."), &dlg);
    auto *closeBtn = new QPushButton(QCoreApplication::translate("Sniff", "关闭"), &dlg);
    btnRow->addStretch(1);
    btnRow->addWidget(playBtn);
    btnRow->addWidget(exportBtn);
    btnRow->addWidget(closeBtn);
    lay->addLayout(btnRow);

    auto playSelected = [&]() {
        const QModelIndexList selected = table->selectionModel()->selectedRows();
        if (selected.size() != 1) {
            QMessageBox::information(&dlg, QCoreApplication::translate("Sniff", "播放媒体流"),
                                     QCoreApplication::translate("Sniff", "请选择一条要播放的媒体流（一次播放一条）。"));
            return;
        }
        const int row = selected.first().row();
        if (row < 0 || row >= streams.size())
            return;
        const media::StreamInfo &s = streams.at(row);
        if (s.codec.isEmpty()) {
            QMessageBox::information(&dlg, QCoreApplication::translate("Sniff", "播放媒体流"),
                                     QCoreApplication::translate("Sniff", "该流未识别出编码类型，无法播放。"));
            return;
        }

        const QString title = QStringLiteral("%1 · SSRC %2 · %3:%4 → %5:%6")
                                  .arg(s.codec)
                                  .arg(s.ssrc, 8, 16, QChar('0'))
                                  .arg(s.srcIp)
                                  .arg(s.srcPort)
                                  .arg(s.dstIp)
                                  .arg(s.dstPort);

#ifdef Q_OS_WIN
        // H.264 / H.265: depacketize in memory and play with the native
        // Media Foundation decoder + DX11 renderer (no VLC, no temp file).
        if (s.codec == QLatin1String("H264") || s.codec == QLatin1String("H265")) {
            const QString dx11Err = media::playRtpVideo(&dlg, m_model->records(), s, title);
            if (!dx11Err.isEmpty()) {
                QMessageBox::warning(&dlg, QCoreApplication::translate("Sniff", "播放媒体流"),
                                     QCoreApplication::translate("Sniff", "DX11 播放失败：%1").arg(dx11Err));
            }
            return;
        }

#endif
        const QString playDir =
            QDir(QDir::tempPath()).filePath(QStringLiteral("sniff_qt6_play"));
        QDir().mkpath(playDir);
        const QDir pd(playDir);
        const QDateTime now = QDateTime::currentDateTime();
        for (const QFileInfo &fi : pd.entryInfoList(QDir::Files)) {
            if (fi.lastModified().secsTo(now) > 12 * 3600)
                QFile::remove(fi.absoluteFilePath());
        }

        QString outPath;
        const QString err = media::exportStream(m_model->records(), s, playDir, &outPath);
        if (!err.isEmpty()) {
            QMessageBox::warning(&dlg, QCoreApplication::translate("Sniff", "播放媒体流"),
                                 QCoreApplication::translate("Sniff", "无法生成播放文件：%1").arg(err));
            return;
        }

        bool usedExternal = false;
        const QString playErr = media::playFile(&dlg, outPath, title, &usedExternal);
        if (!playErr.isEmpty()) {
            QMessageBox::warning(&dlg, QCoreApplication::translate("Sniff", "播放媒体流"), playErr);
            QFile::remove(outPath);
        } else if (!usedExternal) {
            QFile::remove(outPath);
        }
    };

    connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
    connect(playBtn, &QPushButton::clicked, &dlg, playSelected);
    connect(table, &QTableWidget::cellDoubleClicked, &dlg, [&](int row, int) {
        table->selectRow(row);
        playSelected();
    });
    connect(exportBtn, &QPushButton::clicked, &dlg, [&]() {
        QList<int> rows;
        const QModelIndexList selected = table->selectionModel()->selectedRows();
        for (const QModelIndex &idx : selected)
            rows.append(idx.row());
        if (rows.isEmpty()) {
            QMessageBox::information(&dlg, QCoreApplication::translate("Sniff", "导出媒体流"), QCoreApplication::translate("Sniff", "请先选择要导出的媒体流。"));
            return;
        }
        const QString dir = QFileDialog::getExistingDirectory(&dlg, QCoreApplication::translate("Sniff", "选择导出目录"),
                                                               QCoreApplication::applicationDirPath());
        if (dir.isEmpty())
            return;
        QStringList okFiles;
        QStringList errors;
        for (int row : rows) {
            if (row < 0 || row >= streams.size())
                continue;
            const media::StreamInfo &s = streams.at(row);
            QString outPath;
            const QString err = media::exportStream(m_model->records(), s, dir, &outPath);
            if (err.isEmpty())
                okFiles << outPath;
            else
                errors << QStringLiteral("SSRC 0x%1: %2").arg(s.ssrc, 8, 16, QChar('0')).arg(err);
        }
        QString msg;
        if (!okFiles.isEmpty())
            msg += QCoreApplication::translate("Sniff", "已导出 %1 个文件：\n%2").arg(okFiles.size()).arg(okFiles.join('\n'));
        if (!errors.isEmpty()) {
            if (!msg.isEmpty())
                msg += QStringLiteral("\n\n");
            msg += QCoreApplication::translate("Sniff", "失败 %1 项：\n%2").arg(errors.size()).arg(errors.join('\n'));
        }
        QMessageBox::information(&dlg, QCoreApplication::translate("Sniff", "导出媒体流"), msg);
    });

    if (table->rowCount() > 0)
        table->selectRow(0);
    dlg.exec();
}

void MainWindow::onCurrentRowChanged(const QModelIndex &current, const QModelIndex &previous)
{
    Q_UNUSED(previous);
    showRecord(current.isValid() ? current.row() : -1);
}

void MainWindow::showRecord(int row)
{
    const PacketRecord *rec = m_model->recordAt(row);
    if (!rec) {
        m_detailTree->clear();
        m_hexView->clear();
        return;
    }

    m_detailTree->setUpdatesEnabled(false);
    m_detailTree->clear();
    const bool english=detailtext::english();
    auto addGroup = [english](auto &self, QTreeWidgetItem *parent, const DetailGroup &g) -> void {
        static const QStringList headers={"IPv4","IPv6","TCP","UDP","RTP","ICMP","ICMPv6","ARP","以太网帧"};
        const bool localize=english && (headers.contains(g.title) || g.title.startsWith("回环帧 ")
            || g.title.startsWith("IPv6 ") || g.title.startsWith("RTCP "));
        auto *item = new QTreeWidgetItem(parent, QStringList(localize?detailtext::header(g.title):g.title));
        QFont f = item->font(0);
        f.setBold(true);
        item->setFont(0, f);
        for (const auto &line : g.lines)
            new QTreeWidgetItem(item, QStringList(localize?detailtext::header(line):line));
        for (const auto &child : g.children)
            self(self, item, child);
    };
    auto *root = m_detailTree->invisibleRootItem();
    QTreeWidgetItem *rtcp = nullptr;
    for (const auto &g : rec->details) {
        if (rec->proto == "RTCP" && catalog::children(rec->proto).contains(g.protocol)) {
            if (!rtcp) rtcp = new QTreeWidgetItem(root, QStringList("RTCP"));
            addGroup(addGroup, rtcp, g);
        } else {
            addGroup(addGroup, root, g);
        }
    }
    m_detailTree->expandAll();
    // Keep transport headers available without pushing application details below the fold.
    if (rec->proto != rec->transport && !rec->transport.isEmpty()) {
        const int n = root->childCount();
        for (int i = 0; i < n; ++i) {
            auto *item = root->child(i);
            if (item != rtcp && (i < qMin(2, n - 1) ||
                item->text(0).startsWith(rec->transport)))
                item->setExpanded(false);
        }
    }
    m_detailTree->scrollToTop();
    m_detailTree->setUpdatesEnabled(true);

    m_hexView->setPlainText(hexDump(rec->raw));
}
