#include "mainwindow.h"

#include <QAbstractTableModel>
#include <QApplication>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QStyleFactory>
#include <QStatusBar>
#include <QVBoxLayout>

#ifdef Q_OS_WIN
#include <windows.h>
#include <shellapi.h>
#include <dwmapi.h>
// MinGW's shellapi may not pull IsUserAnAdmin; declare it directly.
extern "C" BOOL WINAPI IsUserAnAdmin(void);
#endif

namespace {

const char kStyleSheet[] = R"(
QMainWindow, QDialog { background: #1e1f22; color: #d6d8dc; }
QPushButton {
    background: #2a2d31; border: 1px solid #3a3d42; border-radius: 4px;
    padding: 5px 14px; color: #d6d8dc;
}
QPushButton:hover { background: #34373c; }
QPushButton:disabled { color: #6a6d72; background: #24262a; }
QPushButton#startBtn { background: #1f6f43; border-color: #2b8a54; color: #ffffff; }
QPushButton#startBtn:hover { background: #268150; }
QPushButton#stopBtn { background: #8a2f2f; border-color: #a53c3c; color: #ffffff; }
QPushButton#stopBtn:hover { background: #9c3838; }
QTableView {
    background: #191a1d; alternate-background-color: #1e1f22; color: #d6d8dc;
    gridline-color: #2c2e32; border: 1px solid #2c2e32; border-radius: 4px;
    selection-background-color: #2d4a63;
}
QHeaderView::section {
    background: #26282c; color: #9aa0a6; border: none;
    border-right: 1px solid #2c2e32; padding: 4px 8px;
}
QFrame#statCard { background: #26282c; border-radius: 6px; }
QFrame#statCard QLabel { color: #d6d8dc; }
QLabel#cardValue { font-size: 15pt; color: #4dabf7; }
QLabel#hint { color: #8a8f95; }
QStatusBar { background: #191a1d; color: #9aa0a6; }
QLabel, QCheckBox, QRadioButton { color: #d6d8dc; }
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox {
    background: #191a1d; color: #d6d8dc;
    border: 1px solid #3a3d42; border-radius: 4px; padding: 3px 6px;
    selection-background-color: #2d4a63;
}
QLineEdit:focus, QComboBox:focus { border-color: #4dabf7; }
QComboBox QAbstractItemView {
    background: #191a1d; color: #d6d8dc; selection-background-color: #2d4a63;
}
QMessageBox { background: #26282c; }
QToolTip { background: #26282c; color: #d6d8dc; border: 1px solid #3a3d42; }
)";

// Table model over the rule list.
class RuleModel : public QAbstractTableModel {
public:
    QVector<RedirectRule> rules;
    int rowCount(const QModelIndex & = QModelIndex()) const override
    {
        return int(rules.size());
    }
    int columnCount(const QModelIndex & = QModelIndex()) const override { return 5; }
    QVariant data(const QModelIndex &idx, int role) const override
    {
        const RedirectRule &r = rules.at(idx.row());
        if (role == Qt::CheckStateRole && idx.column() == 0)
            return r.enabled ? Qt::Checked : Qt::Unchecked;
        if (role != Qt::DisplayRole)
            return QVariant();
        switch (idx.column()) {
        case 1: return r.hosts;
        case 2: return r.target;
        case 3: return r.blockQuic ? QStringLiteral("阻断") : QStringLiteral("放行");
        case 4: return r.note;
        }
        return QVariant();
    }
    bool setData(const QModelIndex &idx, const QVariant &value, int role) override
    {
        RedirectRule &r = rules[idx.row()];
        if (role == Qt::CheckStateRole && idx.column() == 0) {
            r.enabled = value.value<Qt::CheckState>() == Qt::Checked;
            emit dataChanged(idx, idx);
            return true;
        }
        return false;
    }
    Qt::ItemFlags flags(const QModelIndex &idx) const override
    {
        Qt::ItemFlags f = QAbstractTableModel::flags(idx);
        if (idx.column() == 0)
            f |= Qt::ItemIsUserCheckable;
        return f;
    }
    QVariant headerData(int sec, Qt::Orientation o, int role) const override
    {
        if (o != Qt::Horizontal || role != Qt::DisplayRole)
            return QVariant();
        static const char *cols[] = {"启用", "域名 / IP", "目标地址", "QUIC", "备注"};
        return sec >= 0 && sec < 5 ? QString(cols[sec]) : QVariant();
    }
};

} // namespace

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent)
{
    setWindowTitle("wdguard - 访问策略重定向");
    resize(880, 560);
    setupUi();
    setupStyle();
    QString err;
    m_rules = rulesstore::load(configPath(), &err);
    if (!err.isEmpty())
        QMessageBox::warning(this, "配置", "读取规则失败：\n" + err);
    auto *model = static_cast<RuleModel *>(m_table->model());
    model->rules = m_rules;
    model->layoutChanged();

#ifdef Q_OS_WIN
    const BOOL admin = IsUserAnAdmin();
#else
    const bool admin = true;
#endif
    if (!admin) {
        m_startBtn->setEnabled(false);
        m_startBtn->setToolTip("需要管理员权限：请右键\"以管理员身份运行\"");
        m_statusLabel->setText("当前未以管理员身份运行，无法启动拦截");
    }
    updateButtons();
}

void MainWindow::setupUi()
{
    auto *central = new QWidget(this);
    auto *lay = new QVBoxLayout(central);
    lay->setContentsMargins(12, 12, 12, 12);
    lay->setSpacing(10);

    // Control bar
    auto *bar = new QHBoxLayout;
    m_startBtn = new QPushButton("启动拦截");
    m_startBtn->setObjectName("startBtn");
    m_addBtn = new QPushButton("添加规则");
    m_editBtn = new QPushButton("编辑");
    m_editBtn->setEnabled(false);
    m_deleteBtn = new QPushButton("删除");
    m_deleteBtn->setEnabled(false);
    m_statusLabel = new QLabel;
    m_statusLabel->setObjectName("hint");
    bar->addWidget(m_startBtn);
    bar->addWidget(m_addBtn);
    bar->addWidget(m_editBtn);
    bar->addWidget(m_deleteBtn);
    bar->addStretch();
    bar->addWidget(m_statusLabel);
    lay->addLayout(bar);

    // Rule table
    auto *model = new RuleModel;
    m_table = new QTableView;
    m_table->setModel(model);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    m_table->setAlternatingRowColors(true);
    m_table->verticalHeader()->setVisible(false);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    lay->addWidget(m_table, 1);

    // Status cards
    auto *cards = new QHBoxLayout;
    const auto makeCard = [&cards](const QString &title, QLabel **value) {
        auto *frame = new QFrame;
        frame->setObjectName("statCard");
        auto *v = new QVBoxLayout(frame);
        v->setContentsMargins(10, 6, 10, 6);
        auto *t = new QLabel(title);
        *value = new QLabel("0");
        (*value)->setObjectName("cardValue");
        v->addWidget(t);
        v->addWidget(*value);
        cards->addWidget(frame);
    };
    makeCard("状态", &m_cardState);
    makeCard("已重定向数据包", &m_cardRedirected);
    makeCard("QUIC 阻断", &m_cardQuic);
    makeCard("生效规则", &m_cardRules);
    lay->addLayout(cards);

    setCentralWidget(central);
    statusBar()->showMessage("规则保存于 " + configPath());

    connect(m_startBtn, &QPushButton::clicked, this, &MainWindow::onStartStop);
    connect(m_addBtn, &QPushButton::clicked, this, &MainWindow::onAddRule);
    connect(m_editBtn, &QPushButton::clicked, this, &MainWindow::onEditRule);
    connect(m_deleteBtn, &QPushButton::clicked, this, &MainWindow::onDeleteRule);
    connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged,
            this, [this] { onSelectionChanged(); });
    connect(m_table->model(), &QAbstractItemModel::dataChanged, this,
            [this] { saveRules(); updateButtons(); });
}

void MainWindow::setupStyle()
{
    QApplication::setStyle(QStyleFactory::create("Fusion"));
    qApp->setStyleSheet(kStyleSheet);
#ifdef Q_OS_WIN
    // Dark title bar (same treatment as sniff_qt6).
    HWND hwnd = (HWND)winId();
    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
    COLORREF bg = RGB(0x1e, 0x1f, 0x22);
    DwmSetWindowAttribute(hwnd, 35, &bg, sizeof(bg));
    DwmSetWindowAttribute(hwnd, 36, &bg, sizeof(bg));
#endif
}

QString MainWindow::configPath() const
{
    return QCoreApplication::applicationDirPath() + "/config.json";
}

void MainWindow::saveRules()
{
    m_rules = static_cast<RuleModel *>(m_table->model())->rules;
    QString err;
    if (!rulesstore::save(configPath(), m_rules, &err))
        QMessageBox::warning(this, "配置", err);
    updateButtons();
}

void MainWindow::onSelectionChanged()
{
    const bool has = m_table->selectionModel()->hasSelection();
    m_editBtn->setEnabled(has && !m_running);
    m_deleteBtn->setEnabled(has && !m_running);
}

void MainWindow::updateButtons()
{
    const auto *model = static_cast<const RuleModel *>(m_table->model());
    int enabled = 0;
    for (const RedirectRule &r : model->rules)
        if (r.enabled)
            enabled++;
    m_cardRules->setText(QString::number(enabled));
    m_cardState->setText(m_running ? "拦截中" : "已停止");
    m_cardState->setStyleSheet(m_running ? "color: #51cf66;" : "color: #fa5252;");
    if (m_running) {
        m_startBtn->setText("停止拦截");
        m_startBtn->setObjectName("stopBtn");
        m_startBtn->style()->unpolish(m_startBtn);
        m_startBtn->style()->polish(m_startBtn);
    } else {
        m_startBtn->setText("启动拦截");
        m_startBtn->setObjectName("startBtn");
        m_startBtn->style()->unpolish(m_startBtn);
        m_startBtn->style()->polish(m_startBtn);
    }
    m_addBtn->setEnabled(!m_running);
    onSelectionChanged();
}

void MainWindow::onStartStop()
{
    if (m_running) {
        m_worker->requestStop();
        m_startBtn->setEnabled(false);
        return;
    }
    auto *model = static_cast<RuleModel *>(m_table->model());
    if (model->rules.isEmpty()) {
        QMessageBox::information(this, "启动拦截", "请先添加至少一条规则。");
        return;
    }
    saveRules();
    m_worker = new RedirectWorker(model->rules, this);
    connect(m_worker, &RedirectWorker::statsUpdated, this, &MainWindow::onStats);
    connect(m_worker, &QThread::finished, this, &MainWindow::onWorkerFinished);
    m_worker->start(QThread::TimeCriticalPriority);
    m_running = true;
    m_startMs = QDateTime::currentMSecsSinceEpoch();
    m_statusLabel->setText("正在启动（解析域名并加载驱动）…");
    updateButtons();
}

void MainWindow::onWorkerFinished()
{
    const QString err = m_worker ? m_worker->errorText() : QString();
    m_worker->deleteLater();
    m_worker = nullptr;
    m_running = false;
    m_startBtn->setEnabled(true);
    m_statusLabel->setText(err.isEmpty() ? "拦截已停止" : "已停止：" + err);
    if (!err.isEmpty())
        QMessageBox::warning(this, "拦截", err);
    updateButtons();
}

void MainWindow::onStats(quint64 redirected, quint64 quicBlocked)
{
    m_cardRedirected->setText(QString::number(redirected));
    m_cardQuic->setText(QString::number(quicBlocked));
    if (m_running)
        m_statusLabel->setText(
            QString("拦截中 · %1 秒").arg((QDateTime::currentMSecsSinceEpoch() - m_startMs) / 1000));
}

void MainWindow::onAddRule()
{
    bool ok = false;
    const QString hosts = QInputDialog::getText(this, "添加规则",
                                                "域名或 IP（多个用逗号分隔）：",
                                                QLineEdit::Normal, {}, &ok);
    if (!ok || hosts.trimmed().isEmpty())
        return;
    const QString target = QInputDialog::getText(this, "添加规则",
                                                 "目标地址（ip:port）：",
                                                 QLineEdit::Normal, {}, &ok);
    if (!ok || target.trimmed().isEmpty())
        return;
    auto *model = static_cast<RuleModel *>(m_table->model());
    model->rules.append(RedirectRule{true, true, hosts.trimmed(), target.trimmed(), {}});
    model->layoutChanged();
    saveRules();
}

void MainWindow::onEditRule()
{
    const QModelIndex idx = m_table->selectionModel()->currentIndex();
    if (!idx.isValid())
        return;
    auto *model = static_cast<RuleModel *>(m_table->model());
    RedirectRule &r = model->rules[idx.row()];
    bool ok = false;
    const QString hosts = QInputDialog::getText(this, "编辑规则",
                                                "域名或 IP（多个用逗号分隔）：",
                                                QLineEdit::Normal, r.hosts, &ok);
    if (!ok || hosts.trimmed().isEmpty())
        return;
    const QString target = QInputDialog::getText(this, "编辑规则", "目标地址（ip:port）：",
                                                 QLineEdit::Normal, r.target, &ok);
    if (!ok || target.trimmed().isEmpty())
        return;
    r.hosts = hosts.trimmed();
    r.target = target.trimmed();
    model->layoutChanged();
    saveRules();
}

void MainWindow::onDeleteRule()
{
    const QModelIndex idx = m_table->selectionModel()->currentIndex();
    if (!idx.isValid())
        return;
    auto *model = static_cast<RuleModel *>(m_table->model());
    model->rules.removeAt(idx.row());
    model->layoutChanged();
    saveRules();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (m_worker) {
        m_worker->requestStop();
        m_worker->wait(3000);
    }
    event->accept();
}
