#include <QCoreApplication>
#include "followdialog.h"

#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollBar>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTextEdit>
#include <QVBoxLayout>

FollowStreamDialog::FollowStreamDialog(const follow::Stream &stream, QWidget *parent)
    : QDialog(parent)
    , m_stream(stream)
{
    setWindowTitle(QCoreApplication::translate("Sniff", "追踪流 - %1").arg(follow::protocolTitle(m_stream)));
    resize(1080, 720);
    setMinimumSize(720, 440);

    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(10, 10, 10, 10);
    root->setSpacing(8);

    m_infoLabel = new QLabel(this);
    m_infoLabel->setWordWrap(true);
    m_infoLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_infoLabel->setStyleSheet(QStringLiteral("color: #aeb2b9; background: transparent;"));
    root->addWidget(m_infoLabel);

    auto *bar = new QHBoxLayout;
    bar->setSpacing(8);

    auto *dirLabel = new QLabel(QCoreApplication::translate("Sniff", "方向:"), this);
    m_directionCombo = new QComboBox(this);
    m_directionCombo->addItem(QCoreApplication::translate("Sniff", "全部（双向）"), 0);
    m_directionCombo->addItem(QCoreApplication::translate("Sniff", "A → B（发起方 → 响应方）"), 1);
    m_directionCombo->addItem(QCoreApplication::translate("Sniff", "B → A（响应方 → 发起方）"), 2);
    m_directionCombo->setMinimumWidth(200);

    auto *modeLabel = new QLabel(QCoreApplication::translate("Sniff", "显示:"), this);
    m_modeCombo = new QComboBox(this);
    m_modeCombo->addItem(QCoreApplication::translate("Sniff", "文本"), false);
    m_modeCombo->addItem(QCoreApplication::translate("Sniff", "十六进制"), true);
    m_modeCombo->setMinimumWidth(90);

    auto *copyBtn = new QPushButton(QCoreApplication::translate("Sniff", "复制"), this);
    copyBtn->setToolTip(QCoreApplication::translate("Sniff", "复制当前方向与显示模式下的流内容"));
    auto *saveBtn = new QPushButton(QCoreApplication::translate("Sniff", "保存…"), this);
    saveBtn->setToolTip(QCoreApplication::translate("Sniff", "将当前流内容保存为文本文件"));
    auto *closeBtn = new QPushButton(QCoreApplication::translate("Sniff", "关闭"), this);

    bar->addWidget(dirLabel);
    bar->addWidget(m_directionCombo);
    bar->addSpacing(8);
    bar->addWidget(modeLabel);
    bar->addWidget(m_modeCombo);
    bar->addStretch(1);
    bar->addWidget(copyBtn);
    bar->addWidget(saveBtn);
    bar->addWidget(closeBtn);
    root->addLayout(bar);

    m_view = new QTextEdit(this);
    m_view->setReadOnly(true);
    m_view->setLineWrapMode(QTextEdit::NoWrap);
    m_view->setAcceptRichText(false);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    mono.setPointSize(10);
    m_view->setFont(mono);
    m_view->setStyleSheet(QStringLiteral(
        "QTextEdit { background-color: #1a1b1e; color: #cfd3d9; border: 1px solid #303338;"
        " border-radius: 4px; padding: 4px; selection-background-color: #2f65ca; }"));
    root->addWidget(m_view, 1);

    QStringList info;
    info << QCoreApplication::translate("Sniff", "A（发起方）: %1  ⇄  B（响应方）: %2")
                .arg(follow::endpointLabel(m_stream.clientIp, m_stream.clientPort),
                     follow::endpointLabel(m_stream.serverIp, m_stream.serverPort));
    QStringList stats;
    stats << QCoreApplication::translate("Sniff", "%1 个数据包").arg(m_stream.packetCount);
    stats << QCoreApplication::translate("Sniff", "A→B %1 字节").arg(m_stream.clientBytes);
    stats << QCoreApplication::translate("Sniff", "B→A %1 字节").arg(m_stream.serverBytes);
    if (m_stream.transport == QLatin1String("TCP")) {
        if (m_stream.tcpOrderByCapture) {
            stats << QCoreApplication::translate("Sniff", "序列号不一致，按捕获顺序合并");
            if (m_stream.duplicateBytes > 0)
                stats << QCoreApplication::translate("Sniff", "跳过重复 %1 字节").arg(m_stream.duplicateBytes);
        } else if (m_stream.duplicateBytes > 0) {
            stats << QCoreApplication::translate("Sniff", "已按序列号重组，跳过重传 %1 字节").arg(m_stream.duplicateBytes);
        } else {
            stats << QCoreApplication::translate("Sniff", "已按序列号重组");
        }
        if (m_stream.gapBytes > 0)
            stats << QCoreApplication::translate("Sniff", "存在 %1 字节缺口").arg(m_stream.gapBytes);
    }
    info << stats.join(QStringLiteral(" · "));
    QString infoText = info.join(QLatin1Char('\n'));
    if (!m_stream.tlsSummary.isEmpty())
        infoText += QLatin1Char('\n') + m_stream.tlsSummary;
    m_infoLabel->setText(infoText);

    connect(m_directionCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) { refresh(); });
    connect(m_modeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) { refresh(); });
    connect(copyBtn, &QPushButton::clicked, this, &FollowStreamDialog::copyContent);
    connect(saveBtn, &QPushButton::clicked, this, &FollowStreamDialog::saveContent);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);

    refresh();
}

void FollowStreamDialog::refresh()
{
    const int direction = m_directionCombo->currentData().toInt();
    const bool hex = m_modeCombo->currentData().toBool();
    const QVector<follow::RenderBlock> blocks = follow::renderBlocks(m_stream, direction, hex);

    const QColor colorA(0xf2, 0x8b, 0x82); // A -> B
    const QColor colorB(0x8a, 0xb4, 0xf8); // B -> A
    const QColor colorNote(0x8f, 0x94, 0x9c);

    m_view->setUpdatesEnabled(false);
    m_view->clear();
    QTextCursor cursor = m_view->textCursor();
    cursor.movePosition(QTextCursor::End);
    for (const follow::RenderBlock &b : blocks) {
        QTextCharFormat fmt;
        if (b.notice)
            fmt.setForeground(colorNote);
        else
            fmt.setForeground(b.fromClient ? colorA : colorB);
        cursor.insertText(b.text, fmt);
    }
    m_view->setUpdatesEnabled(true);
    m_view->moveCursor(QTextCursor::Start);
    if (QScrollBar *sb = m_view->verticalScrollBar())
        sb->setValue(0);
}

QString FollowStreamDialog::currentText() const
{
    return follow::render(m_stream, m_directionCombo->currentData().toInt(),
                          m_modeCombo->currentData().toBool());
}

void FollowStreamDialog::copyContent()
{
    if (QClipboard *clipboard = QApplication::clipboard())
        clipboard->setText(currentText());
}

void FollowStreamDialog::saveContent()
{
    const QString suggested = QStringLiteral("follow-%1-%2.txt")
                                  .arg(m_stream.clientPort)
                                  .arg(m_stream.serverPort);
    QString path = QFileDialog::getSaveFileName(this, QCoreApplication::translate("Sniff", "保存流内容"), suggested,
                                                QCoreApplication::translate("Sniff", "文本文件 (*.txt);;所有文件 (*)"));
    if (path.isEmpty())
        return;
    if (QFileInfo(path).suffix().isEmpty())
        path += QStringLiteral(".txt");

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "保存失败"),
                             QCoreApplication::translate("Sniff", "无法写入文件：\n%1").arg(QDir::toNativeSeparators(path)));
        return;
    }
    const QByteArray data = currentText().toUtf8();
    if (file.write(data) != data.size()) {
        QMessageBox::warning(this, QCoreApplication::translate("Sniff", "保存失败"),
                             QCoreApplication::translate("Sniff", "写入文件时出错：\n%1").arg(QDir::toNativeSeparators(path)));
        return;
    }
    file.close();
    QMessageBox::information(this, QCoreApplication::translate("Sniff", "保存流内容"),
                             QCoreApplication::translate("Sniff", "已保存到：\n%1").arg(QDir::toNativeSeparators(path)));
}
