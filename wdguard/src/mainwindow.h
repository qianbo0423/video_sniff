#pragma once

#include <QLabel>
#include <QMainWindow>
#include <QTableView>
#include <QVector>

#include "redirectworker.h"
#include "rulesstore.h"

class QAbstractButton;
class QPushButton;

// Policy redirect GUI: maintain rules (hosts -> target), start/stop the
// WinDivert redirect worker, watch live counters. Dark theme, same family
// look as sniff_qt6.
class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onStartStop();
    void onWorkerFinished();
    void onStats(quint64 redirected, quint64 quicBlocked);
    void onAddRule();
    void onEditRule();
    void onDeleteRule();
    void onSelectionChanged();

private:
    void setupUi();
    void setupStyle();
    void updateButtons();
    void saveRules();
    QString configPath() const;

    QTableView *m_table = nullptr;
    QVector<RedirectRule> m_rules;
    QPushButton *m_startBtn = nullptr;
    QPushButton *m_addBtn = nullptr;
    QPushButton *m_editBtn = nullptr;
    QPushButton *m_deleteBtn = nullptr;
    QLabel *m_statusLabel = nullptr;
    QLabel *m_cardRedirected = nullptr;
    QLabel *m_cardQuic = nullptr;
    QLabel *m_cardRules = nullptr;
    QLabel *m_cardState = nullptr;
    RedirectWorker *m_worker = nullptr;
    bool m_running = false;
    qint64 m_startMs = 0;
};
